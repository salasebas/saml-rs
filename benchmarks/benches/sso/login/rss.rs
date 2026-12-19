use super::{assertion, cache, Case, Peers, IDP};
use crate::{idp_credentials, now, IDP_CERT};
use saml_rs::{CertificatePem, EntityId, MdqResolver, SamlError, SsoSession};
use std::{
    env,
    error::Error,
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Barrier, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const CASES: &[(&str, usize, usize)] = &[
    ("rsa", 1, 128),
    ("groups-500", 1, 128),
    ("rsa", 4, 128),
    ("groups-500", 4, 128),
    ("encrypted", 1, 128),
    ("mdq", 1, 128),
    ("replay", 1, 1024),
];
const WARM: usize = 4;

#[cfg(target_os = "macos")]
fn rss() -> u64 {
    let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::uninit();
    let size = size_of::<libc::proc_taskinfo>() as i32;
    // SAFETY: The flavor matches the writable buffer. Only read a complete result.
    unsafe {
        let read = libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        );
        assert_eq!(read, size, "proc_pidinfo failed");
        info.assume_init().pti_resident_size
    }
}

#[cfg(target_os = "linux")]
fn rss() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .unwrap();
    value
        .split_whitespace()
        .next()
        .unwrap()
        .parse::<u64>()
        .unwrap()
        * 1024
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn rss() -> u64 {
    panic!("RSS sampling requires macOS or Linux")
}

pub(crate) fn run(filter: &str) -> Result<(), Box<dyn Error>> {
    if cfg!(feature = "allocations") {
        return Err("disable allocation counting for RSS".into());
    }
    if let Ok(index) = env::var("SAML_RSS_CHILD") {
        let (name, workers, count) = CASES[index.parse::<usize>()?];
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            previous(info);
            std::process::abort();
        }));
        let idle = rss();
        print!("{name},{workers},{count},{:.2},", mib(idle));
        if name == "mdq" {
            let idp = saml_rs::IdentityProvider::new(crate::state::metadata_config());
            let keys = idp_credentials();
            let signed = idp.signed_metadata_xml(keys.signing_credential().unwrap())?;
            let pins = [CertificatePem::new(IDP_CERT)];
            let mut resolver = MdqResolver::new(
                "https://md.example",
                EntityId::try_new(IDP)?,
                &pins,
                Duration::from_secs(3600),
            )?;
            let xml = &signed;
            measure(
                count,
                vec![move |_| resolver.import_idp(xml, now()).map(|_| None)],
            );
        } else {
            let case = if name == "encrypted" {
                Case::EncryptedAssertion
            } else {
                Case::Standard
            };
            let peers = Peers::new(case)?;
            let user = assertion(if name == "groups-500" { 500 } else { 0 });
            let mut inputs = Vec::new();
            for _ in 0..count + WARM * workers {
                let (pending, request) = peers.request(case)?;
                let response = peers.issue(case, &request, user.clone())?;
                inputs.push((pending, response.post_form()?.fields().to_vec()));
            }
            let replay = Arc::new(Mutex::new(cache()));
            let jobs = inputs
                .chunks_exact(count / workers + WARM)
                .map(|batch| {
                    let mut shared = replay.clone();
                    let peers = &peers;
                    move |i: usize| {
                        let (pending, fields) = &batch[i];
                        let session = peers
                            .sp
                            .identity_provider(&peers.issuer)
                            .finish_login(pending)
                            .post(fields.clone(), &mut shared)?;
                        Ok((name != "replay").then_some(session))
                    }
                })
                .collect();
            drop(replay);
            measure(count, jobs);
        }
        return Ok(());
    }
    println!("case,workers,requests,idle_MiB,warm_MiB,held_MiB,peak_MiB,released_MiB,no_cache_MiB,failures,success_per_s,p50_ms,p95_ms,p99_ms");
    let mut matched = false;
    let mut failed = false;
    for (i, &(name, workers, _)) in CASES.iter().enumerate() {
        if filter == "all" || filter == format!("{name}-{workers}") {
            matched = true;
            failed |= !Command::new(env::current_exe()?)
                .env("SAML_RSS_CHILD", i.to_string())
                .status()?
                .success();
        }
    }
    if !matched || failed {
        return Err("unknown RSS case or failed workload".into());
    }
    Ok(())
}

fn mib(bytes: u64) -> f64 {
    bytes as f64 / 1_048_576.0
}

fn measure(
    count: usize,
    jobs: Vec<impl FnMut(usize) -> Result<Option<SsoSession>, SamlError> + Send>,
) {
    let per_worker = count / jobs.len();
    let gate = Barrier::new(jobs.len() + 1);
    let remaining = AtomicUsize::new(jobs.len());
    thread::scope(|scope| {
        let handles: Vec<_> = jobs
            .into_iter()
            .map(|mut job| {
                let remaining = &remaining;
                let checkpoint = || {
                    gate.wait();
                    gate.wait();
                };
                scope.spawn(move || {
                    let mut sessions = Vec::with_capacity(per_worker);
                    let mut times = Vec::with_capacity(per_worker);
                    for i in 0..WARM {
                        job(i).unwrap();
                    }
                    checkpoint();
                    for i in WARM..WARM + per_worker {
                        let start = Instant::now();
                        let result = job(i);
                        times.push((start.elapsed(), result.is_err()));
                        if let Ok(Some(session)) = result {
                            sessions.push(session);
                        }
                    }
                    let end = Instant::now();
                    remaining.fetch_sub(1, Ordering::Relaxed);
                    checkpoint();
                    sessions.clear();
                    checkpoint();
                    drop(job);
                    checkpoint();
                    (end, times)
                })
            })
            .collect();
        let snapshot = || {
            gate.wait();
            let bytes = rss();
            gate.wait();
            bytes
        };
        gate.wait();
        let warm = rss();
        let mut peak = warm;
        let start = Instant::now();
        gate.wait();
        while remaining.load(Ordering::Relaxed) > 0 {
            peak = peak.max(rss());
            thread::sleep(Duration::from_millis(1));
        }
        let held = snapshot();
        let released = snapshot();
        let cleared = snapshot();
        let peak = peak.max(held);
        let mut times = Vec::with_capacity(count);
        let mut end = start;
        for handle in handles {
            let (finished, batch) = handle.join().unwrap();
            end = end.max(finished);
            times.extend(batch);
        }
        times.sort_unstable();
        let failures = times.iter().filter(|(_, failed)| *failed).count();
        let rate = (count - failures) as f64 / (end - start).as_secs_f64();
        let p = |n: usize| times[(count * n).div_ceil(100) - 1].0.as_secs_f64() * 1000.0;
        println!(
            "{:.2},{:.2},{:.2},{:.2},{:.2},{failures},{rate:.0},{:.3},{:.3},{:.3}",
            mib(warm),
            mib(held),
            mib(peak),
            mib(released),
            mib(cleared),
            p(50),
            p(95),
            p(99)
        );
        assert_eq!(failures, 0);
    });
}
