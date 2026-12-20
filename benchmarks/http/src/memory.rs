use std::{
    alloc::{GlobalAlloc, Layout, System},
    io::{Read, Write},
    os::unix::net::UnixStream,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

#[global_allocator]
static ALLOCATOR: Counter = Counter;
struct Counter;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);
static CALLS: AtomicUsize = AtomicUsize::new(0);

fn record(size: usize) {
    BYTES.fetch_add(size, Relaxed);
    CALLS.fetch_add(1, Relaxed);
    PEAK.fetch_max(LIVE.fetch_add(size, Relaxed) + size, Relaxed);
}

// SAFETY: All operations forward the caller's layout and pointer to System.
// Accounting uses only non-allocating, non-panicking atomic operations.
unsafe impl GlobalAlloc for Counter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid nonzero layout.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid nonzero layout.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        // SAFETY: The allocation came from System with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: System owns the original block and the caller validates the new size.
        let next = unsafe { System.realloc(ptr, layout, size) };
        if !next.is_null() {
            LIVE.fetch_sub(layout.size(), Relaxed);
            record(size);
        }
        next
    }
}

pub fn start() -> super::Result {
    let mut socket = UnixStream::connect(std::env::var("COUNTERS")?)?;
    std::thread::spawn(move || {
        while socket.read_exact(&mut [0]).is_ok() {
            let live = LIVE.load(Relaxed);
            let peak = PEAK.swap(live, Relaxed);
            let bytes = BYTES.load(Relaxed);
            let calls = CALLS.load(Relaxed);
            if writeln!(socket, "{live} {peak} {bytes} {calls}").is_err() {
                break;
            }
        }
    });
    Ok(())
}
