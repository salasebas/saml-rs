"""Run the loopback SP contracts from the checkout root."""

import argparse
import json
import math
import os
import platform
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from http.client import HTTPConnection
from pathlib import Path
from typing import TextIO
from urllib.parse import urlsplit

ADAPTERS = ("axum", "actix-web", "rocket", "warp")
SCENARIOS = ("memory", "redis", "tenants")
ORIGIN = "http://localhost:14980"
RELEASE = Path("target/release")
BINARY = RELEASE / "adapter-http"
WARMUP = 16
ROUNDS = 2
COUNT = 128


def output(*cmd: str) -> str:
    return sp.check_output(cmd, text=True).strip()


def build() -> None:
    cmd = [
        "cargo",
        "build",
        "--locked",
        "--release",
        "--target-dir",
        "target",
        "--manifest-path",
        "benchmarks/http/Cargo.toml",
    ]
    sp.run(cmd + ["--features", "memory"], check=True)
    shutil.copy2(BINARY, RELEASE / "counted")
    sp.run(cmd, check=True)


@contextmanager
def child(*cmd: str | Path, env: dict[str, str]) -> Generator[sp.Popen[str]]:
    with sp.Popen(
        cmd,
        stdin=sp.PIPE,
        stdout=sp.PIPE if "peer" in cmd else sp.DEVNULL,
        stderr=None if "peer" in cmd else sp.DEVNULL,
        text=True,
        env=env,
    ) as proc:
        try:
            yield proc
        finally:
            proc.kill()
            proc.wait()


def ready(proc: sp.Popen[str], address: str | tuple[str, int]) -> None:
    for _ in range(250):
        if proc.poll() is not None:
            raise RuntimeError(f"{proc.args} exited at startup")
        try:
            with socket.socket(
                socket.AF_UNIX if isinstance(address, str) else socket.AF_INET
            ) as sock:
                sock.connect(address)
                return
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(0.01)
    raise TimeoutError(address)


@dataclass
class Flow:
    mount: str
    cookie: str = ""
    redirect: str = ""
    form: str = ""
    slo: str = ""


def request(conn: HTTPConnection, flow: Flow, phase: str) -> float:
    base = "/" + flow.mount
    path, body, expected = {
        "login": (base + "/login?return_to=/account", None, 303),
        "acs": (base + "/acs", flow.form, 303),
        "account": ("/account", None, 200),
        "logout": (base + "/logout", "", 303),
        "slo": (flow.slo, None, 200),
        "revoked": ("/account", None, 401),
        "empty": ("/sessions", None, 200),
    }[phase]
    headers = {
        "Host": "localhost:14980",
        "Origin": ORIGIN,
        "Cookie": flow.cookie,
    }
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    start = time.perf_counter_ns()
    conn.request("GET" if body is None else "POST", path, body, headers)
    response = conn.getresponse()
    data = response.read()
    elapsed = (time.perf_counter_ns() - start) / 1000
    if response.status != expected:
        raise ValueError(f"{phase} expected {expected}, got {response.status}")
    if phase in ("login", "acs", "logout"):
        cookies = [c.split(";")[0] for c in response.headers.get_all("Set-Cookie", [])]
        flow.redirect = response.getheader("Location", "")
        if phase == "acs":
            if flow.redirect not in ("/account", ORIGIN + "/account") or not any(
                c.startswith("account=") for c in cookies
            ):
                raise ValueError("missing account redirect or cookie")
        elif not flow.redirect.startswith(
            "http://127.0.0.1:14981/" + ("sso?" if phase == "login" else "slo?")
        ):
            raise ValueError("unexpected IdP redirect")
        flow.cookie = "; ".join(c for c in cookies if not c.endswith("="))
        if not flow.cookie:
            raise ValueError(f"{phase} missing cookie")
    for check, marker in (("account", b"alice@example.com"), ("slo", b"Signed out")):
        if phase == check and marker not in data:
            raise ValueError(f"incorrect {phase} result")
    if phase == "empty" and data.strip() != b"0":
        raise ValueError("active sessions remain")
    return elapsed


def exchange(peer: sp.Popen[str], flows: list[Flow], phase: str) -> None:
    assert peer.stdin and peer.stdout
    for flow in flows:
        print(flow.mount, flow.redirect, file=peer.stdin, flush=True)
        reply = peer.stdout.readline().strip()
        if not reply:
            raise ValueError("peer rejected redirect")
        if phase == "login":
            flow.form = reply
        else:
            if not reply.startswith(ORIGIN + "/saml/slo?"):
                raise ValueError("incorrect logout destination")
            flow.slo = "/saml/slo?" + urlsplit(reply).query


def counters(stream: TextIO) -> tuple[int, int, int, int]:
    stream.write("s")
    stream.flush()
    live, peak, total, calls = map(int, stream.readline().split())
    return live, peak, total, calls


def batch(
    pool: ThreadPoolExecutor,
    clients: list[HTTPConnection],
    flows: list[Flow],
    phase: str,
    stream: TextIO | None,
) -> dict[str, float]:
    def worker(i: int) -> list[float]:
        return [request(clients[i], flow, phase) for flow in flows[i :: len(clients)]]

    if stream:
        before, _, total, calls = counters(stream)
    start = time.perf_counter()
    times = list(pool.map(worker, range(len(clients))))
    duration = time.perf_counter() - start
    n = len(flows)
    if stream:
        after, peak, end, count = counters(stream)
        return {
            "live_B": after,
            "peak_B": peak,
            "delta_B": after - before,
            "B_op": round((end - total) / n),
            "alloc_op": round((count - calls) / n, 1),
        }
    samples = sorted(t for group in times for t in group)
    return {
        "p95_us": round(samples[math.ceil(0.95 * n) - 1]),
        "p99_us": round(samples[math.ceil(0.99 * n) - 1]),
        "ok_s": round(n / duration),
        "errors": 0,
    }


def redis_stats(path: str) -> dict[str, int]:
    info = output("redis-cli", "-s", path, "INFO", "stats", "memory", "commandstats")
    fields = dict(line.split(":", 1) for line in info.splitlines() if ":" in line)
    return {
        "evals": int(
            fields.get("cmdstat_eval", "calls=0").split(",")[0].removeprefix("calls=")
        ),
        "connections": int(fields["total_connections_received"]),
        "used_B": int(fields["used_memory"]),
        "peak_B": int(fields["used_memory_peak"]),
    }


def rss(pid: int) -> int:
    return int(output("ps", "-o", "rss=", "-p", str(pid))) * 1024


def measure(adapter: str, scenario: str, concurrency: int, counted: bool) -> dict:
    env = {
        k: v for k, v in os.environ.items() if not k.startswith(("SAML_", "ROCKET_"))
    }
    env["SAML_HTTP_BENCH"] = "1"
    env["TOKIO_WORKER_THREADS"] = "3"
    env["ROCKET_WORKERS"] = "3"
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))
        if scenario == "redis":
            path = folder + "/redis"
            redis = stack.enter_context(
                child(
                    "redis-server",
                    "--port",
                    "0",
                    "--unixsocket",
                    path,
                    "--save",
                    "",
                    "--appendonly",
                    "no",
                    "--dir",
                    folder,
                    env=env,
                )
            )
            ready(redis, path)
            env["SAML_REDIS_URL"] = "redis+unix://" + path
        peer = stack.enter_context(child(BINARY, "peer", env=env))
        assert peer.stdout
        metadata = peer.stdout.readline()
        if counted:
            listener = stack.enter_context(socket.socket(socket.AF_UNIX))
            env["COUNTERS"] = folder + "/stats"
            listener.bind(env["COUNTERS"])
            listener.listen()
            listener.settimeout(5)
        mode = "tenants" if scenario == "tenants" else "sp"
        server = stack.enter_context(
            child(RELEASE / "counted" if counted else BINARY, mode, adapter, env=env)
        )
        assert server.stdin
        server.stdin.write(metadata)
        server.stdin.close()
        ready(server, ("127.0.0.1", 14980))
        stream = None
        if counted:
            sock = stack.enter_context(listener.accept()[0])
            sock.settimeout(5)
            stream = stack.enter_context(sock.makefile("rw"))
        pool = stack.enter_context(ThreadPoolExecutor(concurrency))
        clients = [
            HTTPConnection("127.0.0.1", 14980, timeout=5) for _ in range(concurrency)
        ]
        for client in clients:
            stack.callback(client.close)
        rounds = []
        result = {"samples": rounds}
        for size in [WARMUP] + [COUNT] * ROUNDS:
            flows = [
                Flow(("alpha", "beta")[i % 2] if mode == "tenants" else "saml")
                for i in range(size)
            ]
            sample = {}
            for phase in (
                ["login"]
                if mode == "tenants"
                else ["login", "acs", "account", "logout", "slo", "revoked"]
            ):
                if stream and scenario == "redis":
                    before = redis_stats(path)
                sample[phase] = batch(pool, clients, flows, phase, stream)
                if stream and scenario == "redis":
                    stats = redis_stats(path)
                    evals = stats["evals"] - before["evals"]
                    if phase == "login" and evals != size:
                        raise ValueError(
                            f"expected {size} Redis login scripts, got {evals}"
                        )
                    sample[phase]["redis_connections"] = (
                        stats["connections"] - before["connections"] - 1
                    )
                if phase in ("login", "logout"):
                    exchange(peer, flows, phase)
                if phase == "acs":
                    saved = [flow.cookie for flow in flows]
                if phase == "slo":
                    for flow, cookie in zip(flows, saved, strict=True):
                        flow.cookie = cookie
            if mode == "sp":
                request(clients[0], Flow("saml"), "empty")
            if size == WARMUP:
                if stream:
                    result.update(
                        warm_rss_B=rss(server.pid), warm_live_B=counters(stream)[0]
                    )
            else:
                rounds.append(sample)
        for client in clients:
            client.close()
        if stream:
            time.sleep(0.1)
            result.update(
                drained_rss_B=rss(server.pid), drained_live_B=counters(stream)[0]
            )
            if scenario == "redis":
                result["redis"] = redis_stats(path)
        server.kill()
        _, status, usage = os.wait4(server.pid, 0)
        server.returncode = os.waitstatus_to_exitcode(status)
        if not stream:
            result["process_cpu_ms"] = round(
                (usage.ru_utime + usage.ru_stime) * 1000, 2
            )
        else:
            result["peak_rss_B"] = usage.ru_maxrss * (
                1 if sys.platform == "darwin" else 1024
            )
        return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", choices=ADAPTERS)
    parser.add_argument("--scenario", choices=SCENARIOS)
    parser.add_argument("--concurrency", type=int, choices=[1, 8])
    parser.add_argument("--output", type=Path, default=Path("target/http.json"))
    args = parser.parse_args()
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", 14980))
    build()
    rows = []
    report = {
        "command": "python3 " + " ".join(sys.argv),
        "revision": output("git", "rev-parse", "HEAD"),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "cpu": output("sysctl", "-n", "machdep.cpu.brand_string")
        if sys.platform == "darwin"
        else platform.machine(),
        "profile": "release",
        "python": platform.python_version(),
        "rust": output("rustc", "-V"),
        "redis": output("redis-server", "--version")
        if args.scenario in (None, "redis")
        else None,
        "warmup": WARMUP,
        "operations": COUNT,
        "rounds": ROUNDS,
        "drain_ms": 100,
        "rows": rows,
    }
    for adapter in ADAPTERS:
        if args.adapter and adapter != args.adapter:
            continue
        for scenario in SCENARIOS:
            if args.scenario and scenario != args.scenario:
                continue
            for c in [args.concurrency] if args.concurrency else [1, 8]:
                print(adapter, scenario, c, flush=True)
                rows.append(
                    {
                        "adapter": adapter,
                        "scenario": scenario,
                        "concurrency": c,
                        "latency": measure(adapter, scenario, c, False),
                        "memory": measure(adapter, scenario, c, True),
                    }
                )
    args.output.write_text(json.dumps(report, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    main()
