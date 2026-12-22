"""Run the Rust suites one process at a time, with optional Go and Java peers."""

import argparse
import json
import os
import subprocess
from datetime import datetime
from pathlib import Path

from summary import write_summary

HERE = Path(__file__).resolve().parent
CARGO = ["cargo", "bench", "--locked"]
COMPONENTS = [
    "tests::benchmarks::components",
    "tests::benchmarks::aggregate::aggregate_components",
    "tests::benchmarks::aggregate::aggregate_structured_attributes",
    "--ignored",
    "--exact",
    "--test-threads=1",
    "--show-output",
]


def settings(quick: bool) -> list[str]:
    return [
        "--noplot",
        "--warm-up-time",
        "0.05" if quick else "0.3",
        "--measurement-time",
        "0.2" if quick else "1",
        "--sample-size",
        "12" if quick else "30",
        "--nresamples",
        "1000" if quick else "5000",
    ]


def run(log: Path, command: list[str], cwd: Path = HERE, **env: Path) -> None:
    print(f"{log.name}  {' '.join(command)}", flush=True)
    with log.open("w") as output:
        subprocess.run(
            command,
            cwd=cwd,
            env=os.environ | {k: str(v) for k, v in env.items()},
            stdout=output,
            stderr=subprocess.STDOUT,
            check=True,
        )


def component_heap(directory: Path) -> None:
    """Link the counter only into a separate optimized library test executable."""

    def artifacts(args: list[str], cwd: Path, name: str) -> list[dict]:
        build = subprocess.run(
            ["cargo", *args], cwd=cwd, stdout=subprocess.PIPE, text=True, check=True
        )
        return [
            item
            for line in build.stdout.splitlines()
            if (item := json.loads(line)).get("target", {}).get("name") == name
            and item["reason"] == "compiler-artifact"
        ]

    flags = ["--locked", "--message-format=json"]
    [counter] = artifacts(
        ["bench", *flags, "--features", "allocations", "--no-run"],
        HERE,
        "allocation_counter",
    )
    [library] = [file for file in counter["filenames"] if file.endswith(".rlib")]
    [test] = artifacts(
        [
            "rustc",
            *flags,
            "--profile",
            "bench",
            "-p",
            "saml-rs",
            "--lib",
            "--",
            "--cfg",
            "saml_bench_allocations",
            "--extern",
            f"allocation_counter={library}",
        ],
        HERE.parent,
        "saml_rs",
    )
    run(
        directory / "component-heap.log",
        [test["executable"], *COMPONENTS],
        HERE.parent,
        SAML_BENCH_CORPUS=directory / "corpus",
    )


def rust(directory: Path, rounds: int, variants: bool, quick: bool) -> None:
    builds: dict[str, list[str]] = {"default": []}
    if variants:
        builds["rustcrypto"] = ["--no-default-features", "--features", "rustcrypto"]
        builds["aws-lc"] = ["--no-default-features", "--features", "aws-lc"]
        builds["mimalloc"] = ["--features", "mimalloc"]

    run(
        directory / "heap.log",
        [*CARGO, "--features", "allocations", "--", "--test"],
        SAML_BENCH_CORPUS=directory / "corpus",
    )
    component_heap(directory)
    for name, flags in builds.items():
        run(directory / f"check-{name}.log", [*CARGO, *flags, "--", "--test"])

    order = list(builds)
    for index in range(1, rounds + 1):
        for name in order:
            args = [*CARGO, *builds[name], "--", *settings(quick)]
            if name == "mimalloc":
                args.append("/saml-rs$")
            run(
                directory / f"{name}-{index}.log",
                args,
                CRITERION_HOME=directory / name / str(index),
            )
        order = order[1:] + order[:1]

    components = ["cargo", "test", "--release", "--locked", "-p", "saml-rs", "--lib"]
    for name in ["default", "rustcrypto", "aws-lc"]:
        if name in builds:
            flags = (
                []
                if name == "default"
                else ["--no-default-features", "--features", f"crypto-{name}"]
            )
            run(
                directory / f"internal-{name}.log",
                [*components, *flags, "--", *COMPONENTS],
                HERE.parent,
                SAML_BENCH_CORPUS=directory / "corpus",
            )


def crewjam(directory: Path, quick: bool) -> None:
    run(
        directory / "go.log",
        [
            "go",
            "test",
            "-mod=readonly",
            "-run",
            "^$",
            "-bench",
            ".",
            "-benchmem",
            "-count=3" if quick else "-count=5",
            "-benchtime=300ms" if quick else "-benchtime=1s",
        ],
        HERE / "crewjam",
        SAML_BENCH_CORPUS=directory / "corpus",
    )


def opensaml(directory: Path, quick: bool) -> None:
    project = HERE / "opensaml"
    run(
        directory / "maven.log",
        [
            "mvn",
            "compile",
            "dependency:build-classpath",
            "-Dmdep.outputFile=target/classpath",
        ],
        project,
    )
    classpath = (project / "target/classpath").read_text().strip()
    run(
        directory / "java.log",
        [
            "java",
            "-cp",
            f"target/classes{os.pathsep}{classpath}",
            "org.openjdk.jmh.Main",
            "-foe",
            "true",
            "-f",
            "2" if quick else "3",
            "-wi",
            "3" if quick else "5",
            "-w",
            "500ms" if quick else "1s",
            "-i",
            "3" if quick else "5",
            "-r",
            "500ms" if quick else "1s",
            "-jvmArgs",
            "-Xms512m -Xmx512m",
            "-prof",
            "gc",
            "-rf",
            "json",
            "-rff",
            str(directory / "opensaml.json"),
        ],
        project,
        SAML_BENCH_CORPUS=directory / "corpus",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--rounds", type=int, default=3, help="Criterion runs per build"
    )
    parser.add_argument(
        "--variants",
        action="store_true",
        help="include allocator and provider comparisons",
    )
    parser.add_argument("--crewjam", action="store_true", help="run the Go benchmarks")
    parser.add_argument(
        "--opensaml", action="store_true", help="run the Java benchmarks"
    )
    parser.add_argument(
        "--quick", action="store_true", help="shorten sampling for local comparisons"
    )
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    directory = HERE / "target" / datetime.now().strftime("run-%Y%m%d-%H%M%S")
    directory.mkdir(parents=True)
    print(directory, flush=True)
    rust(directory, args.rounds, args.variants, args.quick)
    if args.crewjam:
        crewjam(directory, args.quick)
    if args.opensaml:
        opensaml(directory, args.quick)
    write_summary(directory)


if __name__ == "__main__":
    main()
