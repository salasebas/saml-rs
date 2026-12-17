"""Combine per-process medians and allocation counts without mixing builds."""

import csv
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from statistics import median

JAVA_CASES = {
    "metadataIdp": "metadata/idp",
    "metadataSp": "metadata/sp",
    "parseOneSignature": "parse/signatures-1",
    "parseTwoSignatures": "parse/signatures-2",
    "parseAndVerifyOneSignature": "verify/signatures-1",
    "parseAndVerifyTwoSignatures": "verify/signatures-2",
}


@dataclass
class Samples:
    ns: list[float] = field(default_factory=list)
    allocated: list[float] = field(default_factory=list)
    allocations: list[int] = field(default_factory=list)


type Results = defaultdict[tuple[str, str], Samples]


def rust(directory: Path, results: Results) -> None:
    for path in directory.glob("*/*/*/new/benchmark.json"):
        build = path.relative_to(directory).parts[0]
        name = json.loads(path.read_text())["full_id"]
        estimates = json.loads(path.with_name("estimates.json").read_text())
        results[build, name].ns.append(estimates["median"]["point_estimate"])
    for path in directory.glob("internal-*.log"):
        build = path.stem.removeprefix("internal-")
        for line in path.read_text().splitlines():
            if line.startswith("internal,"):
                _, name, ns = line.split(",")
                results[build, name].ns.append(float(ns))
    for line in (directory / "heap.log").read_text().splitlines():
        if line.startswith("heap,"):
            _, name, count, size = line.split(",")
            sample = results["default", name]
            sample.allocations.append(int(count))
            sample.allocated.append(int(size))


def crewjam(path: Path, results: Results) -> None:
    for line in path.read_text().splitlines():
        if line.startswith("BenchmarkSSO/"):
            name, _, ns, _, size, _, count, _ = line.split()
            case = name.removeprefix("BenchmarkSSO/")
            if ("default", f"{case}/saml-rs") not in results:
                case = re.sub(r"-\d+$", "", case)
            sample = results["default", f"{case}/crewjam"]
            sample.ns.append(float(ns))
            sample.allocations.append(int(count))
            sample.allocated.append(float(size))


def opensaml(path: Path, results: Results) -> None:
    for row in json.loads(path.read_text()):
        case = JAVA_CASES[row["benchmark"].split(".")[-1]]
        sample = results["default", f"{case}/opensaml"]
        primary = row["primaryMetric"]
        if primary["scoreUnit"] != "us/op":
            raise ValueError(f"Unexpected time unit in {path}")
        sample.ns.extend(median(fork) * 1000 for fork in primary["rawData"])
        allocation = row["secondaryMetrics"]["gc.alloc.rate.norm"]
        sample.allocated.extend(median(fork) for fork in allocation["rawData"])


def write_markdown(directory: Path, results: Results) -> None:
    libraries = ["saml-rs", "gamlastan", "crewjam", "opensaml"]
    lines = [
        "# SAML operation timings",
        "",
        "Median milliseconds per operation (1,000 ms = 1 second). Parentheses show",
        "the minimum and maximum across runs or batches. A dash means no",
        "comparable measurement. Components overlap with complete flows.",
        "",
        "See the [inputs, environment and comparison limits](README.md).",
    ]
    groups = {
        "Local exchanges": "login logout artifact name-id-management",
        "Requests and responses": "redirect request receive issue finish post reject",
        "Metadata, storage and other protocols": "metadata cache pending discovery attribute-query",
        "Individual components": "binding parse verify xml keys crypto",
    }
    cases = {name.rsplit("/", 1)[0] for build, name in results if build == "default"}
    for title, prefixes in groups.items():
        rows = sorted(case for case in cases if case.split("/")[0] in prefixes.split())
        cases.difference_update(rows)
        lines.extend(
            [
                "",
                f"## {title}",
                "",
                "| Operation | saml-rs | Gamlastan | Crewjam | OpenSAML |",
                "| --- | ---: | ---: | ---: | ---: |",
            ]
        )
        for case in rows:
            cells = [f"`{case}`"]
            for library in libraries:
                sample = results.get(("default", f"{case}/{library}"))
                if sample is None:
                    cells.append("—")
                    continue
                values = [ns / 1_000_000 for ns in sample.ns]
                digits = 6 if median(values) < 0.01 else 3
                cell = f"{median(values):.{digits}f}"
                if len(values) > 1:
                    cell += f" ({min(values):.{digits}f}–{max(values):.{digits}f})"
                cells.append(cell)
            lines.append("| " + " | ".join(cells) + " |")
    if cases:
        raise ValueError(f"Unclassified benchmark cases: {sorted(cases)}")
    (directory / "RESULTS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_summary(directory: Path) -> None:
    results: Results = defaultdict(Samples)
    rust(directory, results)
    if (directory / "go.log").exists():
        crewjam(directory / "go.log", results)
    if (directory / "opensaml.json").exists():
        opensaml(directory / "opensaml.json", results)
    path = directory / "summary.csv"
    with path.open("w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(
            [
                "operation",
                "library",
                "build",
                "samples",
                "median_ns",
                "min_ns",
                "max_ns",
                "allocations_per_op",
                "bytes_allocated_per_op",
            ]
        )
        for (build, name), sample in sorted(results.items()):
            case, library = name.rsplit("/", 1)
            if not sample.ns or ("default", f"{case}/saml-rs") not in results:
                raise ValueError(f"Missing timing for {build} {case}")
            writer.writerow(
                [
                    case,
                    library,
                    build,
                    len(sample.ns),
                    median(sample.ns),
                    min(sample.ns),
                    max(sample.ns),
                    median(sample.allocations) if sample.allocations else "",
                    median(sample.allocated) if sample.allocated else "",
                ]
            )
    write_markdown(directory, results)
    print(path)


if __name__ == "__main__":
    write_summary(Path(sys.argv[1]))
