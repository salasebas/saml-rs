"""Combine per-process medians and allocation counts without mixing builds."""

import csv
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from statistics import median

from compare import result_order

GAMLASTAN_CONTROLS = {
    "reject/base64-decode": "reject/base64",
    "reject/signature-verify": "reject/signature",
}

JAVA_CASES = {
    "parseRsa": "parse/rsa",
    "parseGroups100": "parse/groups-100",
    "parseGroups500": "parse/groups-500",
    "parseAndVerifyRsa": "verify/rsa",
    "parseAndVerifyGroups100": "verify/groups-100",
    "parseAndVerifyGroups500": "verify/groups-500",
    "metadataAggregate": "metadata/aggregate-1000",
    "loadPrivateKey": "keys/private",
    "loadCertificate": "keys/cert",
    "signQuery": "crypto/sign",
    "verifyQuery": "crypto/verify",
    "decodeBase64": "binding/base64",
    "deflate": "binding/deflate",
    "inflate": "binding/inflate",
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
    peaks: list[int] = field(default_factory=list)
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
    for path in directory.glob("*heap.log"):
        for line in path.read_text().splitlines():
            if line.startswith("heap,"):
                _, name, count, size, *peak = line.split(",")
                sample = results["default", name]
                sample.peaks.extend(map(int, peak))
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


def write_summary(directory: Path) -> None:
    results: Results = defaultdict(Samples)
    rust(directory, results)
    if (directory / "go.log").exists():
        crewjam(directory / "go.log", results)
    if (directory / "opensaml.json").exists():
        opensaml(directory / "opensaml.json", results)
    path = directory / "summary.csv"
    with path.open("w", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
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
                "peak_net_bytes_per_op",
            ]
        )
        for build, name in sorted(results, key=result_order):
            sample = results[build, name]
            case, library = name.rsplit("/", 1)
            reference = (
                GAMLASTAN_CONTROLS.get(case, case) if library == "gamlastan" else case
            )
            if not sample.ns or ("default", f"{reference}/saml-rs") not in results:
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
                    median(sample.peaks) if sample.peaks else "",
                ]
            )
    print(path)


if __name__ == "__main__":
    write_summary(Path(sys.argv[1]))
