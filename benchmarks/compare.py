"""Render the published default builds side by side from summary.csv."""

import csv
from collections import defaultdict
from pathlib import Path

LIBRARIES = {
    "saml-rs": "saml-rs",
    "gamlastan": "Gamlastan",
    "crewjam": "Crewjam",
    "opensaml": "OpenSAML",
}
STAGES = {
    "login": "Complete login",
    "finish": "Receive a response",
    "issue": "Issue a response",
}
CASES = {
    "rsa": "RSA",
    "groups-100": "100 groups",
    "groups-500": "500 groups",
    "signed-request": "Signed request",
    "two-signatures": "Two signatures",
    "two-signatures-groups-500": "Two signatures, 500 groups",
    "encrypted-assertion": "Encrypted assertion",
    "encrypted-groups-500": "Encrypted assertion, 500 groups",
    "ecdsa-p256": "ECDSA P-256",
}


def result_order(key: tuple[str, str]) -> tuple[bool, int, int, str, str, int]:
    build, name = key
    operation, library = name.rsplit("/", 1)
    stage, _, case = operation.partition("/")
    stages = [*STAGES, "request", "redirect", "receive", "post", "logout", "reject"]
    cases = list(CASES)
    return (
        build != "default",
        stages.index(stage) if stage in stages else len(stages),
        cases.index(case) if stage in STAGES and case in cases else len(cases),
        operation,
        build,
        list(LIBRARIES).index(library),
    )


def comparison(path: Path) -> str:
    rows: dict[str, dict[str, dict[str, str]]] = defaultdict(dict)
    with path.open(newline="") as file:
        for row in csv.DictReader(file):
            if row["build"] == "default":
                rows[row["operation"]][row["library"]] = row

    lines = [
        "# Library comparison",
        "",
        "Median time in **microseconds per operation** for default builds. Lower is faster.",
        "A dash means the library has no measurement. The adapters do different work.",
        "See [comparison limits](../README.md#read-the-results) and [ranges and all builds](summary.csv).",
        "",
        "[Login](#complete-login) · [Receipt](#receive-a-response) · [Issuance](#issue-a-response) · [Other operations](#other-operations) · [Rust memory](#rust-memory)",
    ]
    sections: dict[str, list[str]] = defaultdict(list)
    for operation, measurements in rows.items():
        if len(measurements) > 1:
            stage = operation.partition("/")[0]
            sections[STAGES.get(stage, "Other operations")].append(operation)

    for title, operations in sections.items():
        libraries = [
            lib for lib in LIBRARIES if any(lib in rows[op] for op in operations)
        ]
        lines.extend(
            [
                "",
                f"## {title}",
                "",
                "| Case (µs/op) | "
                + " | ".join(LIBRARIES[lib] for lib in libraries)
                + " |",
                "| --- |" + " ---: |" * len(libraries),
            ]
        )
        for operation in operations:
            stage, _, case = operation.partition("/")
            label = CASES.get(case, case) if stage in STAGES else f"`{operation}`"
            values = [
                f"{float(rows[operation][lib]['median_ns']) / 1000:,.2f}"
                if lib in rows[operation]
                else "—"
                for lib in libraries
            ]
            lines.append(f"| {label} | " + " | ".join(values) + " |")

    lines.extend(
        [
            "",
            "## Rust memory",
            "",
            "Cumulative bytes include freed allocations. Peak counts the largest increase in live heap on the measured thread.",
        ]
    )
    for metric, title in [
        ("bytes_allocated_per_op", "Cumulative bytes per operation"),
        ("peak_net_bytes_per_op", "Peak heap growth in bytes per operation"),
        ("allocations_per_op", "Allocations per operation"),
    ]:
        lines.extend(
            [
                "",
                "<details>",
                f"<summary>{title}</summary>",
                "",
                "| Operation | saml-rs | Gamlastan |",
                "| --- | ---: | ---: |",
            ]
        )
        for operations in sections.values():
            for operation in operations:
                pair = rows[operation]
                if "gamlastan" in pair and "saml-rs" in pair:
                    values = [
                        f"{int(pair[lib][metric]):,}"
                        for lib in ("saml-rs", "gamlastan")
                    ]
                    lines.append(f"| `{operation}` | " + " | ".join(values) + " |")
        lines.extend(["", "</details>"])
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    data = Path(__file__).parent / "data"
    (data / "README.md").write_text(comparison(data / "summary.csv"))
