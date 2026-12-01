"""Compare pinned Kotlin source with the Rust release and the .NET port."""
import argparse
import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def invoke(executable, *arguments):
    return json.loads(subprocess.check_output([str(executable), *map(str, arguments)], timeout=180))


def site(row):
    location = row["location"]
    return (row["rule_id"], location["path"], location["start"]["byte_offset"], location["end"]["byte_offset"])


def compare(source, reference, candidate, output):
    evidence = []
    paths = []
    inventories = []
    coverage = []
    for name, cli in (("reference", reference), ("candidate", candidate)):
        arm = output / source.name / name
        arm.mkdir(parents=True, exist_ok=True)
        scan = invoke(cli, "scan", source, "--jobs", 1, "--format", "json")
        if name == "candidate":
            parallel = invoke(cli, "scan", source, "--jobs", 4, "--format", "json")
            if parallel != scan:
                raise ValueError(f"{source.name}: evidence changed between one and four workers")
        inventory = arm / "inventory"
        invoke(cli, "investigate", "review-inventory", source, "--output", inventory)
        overview = json.loads((inventory / "overview.json").read_bytes())
        review = json.loads((inventory / "inventory.json").read_bytes())
        (arm / "scan.json").write_text(json.dumps(scan, indent=2) + "\n", encoding="utf-8")
        observed = {row["id"]: row for row in scan.get("evidence", []) if row["rule_id"].startswith("kotlin-")}
        evidence.append({site(row): row.get("captures", {}) for row in observed.values()})
        paths.append({(site(observed[row["source_evidence_id"]]), site(observed[row["sink_evidence_id"]]), row["state"])
                      for row in scan.get("security_paths", [])
                      if row["source_evidence_id"] in observed and row["sink_evidence_id"] in observed})
        inventories.append(dict(value=overview["value_active_count"], comprehensive=overview["review_count"],
                                deferred=overview["value_deferred_count"], admission=review.get("admission_audit", {}),
                                reviews=[(row["path"], row["line"], row["rule_id"], row["review_kind"],
                                          (row.get("value_hint") or {}).get("reason")) for row in review["entries"]]))
        coverage.append(scan["coverage"]["languages"].get("kotlin", {}))

    old, new = evidence
    a, b = paths
    return dict(source=source.name, coverage=coverage, evidence=[len(old), len(new)],
                matched_sites=len(old.keys() & new.keys()),
                capture_differences=sorted(key for key in old.keys() & new.keys() if old[key] != new[key]),
                missing_sites=sorted(old.keys() - new.keys()), added_sites=sorted(new.keys() - old.keys()),
                paths=[len(a), len(b)], matched_paths=len(a & b),
                missing_paths=sorted(a - b), added_paths=sorted(b - a), queues=inventories)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--project", action="append", type=Path, default=[])
    args = parser.parse_args()
    sources = sorted(p for p in args.fixtures.glob("kotlin-*") if p.is_dir()) + args.project
    if not sources or args.output.exists() or len({p.name for p in sources}) != len(sources):
        parser.error("Supply distinct fixture/project names and a new output directory")
    args.output.mkdir(parents=True)
    with ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
        results = list(pool.map(lambda source: compare(source.resolve(), args.reference.resolve(),
                            args.candidate.resolve(), args.output.resolve()), sources))
    (args.output / "comparison.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    for row in results:
        print(row["source"], "evidence", row["evidence"], "paths", row["paths"],
              "Value", [arm["value"] for arm in row["queues"]],
              "Comprehensive", [arm["comprehensive"] for arm in row["queues"]],
              "Value deferred", [arm["deferred"] for arm in row["queues"]])


if __name__ == "__main__":
    main()
