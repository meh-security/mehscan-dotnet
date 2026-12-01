"""Run catalog pilot acceptance checks with Python 3.9+ (standard library)."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from difflib import unified_diff


def compare(label, before, after):
    if before == after:
        return
    diff = unified_diff(before.splitlines(), after.splitlines(),
                        fromfile="baseline", tofile="candidate", lineterm="")
    raise ValueError(label + " differs\n" + "\n".join(diff)[:4000])


def contracts(baseline, candidate):
    for name in ("review-response.schema.json", "triage-contract.json"):
        relative = Path("Mehscan", "Contracts", name)
        old = (baseline / relative).read_bytes()
        new = (candidate / relative).read_bytes()
        if not old or old != new:
            raise ValueError(f"{name}: expected identical, nonempty bytes")
        json.loads(old)
    print("PASS: checked-in response schema and triage contract")


def invoke(executable, args):
    run = subprocess.run([str(executable.resolve()), *map(str, args)],
                         check=True, stdout=subprocess.PIPE, timeout=120)
    return json.loads(run.stdout)


def parity(baseline, candidate):
    with tempfile.TemporaryDirectory(prefix="mehscan-catalog-") as temp:
        root = Path(temp)
        (root / "Catalog.cs").write_text(
            "using System;\nusing System.Data.SqlClient;\n"
            "using Microsoft.AspNetCore.Mvc;\nclass Catalog : Controller {\n"
            "[HttpGet] public void Browse([FromQuery] string query, Func<string> provider) {\n"
            "_ = new SqlCommand(query);\nstring statement = provider();\n"
            "_ = new SqlCommand(statement);\n_ = new SqlCommand(statement);\n"
            "_ = new SqlCommand(\"select title from books\");\n} }\n", encoding="utf-8")
        for args in (["scan", root, "--format", "json"],
                     ["investigate", "review-jobs", root, "--limit", "100"]):
            old = invoke(baseline, args)
            new = invoke(candidate, args)
            if args[0] == "scan":
                if not old.get("security_paths") or not any(
                    row.get("capability") == "database_query" for row in old["evidence"]
                ):
                    raise ValueError("baseline fixture must yield SQL evidence and a path")
            else:
                observations = old.get("observation_reviews", [])
                if not old.get("reviews") or len({row["id"] for row in observations}) < 2:
                    raise ValueError("baseline fixture must yield a path review and two distinct observations")
            # Object key order is immaterial for these JSON reports. Preserve array order,
            # IDs, offsets, text and every field. Wire-byte checks are a separate gate.
            compare(args[0], json.dumps(old, sort_keys=True, indent=2),
                    json.dumps(new, sort_keys=True, indent=2))
            print(f"PASS: {args[0]} baseline/candidate equality")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["contracts", "cli"])
    parser.add_argument("baseline", type=Path, help="checkout for contracts, CLI executable for cli")
    parser.add_argument("candidate", type=Path, help="checkout for contracts, CLI executable for cli")
    args = parser.parse_args()
    if args.mode == "contracts":
        contracts(args.baseline, args.candidate)
    else:
        parity(args.baseline, args.candidate)
