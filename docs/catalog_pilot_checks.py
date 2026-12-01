"""Run catalog pilot acceptance checks with Python 3.9+. Pack and explain modes also need PyYAML."""
import argparse
import json
import zipfile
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


def expanded(baseline, pack):
    # PyYAML is only used by this independent legacy oracle. The product build uses YamlDotNet.
    import yaml
    def rows(path):
        return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    rules = baseline / "rules"
    original = [(path.relative_to(rules).as_posix(), row)
                for path in sorted((rules / "code").rglob("*.yml"))
                for row in rows(path)]
    with zipfile.ZipFile(pack) as archive:
        def read(name):
            return json.loads(archive.read(name))
        manifest = read("manifest.json")
        guides = read("guidance.json")
        expanded_rows = {row["id"]: {**row, **guides[row["id"]]}
                         for name in archive.namelist() if name.startswith("rules/")
                         for row in read(name)}
        actual = [(item["source"], expanded_rows[item["id"]]) for item in manifest["rules"]]
        if actual != original or len(actual) != len(expanded_rows):
            raise ValueError("expanded catalog differs from original ordered YAML definitions")
        if read("relations.json") != rows(rules / "relations/security-paths.yml"):
            raise ValueError("expanded relationships differ from original YAML")
        if read("questions.json") != json.loads((baseline / "Mehscan/Contracts/review-questions.json").read_bytes()):
            raise ValueError("rendered questions differ from original contract")
    print(f"PASS: {len(actual)} ordered rules, all relationship fields and rendered questions")


def invoke(executable, args):
    run = subprocess.run([str(executable.resolve()), *map(str, args)],
                         check=True, stdout=subprocess.PIPE, timeout=120)
    return json.loads(run.stdout)


def explanations(baseline, executable):
    import yaml
    def load(path):
        return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)

    relation_path = Path("rules/relations/security-paths.yml")
    relations = load(baseline / relation_path)
    links = {}
    for row in relations:
        result = invoke(executable, ["catalog", "explain", row["id"]])
        if result != {"source": relation_path.as_posix(), "relation": row}:
            raise ValueError(f"expanded relationship differs for {row['id']}")
        for role in ("source", "sink", "protection"):
            if role not in row:
                continue
            spec = row[role]
            for capability in spec.get("capabilities", [spec.get("capability")]):
                links.setdefault(capability, []).append({"id": row["id"], "role": role})

    count = 0
    for path in sorted((baseline / "rules/code").rglob("*.yml")):
        for row in load(path):
            result = invoke(executable, ["catalog", "explain", row["id"]])
            if (result["source"] != path.relative_to(baseline).as_posix() or
                    {**result["rule"], **result["guidance"]} != row or
                    result["relations_by_capability"] != links.get(row["capability"], [])):
                raise ValueError(f"expanded rule or relationship membership differs for {row['id']}")
            if (result["registered_language_pass"] is None) != (row["language"] in {"kotlin", "php"}):
                raise ValueError(f"unexpected language pass for {row['id']}")
            count += 1
    print(f"PASS: catalog explain reproduced {count} rules and {len(relations)} relationships")


def parity(baseline, candidate):
    with tempfile.TemporaryDirectory(prefix="mehscan-catalog-") as temp:
        root = Path(temp, "source")
        root.mkdir()
        (root / "Catalog.cs").write_text(
            "using System;\nusing System.Data.SqlClient;\n"
            "using Microsoft.AspNetCore.Mvc;\nclass Catalog : Controller {\n"
            "[HttpGet] public void Browse([FromQuery] string query, Func<string> provider) {\n"
            "_ = new SqlCommand(query);\nstring statement = provider();\n"
            "_ = new SqlCommand(statement);\n_ = new SqlCommand(statement);\n"
            "_ = new SqlCommand(\"select title from books\");\n} }\n", encoding="utf-8")
        (root / "Boundaries.cs").write_text("""using System.DirectoryServices.Protocols;
using System.IO;
using System.IO.Compression;
using Microsoft.Security.Application;
class Boundaries {
    void Observe(ZipArchiveEntry entry, string path, string value) {
        _ = File.ReadAllText(path);
        File.WriteAllText(path, value);
        entry.ExtractToFile(Path.Combine(path, entry.FullName));
        _ = new SearchRequest(Encoder.LdapDistinguishedNameEncode(value), Encoder.LdapFilterEncode(value), SearchScope.Base);
        _ = new SearchRequest(Encoder.LdapFilterEncode(value), value, SearchScope.Base);
    }
}
""", encoding="utf-8")
        for args in (["scan", root, "--format", "json"],
                     ["investigate", "review-jobs", root, "--limit", "100"]):
            old = invoke(baseline, args)
            new = invoke(candidate, args)
            if args[0] == "scan":
                if not old.get("security_paths") or not any(
                    row.get("capability") == "database_query" for row in old["evidence"]
                ):
                    raise ValueError("baseline fixture must yield SQL evidence and a path")
                ids = [row["rule_id"] for row in old["evidence"]]
                for expected in ("csharp-filesystem-read", "csharp-filesystem-write",
                                 "csharp-zip-entry-extract-to-file", "csharp-ldap-search-request-filter",
                                 "csharp-ldap-search-request-dn", "csharp-antixss-filter-applied-to-ldap-filter",
                                 "csharp-antixss-dn-applied-to-ldap-dn"):
                    if expected not in ids:
                        raise ValueError(f"baseline fixture missing {expected}")
                if ids.count("csharp-antixss-dn-applied-to-ldap-dn") != 1:
                    raise ValueError("a filter encoder must not discharge the second DN role")
            else:
                observations = old.get("observation_reviews", [])
                if not old.get("reviews") or len({row["id"] for row in observations}) < 2:
                    raise ValueError("baseline fixture must yield a path review and two distinct observations")
            # Object key order is immaterial for these JSON reports. Preserve array order,
            # IDs, offsets, text and every field. Wire-byte checks are a separate gate.
            compare(args[0], json.dumps(old, sort_keys=True, indent=2),
                    json.dumps(new, sort_keys=True, indent=2))
            print(f"PASS: {args[0]} baseline/candidate equality")

        inventory = Path(temp, "inventory")
        invoke(baseline, ["investigate", "review-inventory", root, "--output", inventory])
        args = ["investigate", "review-inventory-list", "--inventory", inventory, "--selection", "value"]
        selected = invoke(baseline, args)["entries"]
        if not selected:
            raise ValueError("expected at least one Value review")
        ids = ",".join(row["review_id"] for row in selected)
        for binary, label in ((baseline, "before"), (candidate, "after")):
            invoke(binary, ["investigate", "review-bundles", root, "--inventory", inventory,
                            "--review-ids", ids, "--output", Path(temp, label)])
        def wire_files(label):
            directory = Path(temp, label)
            files = list((directory / "requests").glob("*.json"))
            if not files:
                raise ValueError("no selected review requests produced")
            files.append(directory / "input-binding.json")
            return {p.relative_to(directory): p.read_bytes() for p in files}
        if wire_files("before") != wire_files("after"):
            raise ValueError("saved-inventory bundle requests or input bindings differ")
        print("PASS: baseline inventory readback, selected request bytes and bindings")

        cache_file = inventory / "scan-cache.json"
        cache = json.loads(cache_file.read_bytes())
        cache["rule_catalog_revision"] = "incompatible-catalog"
        cache_file.write_text(json.dumps(cache), encoding="utf-8")
        rejected = subprocess.run([str(candidate.resolve()), "investigate", "review-bundles",
                                   str(root), "--inventory", str(inventory), "--review-ids", ids,
                                   "--output", str(Path(temp, "stale"))],
                                  capture_output=True, text=True, timeout=120)
        if rejected.returncode == 0 or "Rule catalog changed" not in rejected.stderr:
            raise ValueError("candidate must reject a stale catalog revision before preparing work")
        print("PASS: incompatible catalog inventory rejected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["contracts", "pack", "cli", "explain"])
    parser.add_argument("baseline", type=Path, help="baseline checkout or CLI executable")
    parser.add_argument("candidate", type=Path, help="candidate checkout, pack ZIP, or CLI executable")
    args = parser.parse_args()
    if args.mode == "contracts":
        contracts(args.baseline, args.candidate)
    elif args.mode == "pack":
        expanded(args.baseline, args.candidate)
    elif args.mode == "explain":
        explanations(args.baseline, args.candidate)
    else:
        parity(args.baseline, args.candidate)
