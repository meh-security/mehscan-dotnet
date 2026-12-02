"""Run catalog pilot acceptance checks with Python 3.9+. Pack and explain modes also need PyYAML."""
import argparse
import hashlib
import json
import os
import shutil
import zipfile
import subprocess
import tempfile
from pathlib import Path
from difflib import unified_diff
from concurrent.futures import ThreadPoolExecutor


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


def layout(baseline, candidate):
    with zipfile.ZipFile(baseline) as before, zipfile.ZipFile(candidate) as after:
        old = json.loads(before.read("manifest.json"))
        new = json.loads(after.read("manifest.json"))
        for field in ("version", "revision", "sha256"):
            if old[field] != new[field]:
                raise ValueError(f"catalog manifest {field} changed")
        if set(before.namelist()) != set(after.namelist()):
            raise ValueError("catalog entries changed")
        for name in before.namelist():
            if name != "manifest.json" and before.read(name) != after.read(name):
                raise ValueError(f"catalog section {name} changed")
        def identity(members):
            return [{key: value for key, value in row.items() if key not in ("source", "capability")}
                    for row in members]
        if identity(old["rules"]) != identity(new["rules"]):
            raise ValueError("ordered catalog membership changed")
        rules = {row["id"]: row["capability"] for name in new["sha256"] if name.startswith("rules/")
                 for row in json.loads(after.read(name))}
        if any(row["capability"] != rules[row["id"]] for row in new["rules"]):
            raise ValueError("manifest capability differs from its expanded rule")
        ids = {row["id"] for row in json.loads(after.read("relations.json"))}
        if new["relation_sources"].keys() != ids:
            raise ValueError("relation source paths do not cover exactly the expanded relationships")
    print(f"PASS: {len(rules)} ordered rules, {len(ids)} ordered relationships, all payload bytes and semantic revision")


def invoke(executable, args, env=None):
    run = subprocess.run([str(executable.resolve()), *map(str, args)],
                         check=True, stdout=subprocess.PIPE, timeout=120, env=env)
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
            if row["language"] == "kotlin" and result["registered_language_pass"] != "KotlinScanner":
                raise ValueError(f"unexpected Kotlin pass for {row['id']}")
            count += 1
    print(f"PASS: catalog explain reproduced {count} rules and {len(relations)} relationships")


def check_inventory_refused(executable, root, inventory, ids, output, catalog=None):
    prefix = ["--catalog", str(catalog)] if catalog is not None else []
    rejected = subprocess.run([str(executable.resolve()), *prefix, "investigate", "review-bundles",
                               str(root), "--inventory", str(inventory), "--review-ids", ids,
                               "--output", str(output)], capture_output=True, text=True, timeout=120)
    if rejected.returncode == 0 or "Rule catalog changed" not in rejected.stderr or output.exists():
        raise ValueError("candidate must reject a stale catalog revision before preparing work")


def bound_requests(directory, inventory):
    binding = json.loads((directory / "input-binding.json").read_bytes())
    summary = json.loads((inventory / "inventory.json").read_bytes())
    if binding["input_fingerprint"] != summary["input_fingerprint"] or binding["source_fingerprint"] != summary["source_fingerprint"]:
        raise ValueError("request binding must name its own inventory and source fingerprints")
    requests = {}
    for path in (directory / "requests").glob("*.json"):
        data = path.read_bytes()
        request = json.loads(data)
        if request["identity_catalog"].pop("inventory_input_fingerprint") != binding["input_fingerprint"]:
            raise ValueError("request must bind to its own inventory")
        request.pop("job_fingerprint")
        request.pop("bundle_fingerprint")
        ids = tuple(request["review_ids"])
        if ids in requests:
            raise ValueError("duplicate request membership")
        requests[ids] = request
        if binding["requests"].pop(path.name) != hashlib.sha256(data).hexdigest():
            raise ValueError("request digest mismatch")
    if not requests or binding["requests"]:
        raise ValueError("incomplete request binding")
    return requests


def check_rebuilt_inventory(executable):
    with tempfile.TemporaryDirectory(prefix="mehscan-catalog-ci-") as temp:
        work = Path(temp)
        source = work / "source"
        source.mkdir()
        (source / "Catalog.cs").write_text(
            """using Microsoft.AspNetCore.Mvc;
using System.Data.SqlClient;
class Catalog : ControllerBase {
    [HttpGet] public void Browse([FromQuery] string query, System.Func<string> provider) {
        _ = new SqlCommand(query);
        _ = new SqlCommand(provider());
    }
}
""", encoding="utf-8")
        inventory = work / "inventory"
        invoke(executable, ["investigate", "review-inventory", source, "--output", inventory])

        def prepare(inventory, policy, stage):
            args = ["investigate", "review-inventory-list", "--selection", policy, "--inventory", inventory]
            selected = invoke(executable, args)["entries"]
            if not selected:
                raise ValueError(f"{policy} fixture must select at least one question")
            ids = ",".join(row["review_id"] for row in selected)
            output = work / f"{policy}-{stage}"
            invoke(executable, ["investigate", "review-bundles", source, "--inventory", inventory,
                                "--review-ids", ids, "--output", output])
            return ids, selected, bound_requests(output, inventory)

        policies = ("value", "comprehensive")
        original = {policy: prepare(inventory, policy, "original") for policy in policies}
        cache_file = inventory / "scan-cache.json"
        cache = json.loads(cache_file.read_bytes())
        revision = cache["rule_catalog_revision"]
        if not revision:
            raise ValueError("fixture inventory must include its catalog revision")
        cache["rule_catalog_revision"] = "incompatible-catalog"
        cache_file.write_text(json.dumps(cache), encoding="utf-8")
        check_inventory_refused(executable, source, inventory, original["comprehensive"][0], work / "stale")

        rebuilt = work / "rebuilt"
        invoke(executable, ["investigate", "review-inventory", source, "--output", rebuilt])
        if json.loads((rebuilt / "scan-cache.json").read_bytes())["rule_catalog_revision"] != revision:
            raise ValueError("rebuilt inventory must identify the current catalog")
        for policy in policies:
            if prepare(rebuilt, policy, "rebuilt") != original[policy]:
                raise ValueError(f"rebuilt {policy} selection or bound requests differ")
        print("PASS: incompatible inventory rejected and rebuilt Value and Comprehensive requests matched")


def check_external_catalog(executable, pack, compiler):
    checkout = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env.pop("MEHSCAN_CATALOG", None)
    external_env = dict(env, MEHSCAN_CATALOG=str(pack.resolve()))

    def run(args, selected_env=env):
        return invoke(executable, args, env=selected_env)

    with tempfile.TemporaryDirectory(prefix="mehscan-external-catalog-") as temp:
        work = Path(temp)
        source = work / "source"
        source.mkdir()
        (source / "Catalog.cs").write_text("""using System.Data.SqlClient;
using System.IO;
class Catalog {
    object Query(string statement) => new SqlCommand(statement);
    string Directory() => Path.GetFullPath("books");
}
""", encoding="utf-8")
        scan = ["scan", source, "--format", "evidence"]
        bundled = run(scan)
        embedded = run(["catalog", "info"])
        verified = run(["--catalog", pack, "catalog", "verify"])
        if embedded["source"] != "embedded" or verified["source"] != "external" or not verified["verified"] or embedded["revision"] != verified["revision"]:
            raise ValueError("standalone catalog does not match the installed scanner")
        if run(scan, external_env) != bundled:
            raise ValueError("standalone pack differs from the embedded catalog")
        check_catalog_selection_errors(executable, pack, scan, bundled, work, env)

        original = work / "original"
        run(["investigate", "review-inventory", source, "--output", original])
        queue = ["investigate", "review-inventory-list", "--selection", "comprehensive", "--inventory"]
        reviews = run([*queue, original])["entries"]
        if not reviews:
            raise ValueError("catalog fixture must have an admitted review question")

        rule_id = "csharp-external-fixture-path"
        rules = work / "rules"
        shutil.copytree(checkout / "rules", rules)
        (rules / "filesystem/external-fixture.yml").write_text(f"""- id: {rule_id}
  csharp_passes: [Archive]
  version: 1
  title: External catalog fixture
  language: csharp
  kind: validation
  capability: path_canonicalization
  confidence: medium
  cwe: [CWE-22]
  match:
    any:
      - pattern: 'Path.GetFullPath($PATH)'
        captures: {{ path: PATH }}
  ai: {{}}
  provenance: {{ note: External catalog fixture }}
""", encoding="utf-8")
        revised = work / "updated.zip"
        subprocess.run(["dotnet", compiler.resolve(), rules, checkout / "Mehscan/Contracts/review-questions.json", revised],
                       check=True, timeout=120)
        override = ["--catalog", revised]
        observed = run([*override, *scan], external_env)["evidence"]
        if sum(row["rule_id"] == rule_id for row in observed) != 1:
            raise ValueError("modified ZIP did not add the rule to the installed engine")
        if any(row["rule_id"] == rule_id for row in bundled["evidence"]):
            raise ValueError("fixture rule must be exclusive to the modified catalog")
        explanation = run([*override, "catalog", "explain", rule_id])
        if explanation["source"] != "rules/filesystem/external-fixture.yml":
            raise ValueError("catalog explain read a different pack than the scan")

        ids = ",".join(row["review_id"] for row in reviews)
        check_inventory_refused(executable, source, original, ids, work / "stale", catalog=revised)
        updated = work / "rebuilt"
        run([*override, "investigate", "review-inventory", source, "--output", updated])
        if run([*queue, updated])["entries"] != reviews:
            raise ValueError("new observation changed the fixture's review queue")
        output = work / "bundles"
        run([*override, "investigate", "review-bundles", source, "--inventory", updated,
             "--review-ids", ids, "--output", output])
        bound_requests(output, updated)
        check_inventory_refused(executable, source, updated, ids, work / "rolled-back", catalog=pack)
        print("PASS: catalog-only rule update, inventory rejection in both directions, and rebuilt review bundles")
        check_scoped_catalog(executable, pack, work, env)
        check_question_update(executable, compiler, checkout, work, env)


def check_catalog_selection_errors(executable, pack, scan, bundled, work, env):
    corrupt = work / "corrupt.zip"
    corrupt.write_bytes(b"not a ZIP archive")
    missing = work / "missing.zip"
    invalid_env = dict(env, MEHSCAN_CATALOG=str(corrupt))
    for args, selected_env in ((["--catalog"], env),
                               (["--catalog", missing, "catalog", "info"], env),
                               (["--catalog", corrupt, "catalog", "verify"], env),
                               (["catalog", "info"], invalid_env)):
        result = subprocess.run([str(executable.resolve()), *map(str, args)], env=selected_env,
                                capture_output=True, timeout=30)
        if result.returncode != 2 or result.stdout or not result.stderr.startswith(b"error: "):
            raise ValueError("invalid catalog selection did not fail with a CLI diagnostic")
    if invoke(executable, ["--catalog", pack, *scan], env=invalid_env) != bundled:
        raise ValueError("explicit valid catalog did not override the corrupt environment selection")
    print("PASS: missing and corrupt catalogs fail cleanly, and an explicit valid ZIP restores normal output")


def check_question_update(executable, compiler, checkout, work, env):
    source = work / "question-source"
    source.mkdir()
    (source / "Catalog.cs").write_text("""using System.Data.SqlClient;
using Microsoft.AspNetCore.Mvc;
class Catalog : ControllerBase {
    [HttpGet] public object Read([FromQuery] string query) => new SqlCommand(query);
}
""", encoding="utf-8")
    questions = json.loads((checkout / "Mehscan/Contracts/review-questions.json").read_bytes())
    original = questions["controls"]["DatabaseQuery"]
    replacement = "Verify the fixture query binds its parameters."
    questions["controls"]["DatabaseQuery"] = replacement
    updated_questions = work / "review-questions.json"
    updated_questions.write_text(json.dumps(questions), encoding="utf-8")
    revised = work / "question-update.zip"
    subprocess.run(["dotnet", compiler.resolve(), checkout / "rules", updated_questions, revised], check=True, timeout=120)
    schemas, review_ids, fingerprints = [], [], []
    for prefix, text, label in (([], original, "original"), (["--catalog", revised], replacement, "updated")):
        output = work / f"questions-{label}"
        manifest = invoke(executable, [*prefix, "investigate", "review-bundles", source, "--output", output], env=env)
        if manifest["review_count"] != 1:
            raise ValueError("question fixture must render one review")
        request, = (output / "requests").glob("*.json")
        payload = request.read_text(encoding="utf-8")
        if text not in payload:
            raise ValueError(f"{label} review request is missing the selected catalog's question")
        sweep = invoke(executable, [*prefix, "investigate", "review-sweep", "--bundle", request], env=env)
        if sum(question.get("open_questions", []).count(text) for question in sweep["questions"]) != 1:
            raise ValueError(f"{label} compact review must carry the selected catalog's question once")
        bundle = json.loads(payload)
        review_ids.append(bundle["review_ids"])
        schema = invoke(executable, [*prefix, "investigate", "review-response-schema", "--bundle", request], env=env)
        fingerprint = schema["properties"]["bundle_fingerprint"].pop("const")
        if fingerprint != bundle["bundle_fingerprint"]:
            raise ValueError("native response schema does not bind to its own bundle")
        fingerprints.append(fingerprint)
        schemas.append(schema)
    if review_ids[0] != review_ids[1] or fingerprints[0] == fingerprints[1] or schemas[0] != schemas[1]:
        raise ValueError("question update must preserve the review ID and schema shape and rebind the bundle")
    print("PASS: question-only update reaches the compact review, rebinds the bundle, and preserves the response contract")


def check_scoped_catalog(executable, pack, work, env):
    source = work / "scoped"
    source.mkdir()
    changed = source / "Changed.kt"
    changed.write_text('fun read(statement: java.sql.Statement) = statement.executeQuery("SELECT 1")\n', encoding="utf-8")
    (source / "Context.kt").write_text('fun existing(statement: java.sql.Statement) = statement.executeQuery("SELECT 2")\n',
                                      encoding="utf-8")
    files = work / "changed-files.txt"
    files.write_text("Changed.kt\n", encoding="utf-8")
    git = ["git", "-C", source]
    for arguments in (["init", "-q"], ["add", "."],
                      ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.org", "commit", "-qm", "Baseline"]):
        subprocess.run([*git, *arguments], check=True, timeout=30)
    changed.write_text('fun read(statement: java.sql.Statement) = statement.executeQuery("SELECT 3")\n', encoding="utf-8")
    for selector in (["--files-from", files], ["--changed-from", "HEAD"]):
        for mode in ("files", "full", "impact"):
            for format_name in ("evidence", "json"):
                args = ["scan", source, *selector, "--diff-mode", mode, "--format", format_name]
                if invoke(executable, args, env=env) != invoke(executable, ["--catalog", pack, *args], env=env):
                    raise ValueError(f"catalog parity failed for {selector[0]} {mode} {format_name}")
    print("PASS: file-list and Git scopes matched in files, full and impact modes for evidence and JSON")


def check_catalog_corpus(executable, pack, fixtures):
    roots = sorted(root for root in fixtures.iterdir() if root.is_dir())
    if not roots:
        raise ValueError("expected at least one fixture directory")
    override = ["--catalog", pack]
    env = os.environ.copy()
    env.pop("MEHSCAN_CATALOG", None)

    def matching(root, label, args):
        before = invoke(executable, args, env=env)
        if before != invoke(executable, [*override, *args], env=env):
            raise ValueError(f"{root.name}: {label} differs with the standalone catalog")
        return before

    def compare_fixture(root):
        results = matching(root, "evidence", ["scan", root, "--format", "evidence"])
        matching(root, "JSON", ["scan", root, "--format", "json"])
        has_reviews = bool(results["evidence"])
        if has_reviews:
            matching(root, "review jobs", ["investigate", "review-jobs", root, "--limit", "100"])
        return len(results["evidence"]), len(results.get("security_paths") or []), int(has_reviews)

    with ThreadPoolExecutor(max_workers=4) as pool:
        evidence, paths, reviews = map(sum, zip(*pool.map(compare_fixture, roots)))
    raw = [root for root in roots if any(path.suffix in (".js", ".ts", ".tsx") for path in root.rglob("*"))][:10]
    for root in raw:
        matching(root, "raw matches", ["scan", root, "--format", "matches"])
    print(f"PASS: {len(roots)} fixtures matched in evidence and JSON, covering {evidence} evidence rows and {paths} paths")
    print(f"PASS: {reviews} review-job reports and {len(raw)} raw matcher reports matched")


def parity(baseline, candidate, catalog_changed=False, php=False):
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
        if php:
            (root / "catalog.php").write_text("""<?php
function catalog(PDO $pdo, string $lookup, bool $archive) {
    $pdo->query($_GET['label']);
    $pdo->query($lookup);
    $pdo->query($archive ? 'SELECT label FROM archive' : 'SELECT label FROM catalog');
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
                if php and not {"php-http-request-data", "php-pdo-query"}.issubset(ids):
                    raise ValueError("baseline fixture must exercise the managed PHP pass")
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
        current = Path(temp, "current") if catalog_changed else inventory
        if catalog_changed:
            invoke(candidate, ["investigate", "review-inventory", root, "--output", current])
            cache = json.loads((current / "scan-cache.json").read_bytes())
            if not cache.get("rule_catalog_revision"):
                raise ValueError("new inventory must bind its changed catalog revision")
        for selection in ("value", "comprehensive"):
            args = ["investigate", "review-inventory-list", "--selection", selection, "--inventory"]
            selected = invoke(baseline, [*args, inventory])["entries"]
            if not selected or selected != invoke(candidate, [*args, current])["entries"]:
                raise ValueError(f"{selection} queue entries differ")
            ids = ",".join(row["review_id"] for row in selected)
            before, after = Path(temp, selection + "-before"), Path(temp, selection + "-after")
            for binary, directory, destination in ((baseline, inventory, before), (candidate, current, after)):
                invoke(binary, ["investigate", "review-bundles", root, "--inventory", directory,
                                "--review-ids", ids, "--output", destination])
            if catalog_changed:
                if bound_requests(before, inventory) != bound_requests(after, current):
                    raise ValueError(f"{selection} request content differs beyond the inventory binding")
            else:
                def wire_files(directory):
                    files = [*(directory / "requests").glob("*.json"), directory / "input-binding.json"]
                    return {p.relative_to(directory): p.read_bytes() for p in files}
                if wire_files(before) != wire_files(after):
                    raise ValueError(f"{selection} saved-inventory requests or bindings differ")
        if catalog_changed:
            check_inventory_refused(candidate, root, inventory, ids, Path(temp, "legacy"))
            print("PASS: rebuilt Value and Comprehensive queues and request content, with new verified bindings")
        else:
            print("PASS: saved-inventory Value and Comprehensive requests and bindings")
        cache_file = current / "scan-cache.json"
        cache = json.loads(cache_file.read_bytes())
        cache["rule_catalog_revision"] = "incompatible-catalog"
        cache_file.write_text(json.dumps(cache), encoding="utf-8")
        check_inventory_refused(candidate, root, current, ids, Path(temp, "stale"))
        print("PASS: incompatible catalog inventory rejected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["contracts", "pack", "cli", "explain", "layout", "inventory", "external", "corpus"])
    parser.add_argument("baseline", type=Path, help="baseline checkout, pack ZIP, or CLI executable")
    parser.add_argument("candidate", nargs="?", type=Path, help="candidate checkout, pack ZIP, or CLI executable")
    parser.add_argument("--catalog-changed", action="store_true", help="Compare rebuilt inventories after an expected catalog revision change")
    parser.add_argument("--php", action="store_true", help="Add the managed PHP fixture to the CLI parity comparison")
    parser.add_argument("--compiler", type=Path, help="Path to the built CatalogPack.dll for external mode")
    parser.add_argument("--fixtures", type=Path, help="Parent directory of fixture repositories for corpus mode")
    args = parser.parse_args()
    if args.mode == "inventory":
        if args.candidate is not None:
            parser.error("inventory mode expects a single CLI executable")
        check_rebuilt_inventory(args.baseline)
    elif args.candidate is None:
        parser.error(f"{args.mode} mode expects a baseline and a candidate")
    elif args.mode == "contracts":
        contracts(args.baseline, args.candidate)
    elif args.mode == "pack":
        expanded(args.baseline, args.candidate)
    elif args.mode == "explain":
        explanations(args.baseline, args.candidate)
    elif args.mode == "layout":
        layout(args.baseline, args.candidate)
    elif args.mode == "external":
        if args.compiler is None:
            parser.error("external mode requires --compiler")
        check_external_catalog(args.baseline, args.candidate, args.compiler)
    elif args.mode == "corpus":
        if args.fixtures is None:
            parser.error("corpus mode requires --fixtures")
        check_catalog_corpus(args.baseline, args.candidate, args.fixtures)
    else:
        parity(args.baseline, args.candidate, args.catalog_changed, args.php)
