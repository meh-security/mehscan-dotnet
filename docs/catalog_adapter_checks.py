"""Compare .NET native bundles at the pinned Codex launcher boundary, offline."""
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator

REVIEWER_REVISIONS = {
    "1244540037b737138dcb18f6fb4190343138c7a9",
    "30d03c5009e2292c4fb750dd1fe66a2b3935927f",  # v0.20.0 release package
}
THREAD = "12345678-1234-1234-1234-123456789abc"


def native(binary, operation, *arguments):
    return json.loads(subprocess.check_output(
        [binary, "investigate", operation, *arguments], timeout=120))


def capture(binary, source, work, skill, context, launcher, reviewer):
    work.mkdir()
    manifest = native(binary, "review-bundles", source, "--output", work / "bundles")
    bundle, = manifest["bundles"]
    request_path = work / "bundles" / "requests" / bundle["filename"]
    request = json.loads(request_path.read_bytes())
    review_id, = request["review_ids"]
    native(binary, "review-inventory", source, "--output", work / "inventory")
    inventory = json.loads((work / "inventory/inventory.json").read_bytes())
    entries = [entry for entry in inventory["entries"] if entry["review_id"] == review_id]
    assert len(entries) == 1 and entries[0]["capability"] == "database_query"
    sweep = native(binary, "review-sweep", "--bundle", request_path)
    public = work / "public"
    public.mkdir()
    auth = work / "fixture-auth.json"
    auth.write_text("{}")
    config = dict(executable=str(auth), auth_file=str(auth), executable_version="offline",
                  model="offline-fixture", reasoning_effort="medium", private_directory=str(work / "private"))
    contract = context.compile_contract(skill, "native_bundle", entries, [], request["review_playbooks"])
    packet = dict(work={"runtime": {"provider": launcher.provider_contract(config)}},
                  contract=contract, native_questions=entries, sweep=sweep,
                  primary=context.prepare_application(source, sweep, {}, inventory["source_fingerprint"]))
    bindings = [{"artifact_id": "mehscanSweepSource/v1:" + context.digest([inventory["source_fingerprint"], row]),
                 "source_context_index": i} for i, row in enumerate(sweep["source_contexts"])]
    assert bindings, "fixture must exercise line-addressed source"
    packet["sweep_source_handles"] = bindings
    source_ids = [b["artifact_id"] for b in bindings] + [w["artifact_id"] for w in packet["primary"]["windows"]]
    handles = {f"s{i}": value for i, value in enumerate(source_ids)}
    (public / "context.json").write_text(json.dumps(packet))
    facts = public / "facts.json"
    facts.write_text('{"facts":[]}')
    task = dict(kind="native_bundle", review_ids=[review_id], conversation_id="a"*64,
                source_root=str(source), artifact_root=str(public), evidence_packet=str(public / "context.json"),
                shared_facts=str(facts), research=dict(round=0, results=[], artifact_handles=handles, source_artifact_handles=list(handles),
                                                        rounds_remaining=1, queries_remaining=1))
    query = dict(tool="guidance", review_id=review_id, purpose="Check the SQL value boundary.",
                 arguments={"name": "sql-query"})
    reply = dict(action="research", research=[query], draft=None, working_chain="Check binding.",
                 progress=[], routing=[])
    turns = []

    def offline_call(instance, arguments, prompt=None, timeout=600):
        if arguments == ["--version"]:
            return 0, "codex-cli offline", ""
        if "--help" in arguments:
            return 0, "--ignore-user-config --ignore-rules --strict-config --output-schema --json", ""
        if arguments == ["features", "list"]:
            return 0, "\n".join(launcher.REQUIRED_FEATURES), ""
        assert arguments[0] == "exec" and arguments[-1] == "-"
        if turns:
            assert arguments[1] == "resume" and THREAD in arguments
        schema = Path(arguments[arguments.index("--output-schema") + 1]).read_bytes()
        turns.append((schema, prompt))
        answer = Path(arguments[arguments.index("--output-last-message") + 1])
        answer.write_text(json.dumps(reply))
        events = [{"type": "thread.started", "thread_id": THREAD},
                  {"type": "turn.completed", "usage": {"input_tokens": len(turns), "output_tokens": len(turns)}}]
        return 0, "\n".join(map(json.dumps, events)), ""

    with patch.object(launcher.Launcher, "call", offline_call):
        first = reviewer.run(config, task)
        assert first["research"] == [query]
        guide = context.load_guidance(skill, query["arguments"]["name"])
        assert guide["authority"] == "trusted_skill_guidance_not_application_evidence"
        facts.write_text(json.dumps({"facts": [{"result_id": "sql-guide", "result": guide}]}))
        task["research"].update(round=1, rounds_remaining=0, queries_remaining=0,
                                artifact_handles={**handles, "guide1": "sql-guide"})
        research_reply = reply.copy()
        reply.update(action="final", research=[], draft={"results": [
            dict(review_id=review_id, decision="needs_review", confidence="low", summary="Check query construction.",
                 reason="Fixture has an unresolved input.", evidence=[], checks=["Who constructs the query?"],
                 blockers=[], diagnosis=None, source_leads=[])]})
        final = reviewer.run(config, task)
        assert final["draft"]["results"][0]["review_id"] == review_id

    assert len(turns) == 2 and turns[0][0] == turns[1][0]
    assert review_id in turns[0][1] and "Catalog.cs" in turns[0][1]
    assert any(row["path"].endswith("buckets/interpreted-input.md") for row in contract["sources"])
    assert guide["text"] not in turns[0][1] and guide["path"] in turns[1][1]
    assert "Continue the same bound review" in turns[1][1]
    from codex_protocol import build_schema
    current = Draft202012Validator(build_schema(task))
    assert current.is_valid(reply) and not current.is_valid(research_reply)
    invalid = dict(reply, progress=[dict(edge="test", status="inspected", cause=None, artifacts=["unknown"])])
    assert not current.is_valid(invalid)
    return turns


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("reviewer_checkout", "baseline_cli"):
        parser.add_argument(name, type=Path)
    parser.add_argument("candidate_cli", nargs="?", type=Path)
    args = parser.parse_args()
    upstream = args.reviewer_checkout.resolve()
    head = subprocess.check_output(["git", "-C", upstream, "rev-parse", "HEAD"], text=True).strip()
    if not __debug__:
        raise RuntimeError("Run without Python optimization so acceptance assertions execute")
    if head not in REVIEWER_REVISIONS:
        raise ValueError(f"Unrecognized pinned reviewer revision {head}")
    skill = upstream / "skills/mehscan-security"
    sys.path[:0] = [str(upstream / "scripts"), str(skill / "scripts")]
    import review_context
    import codex_launcher
    import codex_reviewer
    # A change pass with zero native questions still receives the common workflow.
    source_contract = review_context.compile_contract(skill, "change_pass", [], ["Catalog.cs"])
    source_paths = [row["path"] for row in source_contract["sources"]]
    assert any(path.endswith("runtime-review.md") for path in source_paths)
    assert not any(path.endswith("interpreted-input.md") for path in source_paths)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "source"
        source.mkdir()
        (source / "Catalog.cs").write_text(
            'using System.Data.SqlClient;\nclass Catalog { object Read(string sql) => new SqlCommand(sql); }\n')
        def run(binary, arm):
            return capture(binary.resolve(), source, root / arm, skill, review_context, codex_launcher, codex_reviewer)
        before = run(args.baseline_cli, "baseline")
        if args.candidate_cli is not None:
            after = run(args.candidate_cli, "candidate")
            assert before == after, "Schema bytes or prompt text differed between scanner revisions"
            print("PASS: both prompts match across builds and schema bytes match all four dispatches")
        else:
            print("PASS: initial and continuation dispatches send the same response schema")
        print("Wire schema SHA-256:", hashlib.sha256(before[0][0]).hexdigest())


if __name__ == "__main__":
    main()
