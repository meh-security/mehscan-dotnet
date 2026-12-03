# Review CLI reference

Use this guide to prepare, inspect, and record review work directly with the CLI. For an interactive review, load the skill from the archive and follow its invoking-session commands. [Review guide](review.md)

## Open an inventory or review bundle

Mehscan can open inventories, ledgers, and review requests produced by v0.19.0. Use the project source and matching inventory when preparing new work.

```sh
mehscan investigate review-inventory-list --inventory inventory-dir --ledger ledger.json --selection value
mehscan investigate review-inventory-list --inventory inventory-dir --group-by implementation --limit 20
mehscan investigate review-jobs ./app --limit 20 --offset 0
mehscan investigate review-tasks ./app --context-lines 4
mehscan investigate review-bundles ./app --output ./review-run
mehscan investigate review-bundles ./app --inventory ./inventory --review-ids "$review_id" --output ./chunk
```

Jobs list a page of reviews. Tasks show individual evidence questions. Bundles write a manifest, request files, a source binding, and a response directory. Limit request size with `--max-reviews` and `--max-bytes`. Use `--max-total-reviews` on a full run to reserve capacity across families and record deferred IDs. Selected runs inherit their inventory's repository identity, source scope, and material policy, and check the fingerprint before writing. Pass `--ledger` with a selection to check for finalized decisions. Use `--timings true` for phase details.

Filter the inventory by capability, CWE, path prefix, operand kind, or contract. Group by contract to find shared evidence questions or by implementation to plan source reads. A ledger must match both inventory fingerprints and the entry count. Value omits completed entries and reopens deferred questions when relevant dependencies or observations change.

```sh
mehscan investigate review-bundle-list --bundle request.json
mehscan investigate review-card --bundle request.json --review-id "$review_id"
mehscan investigate review-sweep --bundle request.json
mehscan investigate review-response-schema --bundle request.json --output response.schema.json
mehscan investigate review-bundle-diff --before previous-run --after current-run
```

Use a card to see the selected anchor, packed source, and suggested lookups. A sweep orders cards by source and shares repeated questions and excerpts. If excerpts disagree for the same range, inspect the individual cards. Each keeps its own ID and anchor.

The response schema binds responses to the source fingerprint, result count, review IDs, and selected anchors. The diff checks manifests against requests and identifies changes to content, membership, layout, or the review contract. Use `investigate review-bundle-triage` to bind answers, `review-bundle-finalize` to validate responses, and `review-bundle-summary` to inspect verdicts and remaining work. Use `investigate review-ledger --inventory DIR --history RUN_ROOT[,RUN_ROOT] --output ledger.json` to combine completed decisions from earlier runs. Each run supplies an inventory overview and bound requests. Conflicting decisions stay open.

## Open new source questions

Use `investigate source-review-plan ROOT --inventory DIR` for bounded assignments. The plan accounts for excluded supporting code such as schema-only EF migrations and passive C# data shapes. Add `--include-supporting-source true` to include it. A project close receipt supplies the Comprehensive selection.

Use `investigate source-review-check ROOT --inventory DIR --input admission.json` to check a proposal and its citations. Save admitted questions with `investigate source-review-admit ROOT --inventory DIR --input admission.json --output NEW_DIR`. The output includes the derived inventory, coverage, scan cache, and IDs for the new questions. Both commands accept a separate `--source-plan FILE`.

Use `investigate review-facts ROOT --inventory DIR --notes notes.json --output facts.json` to attach notes with a contract, statement, source citations, and remaining checks. Reopen with `--facts facts.json` to verify citations, or add `--contract` to select a set. Use `--runtime observations.json` in place of `--notes` for supplied Kotlin deployment observations. Ktor and Spring observations bind to the exact review, fingerprint, and cited source hashes. [Kotlin observation format](https://github.com/meh-security/mehscan-dotnet/blob/main/docs/kotlin-parity-audit.md#kotlin-runtime-observations)

## Track and record work

Claim a prepared project before recording work. Start with expected generation zero on a fresh stream. The claim supplies the private owner and generation. Keep it with the attempt.

```sh
mehscan state claim --project-run ../inventory/project-run.json --attempt-id review-1 \
  --expected-generation 0 --operation-key claim-1 > ../claim.json
mehscan state plan-template --project-run ../inventory/project-run.json \
  --policy value --selection policy > ../plan.json
```

Adjust the plan to the scope and allowance, then submit it with `state plan --project-run FILE --claim CLAIM --input DRAFT --operation-key KEY`. By default the template selects every ID. Policy selection records initial deferrals. Changed paths start as unassessed, including deleted and unsupported paths. Replace a plan using `--expected-plan-id` with the ID from the previous receipt.

Add `--skill-root DIR` to `state plan-template` to bind a plan to the reviewer package. The runtime contract captures its content hash, worker protocol, and research limits. It can include primary and expert provider contracts. Use `state runtime-template --skill-root DIR` to inspect it. Native AOT hashes the running executable. Framework-dependent runs bind the managed scanner and analysis dependencies.

Save `state work --project-run FILE --claim CLAIM` as a JSON work package. It binds review IDs, parent decisions, source, plan, pending evidence, and applicable knowledge. Select a subset with `--review-ids ID,ID`. Supply the same skill and provider contracts when taking work or recording against a runtime-bound plan.

Use `state allocate --project-run FILE --claim CLAIM --work-package FILE --worker LABEL --operation-key KEY` to reserve a package for a reviewer. Pass the assignment ID and original work package to `state record`. Use `state release` to free unfinished work. A tiered review can use `--review-execution FILE` with source-bound assessment files.

Record named open checks with `state pending` or `state pending-batch` and an `--input FILE` for the check on a decision or changed path. Attach the answer and current source lines with `state fact`. Use `state work --resume-only true` to get decisions with fresh evidence, then record the result.

Record the validated run and use the project reference returned by the receipt to close it. This example uses `jq` to read the new path.

```sh
mehscan state record --project-run ../inventory/project-run.json --claim ../claim.json \
  --run ../review-run --work-package ../work.json --operation-key record-1 > ../record.json
mehscan state end --project-run "$(jq -r .project_run ../record.json)" --claim ../claim.json \
  --status finished --operation-key close-1 > ../close.json
```

Use `state status` for the current plan, decisions, open questions, and changed-path accounting. `state history` includes earlier attempts, superseded decisions, and their provenance. Retry an interrupted operation with the same key and arguments to recover its receipt.

### Use an explicit journal

For a manual stream that started without a project receipt, use the inventory and repository key from bundle generation and keep the journal outside the source. Substitute the generation and owner from the claim. The .NET and v0.19.0 CLI can update the same manual stream.

```sh
mehscan state claim --store ../journal --stream main --inventory ../inventory --source-root . \
  --attempt-id review-1 --expected-generation 0 --operation-key claim-1
mehscan state record --store ../journal --stream main --inventory ../inventory --source-root . \
  --run ../review-run --generation 1 --owner "$OWNER" --operation-key record-1
mehscan state end --store ../journal --stream main --repository-key "$REPO_KEY" --generation 1 \
  --owner "$OWNER" --operation-key close-1 --status finished
mehscan state history --store ../journal --stream main --repository-key "$REPO_KEY"
```

## Continue from a saved close

```sh
mehscan state claim --close-receipt FILE --attempt-id ID --operation-key KEY
```

The claim checks the report, source snapshot, and journal sequence. Add `--policy comprehensive` to extend a full-repository Value plan created with `--skill-root`. Use the same scanner build for the continuation. The expanded plan can save a modeled checkpoint even if it contains zero native assessments. [Threat-model checks](review-memory.md#keep-a-threat-model)

## Export a standalone or partial report

Pass `--run DIR --source-root ROOT` or an admitted `--project-run FILE` to build findings from saved requests and validated responses. Use `--allow-partial true` to export completed bundles and account for outstanding reviews.

```sh
mehscan report --run review-run --source-root . --format json --output findings.json
mehscan report --close-receipt close.json --format json-sarif \
  --sarif-category mehscan/triaged --sarif-run-id attempt-2 --output export.json
```

[Report formats and verification status](review.md#export-a-report)
