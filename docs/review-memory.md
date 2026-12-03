# Reuse review memory

Mehscan keeps the evidence behind a review together with the reviewer's answer. A later reviewer can reuse applicable decisions, see which supporting facts changed, and pick up questions that were left open. You can start with a scanner candidate, a source question, a threat model, or a lead from another tool.

## Keep the review context

Use a stable repository key, stream, and persistent memory store. Keep the attempt directory, project run, close receipt, journal, and local database. Reuse the same deployment ID when the review is about a named environment.

`mehscan memory location --source-root ROOT --inventory DIR` shows the journal and database paths. `mehscan memory snapshot --source-root ROOT --inventory DIR` records file hashes and a source fingerprint. Add `--base ID` to list added, modified, and removed files relative to an earlier snapshot.

For repeated scans of C# source, pass `--syntax-cache DIR` to `project prepare` or `investigate review-inventory`. Use a local directory outside the source tree and project output. Mehscan reuses parses for identical source bytes and the same parser build, then rebuilds project context and applies the active rules. Receipts report hits and parser calls. Missing, incompatible, or damaged entries trigger a fresh parse. The directory can be deleted to reclaim space.

## See what needs another look

Save a baseline before changing the baseline checkout. Prepare the new inventory against the same repository, stream, deployment, and memory store.

```sh
mehscan memory review-delta --close-receipt ../base/close.json > ../review-baseline.json
mehscan memory review-delta --project-run ../head/project-run.json --baseline ../review-baseline.json
```

Read `review_ids_to_recheck` to see which questions have different evidence, cited lines, dependent files, identifier references, or premises. Ambiguous bindings and pending judgments also require review. Unmatched prior reviews stay visible in `unmatched_baseline_reviews`. A `dependencies_unchanged` result describes the dependencies the review recorded. Confirm or update an answer through the regular review workflow. [Review and record results](review.md)

JavaScript, TypeScript, and TSX direct arguments of a uniquely identified call can retain identity through their argument position. Duplicate calls and older baselines with different subject keys can require a recheck.

## Keep a threat model

Use the model to record who can cross a trust boundary, what they can reach, and which checks establish the controls. A useful check names a specific flow and asks one question a reviewer can settle. For an account update, you might record the authenticated caller, the route, the account record, and the write. A check asks whether every handler verifies ownership before it writes. Cite the deciding condition and the operation it controls. If managed gateway policy matters, bind the check to that deployment and attach the relevant configuration evidence.

A named Comprehensive continuation can create or update the model as it works. Give the packaged reviewer the expanded `--work-plan` and `--threat-model MODEL.json`. Keep the work-plan ID and question on each investigated flow and check. Cite exclusions and name the missing facts for deferred checks. A checkpoint carries forward earlier flows and checks. Its close receipt pins the exact model ID and revision under `result.threat_model`, even when the review has zero native assessments. [Continue a review](review-cli.md#continue-from-a-saved-close)

### Import or update a model

```sh
mehscan memory model-import --source-root . --inventory ../inventory --input ../model.json
mehscan memory model-list --source-root . --inventory ../inventory --model MODEL_ID
mehscan memory model-list --source-root . --inventory ../inventory --model MODEL_ID --revision REV
```

Use source-relative paths for citations. Put deployment artifacts beside the input model and reference them by relative path and SHA-256. Mehscan checks citations and deployment scopes and retains the original model and artifact bytes. An update names the current head as its parent. Retrying the same import returns the stored revision. The archive also carries the schema under `schemas/`. [Threat-model schema](https://github.com/meh-security/mehscan-dotnet/blob/main/Mehscan/Contracts/threat-model.schema.json)

Bind the project with `project bind --deployment ID` or set `deployment` in the project configuration. A work package includes source-only checks and checks for the bound deployment. Projects without a deployment receive source-only checks. Model checks can appear even with zero native review IDs. The work package puts open model checks first and counts overflow in `omitted_model_checks`.

### Record an answer

```sh
mehscan memory model-work --project-run ../inventory/project-run.json --model MODEL_ID
mehscan memory model-decide --project-run ../inventory/project-run.json --input ../decision.json
```

Use `model-work` to read the check revision, available evidence, and pending reason. Include its `basis_id` and copy `last_decision_id` to `parent_decision_id` in an attributed decision. A deployment check requires current evidence for that deployment. Changes to a requirement, its deciding source ranges, or an artifact can reopen the check. A deferred check with changed evidence exposes its earlier question under `historical_missing_fact`. Use `--history true` with `model-work` to read earlier decisions and their evidence. [Model decision schema](https://github.com/meh-security/mehscan-dotnet/blob/main/Mehscan/Contracts/model-decision.schema.json)

Save the model baseline before changing source, models, evidence, or catalogs. Compare against the same repository, stream, and deployment.

```sh
mehscan memory model-delta --project-run ../base/project-run.json > ../model-baseline.json
mehscan memory model-delta --project-run ../head/project-run.json --baseline ../model-baseline.json
```

Read `checks_to_review` for new and pending checks, changed evidence and linked reviews, and checks missing from the current model. Verify intentional retirements. A catalog revision change also flags checks that depend on linked reviews. Deltas are previews. Use normal review work to investigate and record answers. The local store can retain deployment-bound decisions. Shared publication currently accepts source-only reviews.

## Verify leads from another scanner

Import SARIF 2.1.0 against a saved inventory. Mehscan retains the original results, artifact digest, and stable origin IDs, including on repeat imports. A source location binds when the run identifies one applicable revision and the path and range match the inventory. A verified binding carries the file SHA-256. Stale evidence or unresolved URI bases leave the lead open and unbound. Listing leads rechecks those bindings.

```sh
mehscan memory lead-import --source-root . --inventory ../inventory --sarif ../results.sarif
mehscan memory lead-list --source-root . --inventory ../inventory --artifact SHA256
mehscan memory lead-match --project-run ../inventory/project-run.json --artifact SHA256
```

Use the match suggestions and the source to decide what each claim needs. A candidate at the same line can describe a different operation. Match to a uniquely scoped existing review with an applicable decision, open a source question, request reassessment, or keep the claim unresolved. For an open question, get the assignment ID and citations with `investigate source-review-plan`. Submit the attributed request and choose an output directory when opening source work. [Lead match request schema](https://github.com/meh-security/mehscan-dotnet/blob/main/Mehscan/Contracts/lead-match.schema.json)

```sh
mehscan memory lead-match --project-run ../inventory/project-run.json --artifact SHA256 \
  --input ../matches.json --output ../matched-inventory
```

The receipt identifies the derived run and its new review IDs. Work packages include saved links under `payload.knowledge.lead_matches`. A reassessment is a premise for the affected review. Record its answer and any supersession using `state record`. If the review exposes a recurring detection gap, retain feedback with the accepted decision and test coverage. [Record rule, relationship, or selection feedback](https://github.com/meh-security/mehscan-dotnet/blob/main/docs/rule-catalog.md#retain-detection-feedback-from-a-reviewed-case)

### Ask a reviewer for a lead proposal

Prepare one claim as a packet containing the original message, verified scopes, bounded excerpts, and possible review IDs. Add `--threat-model MODEL_ID` to include applicable flows and checks.

```sh
mehscan memory lead-propose --project-run ../inventory/project-run.json --artifact SHA256 \
  --origin ORIGIN_ID --threat-model MODEL_ID > ../proposal-packet.json
mehscan memory lead-propose --project-run ../inventory/project-run.json --artifact SHA256 \
  --origin ORIGIN_ID --threat-model MODEL_ID --packet ../proposal-packet.json \
  --input ../proposal-response.json --model MODEL_VERSION > ../proposal-receipt.json
```

The reviewer returns `packet_id` and `match_request`, optionally with `model_links` naming a `claim_id`, `model_candidate_id`, and reason. Validation returns a `proposal_only` receipt with content hashes, the reviewer contract version, and dispositions. Keep the packet, response, and receipt to reproduce the proposal. Review it, attribute the match request, and submit it with `lead-match`. The model maintainer can separately act on suggested model links.

A model or SARIF source revision can use the `source_fingerprint` from `memory snapshot`, an exact Git HEAD commit, or a `sha256:` digest of the UTF-8 path-and-hash manifest. The manifest orders source-relative paths by Unicode scalar value and writes each path, tab, lowercase SHA-256, and newline. Git-based citations must also match the commit's file bytes.

## Retain and move a review case

| Task | Command |
| --- | --- |
| Find eligible decisions from an earlier finished generation | `memory prepare` with the active generation, owner, source, inventory, store, stream, and skill root. The receipt separates reused and remaining IDs. Reuse checks the source, plan, runtime, and applicable knowledge. |
| Select a retained batch yourself | `memory reuse` with the explicit batch and work package. |
| Retain a closed generation | `memory retain --source-root ROOT --inventory DIR --state-store DIR --stream STREAM --generation N`. You can also retain at `state end` with `--source-root ROOT --inventory DIR` and an optional `--memory-store FILE`. If retention reports `pending`, retry the same close to recover the original generation's retention. |
| Read a retained batch | `memory export --close-receipt FILE` checks the receipt, journal, findings, snapshot, and batch. Select a batch directly with `--source-root ROOT --inventory DIR --stream STREAM --batch ID` and optional `--store FILE`. |
| Read the latest generation for a snapshot | `memory assessments --source-root ROOT --inventory DIR --stream STREAM` returns decisions, citations, and open questions. |
| Compare stored dependencies with a fresh inventory | `memory compare --source-root ROOT --inventory DIR --stream STREAM --batch ID` shows changed files and excerpts, and which files reference each tracked identifier. |

To move a complete case between checkouts, export its memory, models, external artifacts, detector feedback, and native review history.

```sh
mehscan memory case-export --project-run ../inventory/project-run.json --output ../case.json
mehscan memory case-restore --project-run ../fresh/project-run.json --input ../case.json
mehscan memory case-history --project-run ../fresh/project-run.json
mehscan memory case-open --project-run ../fresh/project-run.json --output ../restored-questions
```

Restore into a fresh persistent project with the same repository identity, repository-relative scope, stream, and deployment. Checkout paths can differ. Restore validates references before committing in one transaction. An exact retry returns the same archive ID. The archive can contain source excerpts and deployment evidence.

On the matching snapshot, `case-open` builds an inventory from archived source questions. Use its returned project run for subsequent work. Changed checkouts retain history and flag stale references for reassessment.

## Record a source fact or share review context

Use `memory knowledge-put --source-root ROOT --inventory DIR --input FILE` to record an attributed assertion, inference, or source observation. The input includes `key`, `author`, `origin`, and `statement`. Cite inventory paths in `source_paths` for a source observation. The receipt identifies the new revision and affected reviews. Supply `parent_revision` when updating an item. Read its history with `memory knowledge-list --history true`, or withdraw a revision with `memory knowledge-withdraw --item ID --author NAME --expected-revision ID`. Use the same source root and inventory for each command. All accept `--store FILE`.

For a local shared-fact cache, `memory shared-facts --source-root ROOT --inventory DIR --store FILE` reads the audience and import cursor. Add `--input PAGE` to apply attributed fact revisions. Mehscan rechecks applicable revisions at work preparation, admission, and close.

For shared review publication and legacy archive import, see [Share and migrate review memory](review-sharing-dotnet.md).
