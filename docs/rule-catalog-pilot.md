# Rule catalog pilot for the .NET port

Selected for a private port trial on 2026-12-01. Implemented on PR #3. See the port acceptance results below for exercised cases and host follow-up. Reference scanner: `5235ebbf307b77d528d6932d065fb3e33e8a3475`. Pin the actual candidate and executable digest for each run.

The catalog-wide rollout is documented in the [authoring guide](rule-catalog.md) and the acceptance record at the end of this file. The original pilot scope and measurements follow.

## Outcome and scope

A contributor adding a method with an existing SQL call shape edits one method list and its fixture. A contributor reusing an identical review question references one definition. An engineer can inspect the expanded matcher, capture roles, relationship and consuming pass for any pilot rule. Ship an offline, versioned pack in the CLI. Preserve existing review behavior across all languages while trialing shorthand on a single family.

The reference has 432 code rows and 51 relationships. YAML aliases expand the 415 structural rules into 2,219 alternatives. Another 17 rows use native captures. A single gzip stream of the 517,180 source bytes occupied 64,144 bytes. These figures describe the pinned source. The release binary, startup and independently compressed shards need their own measurements.

## Authoring and execution

| Contributor change | Authoritative input | Observable result |
| --- | --- | --- |
| Add a matcher | Language, stable rule ID/version, pattern or context/selector, roles and optional symbol-to-argument map | The owning pass emits anchored evidence. Native callbacks retain their existing code and identity. |
| Connect source and sink | One versioned relationship per source set, sink role set and applicable control | The pack retains ID, strategy, application, relation/value roles and candidate CWEs. Record which fields the current evaluator consumes. Enabling an additional strategy is a separate semantic change. |
| Reuse a question | A named exact-text definition referenced from capability or rule guidance | The same question text renders at each existing review anchor. Each operation keeps its own membership, evidence and answer. |
| Explain a decision | A packaged skill guide and its existing manual, on-demand or compiled route | Reviewers get applicable guidance with its existing trust and runtime binding. Preserve zero-candidate source review and exact local admission. |

Start with the repeated calls now in [queries.yml](../rules/database/queries.yml). For example, the methods `raw`, `fromRaw` and `whereRaw` share receiver `$DATABASE`, argument forms `($QUERY)` and `($QUERY, $$$ARGS)`, and captures `database: DATABASE` and `query: QUERY`. Expand in declared method order, then argument order. An exceptional signature gets an explicit pattern. Preserve variadic captures, selectors and canonical symbol argument indexes. Intern the identical containment question for FilesystemRead, FilesystemWrite and ArchiveEntryPath. Preserve the differing operation and anchor in each rendered packet.

## Implementation sequence

1. **Freeze the oracle.** Build the reference in an isolated checkout. Record source, binary, OS/RID, SDK, native grammar, corpus and worker/skill pins. Export the expanded catalog from the reference YAML representation and the subset [RuleCatalog](../Mehscan/Scanning/RuleCatalog.cs) actually projects. Save evidence, paths, inventory, decisions about Value/deferred membership, jobs, bundle request bytes and bindings for each fixture. Keep machine-specific timings in separate files.
2. **Introduce the build-time catalog model.** Give rule, matcher, role map, relation, question and guidance reference explicit types. Resolve aliases/defaults once, preserve ordinal order and provenance, retain unused historical fields, and fail with file and rule ID on unsupported input. Distinguish definitions, structural support and registered evidence emitters. Enumerate current filename filters and hard-coded rule selections, including [C# catalog operations](../Mehscan/Languages/Dotnet/CsharpCatalogOperations.cs). Assign explicit consumer membership with the same selection and reporting order before moving files.
3. **Compile and inspect the pack.** Emit a manifest with format version, ordered membership, source provenance and deterministic content digests. Emit compressed JSON resources grouped by language, a sink-indexed relation section and separately loadable guidance. Specify encoding, canonical ordering and deterministic compression settings. Produce an expanded JSON view during the build so authors can diff exactly what a shorthand edit changes. Validate duplicate IDs, ambiguous overrides, missing references and undeclared captures. Distinguish absent optional values from invalid explicit ones. Reject unsupported newer pack versions before scanning. Wire generation to [Mehscan.Core.csproj](../Mehscan/Mehscan.Core.csproj), including incremental rebuilds after edits, deletes and renames.
4. **Integrate behind the current catalog API.** Load only needed sections for filtered scans. Keep AstGrep compilation and validation, native capture handling, coverage order and language-specific tracing in their current owners. Use a test/build switch for paired legacy and pack runs during the pilot. Confirm normal CLI, build and Native AOT publish entry points can locate all resources offline. Keep rollback available by reverting the pack integration commit and rebuilding with the legacy reader.
5. **Apply the two bounded authoring edits.** Convert only equivalent variants of the extended SQL rule family and intern the three containment questions. Review the expanded diff. Wording improvements, additional API coverage, new control execution, new worker routing and shared verdict admission each require a separately evaluated behavior change.
6. **Record compatibility and decide on adoption.** Separate physical pack digest from semantic scanner inputs and the skill/runtime identity. Record which inventory inputs changed. Preserve historical evidence and reject incompatible resume attempts. Rebuild full inventory on coverage changes even for identical source. Compare performance and shipped bytes on the same host. Keep the pilot format when parity is established and the author trial is successful. Consider SQLite when a concrete local query or independent installation need justifies a second emitter. Project/audience Turso review memory has its own lifecycle.

## Running acceptance

Use two checkouts and executables, an identical fixture root, and independent output/state directories outside it. The CLI and contract checks use Python 3.9+ and the standard library. The independent pack oracle also uses PyYAML to read the pinned legacy source. Pack mode takes a legacy checkout and a built ZIP. Contracts mode takes checkout roots. CLI mode takes executable paths, runs both scanners against a shared temporary fixture, and compares full parsed JSON including array order. It fails on missing baseline observations. The checked-in response schema is one input to the provider contract. The adapter-level wire test in the matrix covers actual serialized requests.

```sh
python3 docs/catalog_pilot_checks.py pack "$BASELINE_ROOT" "$CANDIDATE_ROOT/Mehscan/obj/catalog/Release/net11.0/rule-catalog.zip"
python3 docs/catalog_pilot_checks.py contracts "$BASELINE_ROOT" "$CANDIDATE_ROOT"
python3 docs/catalog_pilot_checks.py cli "$BASELINE_CLI" "$CANDIDATE_CLI"
dotnet build Mehscan.slnx -c Release
dotnet test --solution Mehscan.slnx -c Release
dotnet publish Mehscan.Cli -c Release -r linux-x64 -p:PublishAot=true -p:CppCompilerAndLinker=gcc -o publish
```

For both Release and AOT, run the CLI comparison with the corresponding executable pair. For detailed timing use `scan --timings` in a separate invocation. Use the existing [test setup](../tests/README.md) and [scan benchmark procedure](../benchmarks/scan/README.md). The matrix distinguishes future implementation tests from the runner modes supplied here.

## Test matrix

| ID | Fixture or action | Assertion and failure signal |
| --- | --- | --- |
| T01 Full catalog | Read all legacy and generated definitions independently. Regenerate in two clean directories and after an edit/delete. | Compare ordered IDs, metadata, provenance, aliases after expansion, match kind, patterns/selectors, captures, symbols, guidance and every relationship field. Compare pack bytes across identical builds. Stale/deleted entries or ignored fields fail. |
| T02 Consumer selection | Move a pilot rule between source files. Exercise filtered C# operations, mixed languages, native captures and a language with catalog entries but no evidence pass. | Compare per-pass selected IDs/order and complete coverage before/after. The move preserves behavior. Catalog-only languages retain their coverage status. |
| T03 Compiler negatives | Duplicate a rule ID, remove a question target, misspell a metavariable, corrupt a shard, and supply a future format version separately. | Each fails at the owning boundary with a diagnostic identifying the bad input. A failed regeneration cannot install a partial pack. |
| T04 SQL semantics | Reuse [C# SQL tests](../tests/Mehscan.Tests/Languages/Dotnet/CsharpSqlReviewTests.cs) and [JS/TS SQL tests](../tests/Mehscan.Tests/Languages/JavaScript/SqlComprehensiveTests.cs). Exercise raw and variadic forms, fixed text with parameters, an unrelated receiver, and two calls fed by one unresolved producer. | Compare exact capture bytes/spans, rule IDs, protections, closed-operand audit and absence of unrelated evidence. Keep the sourced path in Value and both unresolved observation IDs in Comprehensive with their existing deferral reasons. |
| T05 Role-specific relationships | Exercise LDAP filter and distinguished-name rows that share a sink. Compare eligible source set, operand role and protection independently. | Both rows survive. A guard applicable to the other role cannot close the selected role. Compare runtime outcomes in a supporting pass and the full serialized rows independently. |
| T06 Filesystem wording | Read, write and archive cases share wording. Include a proved contained operation and a separate unresolved operation. | Same rendered question bytes, distinct original IDs, anchors, proof and missing fact. Changing a guide/test answer for one review cannot mark its neighbor reviewed. |
| T07 CLI and scope | Run the pilot script, existing Core ScanContractTests, ChangedScopeTests and ReviewWorkflowTests. Repeat with one and four workers and inspect selected inventory/bundles. | Compare full reports, exact membership, order, source bytes, deferred reasons and request digests on matching inputs. Changed/Impact retains surrounding resolution and existing report scope. Equal totals alone fail the gate. |
| T08 AI contract | Feed two review IDs and a continuation with changed handles and remaining budget through the pinned adapter. Exercise manual guide, on-demand guide, unrelated task and a zero-native source check. | Compare common prefix bytes, ordered tool descriptors and provider-facing schema hash per compatible conversation, line-addressed source, rendered guides and query charges. Local validation rejects stale handles, over-budget requests and invalid final-turn operations. No new guide is injected into unrelated tasks. A package-only change requires zero paid calls. |
| T09 State and reuse | Read a saved inventory/request from the pinned binary; retry a compatible attempt, change a cited dependency, then change a rule/skill contract on identical source. | Preserve original receipt and lineage. Record exact compatibility result. Changed inputs trigger fresh validation. Shared rationale remains advisory until native admission. Unsupported host/remote cases are explicitly recorded against the product integration boundary. |
| T10 Workflow and cost | Replay Value, Comprehensive, Changed and zero-native cases at the engine/host boundary using deterministic reviewers. Measure cold and warm single-language and mixed scans plus published size. | Verify priority-first scheduling, common allowance, no packet for unfunded work, and coverage of named source checks. Record catalog loading and pattern compilation separately. Investigate any repeatable regression before switching defaults. For a later prompt change, compare real receipts and adjudicated dispositions under a separate matched trial. |

## Definition of done

- [x] A clean offline scan from the published artifact succeeds. Two clean pack builds produce identical bytes. Expanded definitions are inspectable, and T01–T03 exercise both valid and invalid inputs.
- [x] An author adds one method with the shared shape in one list; its fixture and expanded diff show only the intended alternatives. Removing the trial method restores exact parity. Reusing the filesystem question changes no rendered review text.
- [x] Release tests and the Linux x64 AOT smoke pass. Exact baseline/candidate comparisons pass for T04–T07, including unresolved and negative controls. Archive commands, pins, output hashes and any intentional compatibility differences.
- [ ] T08–T10 have named results at the owning layer. Record port-only, host integration, and unexercised cases separately. Require exercised host gates before claiming end-to-end compatibility. Require matching wire bytes before claiming prompt-cache compatibility. Claim measured cache savings only from provider receipts.
- [x] The catalog-wide acceptance record pins the source, executable and pack, records comparisons and failures, and documents the private port adoption decision and rollback commits.

## Implemented format and contributor workflow

Implementation commit `35eda922` embeds one ZIP with individually compressed JSON entries. The ordinary .NET build runs the [catalog compiler](../tools/CatalogPack/Program.cs) using the existing YamlDotNet dependency. The scanner validates the manifest version and each section digest as it loads that section. Language shards include matcher and symbol data. The manifest maps IDs to source files and language shards. The guidance section retains titles, provenance, references and review guidance. The relation section retains complete authored rows and the runtime builds its existing sink lookup. The question section contains the expanded review text.

1. For a new method with exactly the same receiver, arguments and roles, edit the method list in the SQL family and add its positive and negative fixture. Different argument positions still need distinct specifications. Build and inspect the expansion before review.
2. For a new rule, give it a unique ID. The historical ordering file freezes the pre-pilot reporting order. New IDs sort ordinally after those entries and require no edit to the historical list. C# and native pass selection now uses rule IDs. Adding evidence to a specialized pass can still require a pass implementation and registration.
3. Put identical question wording in `definitions` and use `{"ref":"name"}` in the relevant controls. Keep review anchors, qualification, budgets and dispositions per operation. The build resolves these references before the review renderer sees them.
4. Inspect the generated artifact with a standard ZIP reader. From the repository root after a Release build, this example shows one expanded rule, its provenance and its guide.

```sh
python3 - <<'PY'
import json, zipfile
with zipfile.ZipFile("Mehscan/obj/catalog/Release/net11.0/rule-catalog.zip") as pack:
    def read(path):
        return json.loads(pack.read(path))
    key = "javascript-extended-sql-query"
    member = next(row for row in read("manifest.json")["rules"] if row["id"] == key)
    rule = next(row for row in read(f"rules/{member['language']}.json") if row["id"] == key)
    print(json.dumps({"source": member["source"], **rule, **read("guidance.json")[key]}, indent=2))
PY
```

The semantic revision binds ordered expanded content, guidance, relations and questions. A source rename can change provenance or ZIP bytes while preserving that revision. A v38 inventory with an absent revision maps to the pinned legacy content. A later content change writes a revision into the inventory fingerprint. Mismatches require a fresh inventory. A separate checkout of the reference commit provides the legacy reader for the parity test and rollback; the shipped scanner embeds a single reader.

## Port acceptance on 2026-12-01

Baseline scanner `5235ebbf`. Candidate implementation `35eda922`. Linux x64, .NET SDK 11.0.100, Release and Native AOT with GCC. All 317 solution tests passed with zero skips, including nine new catalog test cases. The pack is 95,485 bytes. A second clean build reproduced its SHA-256, `bdf5099e19b84868c48ab502516a4c0fbee898a61121bbf3e466d4eff216bc70`.

| Boundary | Result |
| --- | --- |
| Full catalog and authoring | An independent PyYAML base-scalar oracle matched all 432 ordered rows, all 51 relationships and all rendered questions. A new call method expanded into exactly two alternatives. The actual MSBuild target picked up an add, rename and deletion, then reproduced the original pack bytes. Compiler tests cover invalid captures/references, ambiguous shorthand, duplicate IDs and preservation of the last successful artifact. Reader tests reject a damaged section and newer format version. |
| Scan and triage | Both executable pairs produced equal complete scan and review-job JSON on the paired SQL, LDAP and filesystem fixture. The paired fixture includes two unresolved SQL sites, read/write/archive operations, and separate LDAP roles including a mismatched encoder. Existing language tests cover parameterized and fixed SQL controls. The solution suite also exercised mixed-language determinism and Changed scope. |
| Saved work | Both candidates loaded a baseline inventory and emitted byte-identical selected request files and input bindings. Substituting an incompatible catalog revision failed before bundle creation. Stored source fingerprints and runtime checks retain their existing owners. |
| AI-facing boundary | Checked-in response schema and triage contract bytes matched. The port produced matching bundle bytes. Installed-host guide routing, final provider wire/prefix, cross-client memory resolution and live prompt-cache usage were outside this port run. These remain open integration checks before any end-to-end claim. |

### Size and timing observations

The baseline AOT executable was 26,148,640 bytes (SHA-256 `cde926186a9cff11d2c078d0755951bb221f5c34d7d6a0b45c5eb0a0d475e93c`). The candidate was 25,922,640 bytes (`e21e59cfb3bf16b89e594f3fecbed94c52d0ea7882d49b04399d1c1a1b53a80b`). Seven alternating fresh-process pairs after one warm-up pair measured these medians on a small Java SQL source and a three-file Java/C#/TypeScript SQL fixture. Each pair compared complete report bytes.

| Median milliseconds | Baseline | Candidate |
| --- | ---: | ---: |
| AOT fresh process, Java | 80.5 | 31.1 |
| AOT Java catalog-loading phase | 45.8 | 4.3 |
| AOT Java pattern compilation | 4.1 | 3.5 |
| AOT fresh process, mixed | 122.4 | 56.0 |
| Release in-process repeat, Java | 2.12 | 1.52 |
| Release in-process repeat, mixed | 16.36 | 17.16 |

The in-process check used six alternating process pairs per fixture, three warm-ups followed by nine scans with serialization, two workers and matching report hashes. Mixed warm medians varied between runs. The candidate median was 0.8 ms slower. These small fixtures exercise startup; larger workload performance remains an independent release measurement.

**Decision:** retain the bounded implementation on the pilot PR. Keep the wider authoring rollout and any guide or response-contract changes separately reviewable. To roll back, revert the implementation commit and rebuild. Inventories created after a future semantic change require regeneration under the selected scanner.

### Offline reviewer adapter acceptance

On 2026-12-01 the [adapter comparison](catalog_adapter_checks.py) exercised the baseline and pilot .NET scanners with the reviewer from `meh-security/mehscan` at `1244540037b737138dcb18f6fb4190343138c7a9`. Both Release and Linux x64 Native AOT pairs passed. The pinned reviewer's 127 provider-adapter tests also passed.

The harness creates a SQL fixture, inventory, native review bundle and sweep through each CLI. It assembles a bounded worker context with the pinned trusted skill, line-addressed source handles and the selected review ID. It then runs the real reviewer adapter and launcher through an initial research turn and a final-only continuation. A process test double supplies synthetic CLI events and answers. The check reads the actual file passed to `--output-schema` and captures the prompt passed to the model process.

- All eight dispatches used the same schema bytes. SHA-256 was `dcd8eb4e75407d9fcbb1c83cdc2e17205ceee0de5b604016199a01e1e7bde508`.
- Within each executable pair, both the initial prompt and the continuation matched their respective baseline in full. The continuation resumed the fixture thread with a new guidance handle and exhausted research allowance.
- The SQL bucket appeared in the trusted contract. The detailed SQL guide appeared on demand in the continuation. A change-pass contract with zero native questions omitted that bucket. The exact-turn schema accepted the fixture draft and rejected further research and an unknown artifact handle.

Run from the port checkout with Python and the pinned adapter's `jsonschema` dependency available:

```sh
python3 docs/catalog_adapter_checks.py "$REVIEWER_CHECKOUT" "$BASELINE_CLI" "$CANDIDATE_CLI"
```

This closes the launcher-boundary portion of T08 for this native SQL fixture. Full installed-host scheduling, cross-client memory resolution and provider cache accounting remain separate gates. Live requests and billed tokens in this check were zero.

## Catalog-wide authoring acceptance on 2026-12-01

Private .NET port decision: adopt the compact source format across the existing catalog on PR #3. The implementation and AOT inspection fix are pinned at `f02e2ea2f5df95dfaf88b99abd9cbb59b6773696` after the pilot at `c3212fc6`. The scanner comparison still uses the pre-pack reference `5235ebbf`. To restore the single-family pilot, revert `f02e2ea2` followed by `b9eb0197`.

| Measure | Pinned source | Catalog-wide source |
| --- | ---: | ---: |
| Rule YAML bytes across 50 files | 501,686 | 392,088 |
| Relationship YAML bytes | 15,494 | 12,601 |
| Expanded rules / relationships | 432 / 51 | 432 / 51 |
| Structural alternatives / native rules | 2,219 / 17 | 2,219 / 17 |

The authored YAML saves 112,491 bytes (21.8%). There are 329 base definitions and 103 language variants. Across those definitions, 53 call groups and 178 ordered pattern lists share repeated shapes or captures. Nineteen relationships use three named source sets. Fifty inherit the common strategy and one selects its own. Fourteen control entries reuse five exact question texts.

The independent legacy-source comparison matched every field and rendered question. A separate compiler invocation reproduced the 95,485-byte pilot ZIP byte for byte (SHA-256 `bdf5099e19b84868c48ab502516a4c0fbee898a61121bbf3e466d4eff216bc70`). The expanded catalog revision is `90b811502729a3e85cc4ff0cc21eda91a016204e2e9fff2a1f01640fc10efa4c`.

The Release solution build produced zero warnings and all 329 tests passed. Tests cover ordered contextual patterns, variant identity and overrides, named sources, explicit strategies, malformed inputs, catalog-only languages and explanation by ID. To compare the inspection command against the complete pre-pack catalog, run the following from the port checkout.

```sh
python3 docs/catalog_pilot_checks.py explain "$BASELINE_ROOT" "$CANDIDATE_CLI"
```

The Release and Linux x64 Native AOT inspection commands reproduced all 432 rules, source paths, language-pass availability, relationship memberships and 51 complete relationship rows. Both executable pairs matched the baseline scan, investigation, saved-inventory and selected-request checks. The offline launcher comparison on the pinned SQL fixture matched both initial and continuation prompts, with the same wire schema across all eight dispatches (SHA-256 `dcd8eb4e75407d9fcbb1c83cdc2e17205ceee0de5b604016199a01e1e7bde508`). All 127 pinned provider-adapter tests passed. Installed-host scheduling, cross-client memory resolution and live provider cache receipts remain outside these port results.

The final Linux x64 AOT executable is 25,930,864 bytes (SHA-256 `a59f81437ca47c74a6130fe85387aede7ad165b81ce80fff38df15a96971dc89`). This is 217,776 bytes smaller than the pre-pack reference and 8,224 bytes larger than the single-family pilot.

On the pilot Java and mixed Java/C#/TypeScript fixtures, fresh-process AOT evidence scans with two workers produced identical output bytes in every pair. After one warm-up pair, seven alternating pairs had baseline/rollout medians of 64.1/25.1 ms for Java and 77.1/41.0 ms for mixed. The earlier in-process measurements above describe the pilot build.

### Juice Shop Value → Comprehensive with Sol medium

Compared the PR #3 Linux x64 binary to the pre-pack reference on [Juice Shop `266448a`](https://github.com/juice-shop/juice-shop/tree/266448aba68cd8ba5915f526a128da4fa7bc3f9f). Both scanners used the same checkout, project key and stream in separate state directories. The full native inventory and overview were byte-identical. Inventory SHA-256 was `d7461282b7dfd9ab9b560cc9fd0b2dd7507ff2754c6f482287af1e4ccff162b2`.

| Regression check | Value | Comprehensive follow-up |
| --- | ---: | ---: |
| Native reviews selected on each build | 114 | 128 |
| Native reviews deferred | 14 | 0 |
| Default request files matched byte for byte | 23 | 27 |
| Sol assessments in the closed smoke-test report | 1 | 2 (1 carried, 1 new) |

The 14 additions were exactly the IDs deferred by Value. Both builds matched selected order, deferral reasons, every request and each mode's input binding. Native discovery recorded 1,489 files, including 371 scanned, 1,062 ignored, 17 unsupported and 39 parse failures.

For the model smoke test, the in-session reviewer used GPT-6.1 Sol with medium reasoning and inspected two bounded operations. Value recorded a missing explicit SameSite option on a session cookie, with severity unknown. Comprehensive retained that assessment and dismissed the newly admitted profile redirect under its operator-controlled configuration assumption. The scanner checked citations, froze generation 1, and opened generation 2 from its close receipt. Only the job and bundle fingerprints changed on the carried question. The scanner re-finalized the saved assessment, linked the new decision to the exact Value parent and retained both decisions. The other 126 native IDs received no model disposition in this smoke test.

Replaying the same Sol drafts and journals through the reference binary reproduced both complete JSON reports, decision IDs and the supersession link. In the saved two-space JSON serialization, the Value report SHA-256 was `c1a18799e521a7cf9b598358b959c7fe9b0fe9f6d62ab3d5c1767c6e97b41d42` and Comprehensive was `679e264e619a28bdb7aa37f6433d92bbe959a9c5bf0219ce2b1fc7e81152fad1`. This compares native handling of fixed model answers. Separate live assessments can vary.

At the original Juice Shop checkpoint both port binaries required a runtime binding to extend a closed Value receipt. The subsequent in-session fix and verification are recorded below. The pinned worker's exhausted-allowance fixture passed on both binaries. Its completed-continuation fixture reached retention of four decisions on both, then failed a negative assertion because the .NET error for a second extension omits the word `closed`. A diagnostic run accepting that exact .NET message passed the remaining carry-forward, budget and immutability assertions.

A separate unattended run used the pinned reviewer adapter and signed-in Codex CLI 0.172.0-alpha.2 with GPT-6.1 Sol medium. Its first Value request timed out at the 900-second deadline. The worker exited incomplete, recorded one dispatch with unknown usage and fenced its shared allowance. That attempt produced no validated answer, provider usage receipt or Comprehensive handoff. The successful in-session run above used a separate state stream and different source operation. Provider cache hits and billed usage were unverified in this test.

### In-session handoff and cross-client acceptance

Commit `d2835a142b1fa8ba0b656d231c78ab4a6f15c6a9` allows a full-repository manual Value plan to extend from its closed receipt. Run the following with the original close receipt, then use the returned claim and project reference for `state work`. A second extension of the closed Comprehensive report fails with the upstream diagnostic. Runtime-bound plans continue to verify the originating build. Routed plans still require their bound runtime.

```sh
(umask 077 && mehscan state claim --close-receipt value-close.json --policy comprehensive \
  --attempt-id followup --operation-key claim-followup > comprehensive-claim.json)
```

The in-session check used the Linux x64 Native AOT CLI (SHA-256 `640e2f197659d46351db0991ec2b90d46639ebb5136d5dfbf8ad34f71936c6d3`), the installed skill from reviewer revision `12445400`, and Juice Shop at `266448a`. All 330 solution tests passed, including the regression test for manual extension, idempotent retry and repeat-extension refusal. The baseline comparison passed for scan output, investigations, inventory readback and selected requests.

| Boundary | Observed result |
| --- | --- |
| Manual handoff | The same generation-1 receipt blocked in the earlier run opened generation 2. Value had 114 active IDs. Comprehensive selected 128 and retained the exact prior decision as parent. Revalidating the two previously reviewed Sol cases produced the same frozen Comprehensive report hash, `679e264e619a28bdb7aa37f6433d92bbe959a9c5bf0219ce2b1fc7e81152fad1`. The CLI rejected a second extension and separately rejected a runtime-bound receipt from another build. |
| In-session scheduling | A Value-deferred ID was ineligible during Value. Allocating an eligible review removed it from the unassigned queue and rejected a competing request. Its owner could inspect and admit the result. In a separate one-call allocation test, the first assignment reserved the call and the second was refused before packet preparation. Neither scheduling check required launching a reviewer worker. |
| Cross-client memory | Two independent client stores and page replicas used a real loopback Turso 0.8.4 server. The second client pulled the first client's retained assessment into a separate checkout of the same commit. It verified the source, admitted its own decision, and published a resolution naming the original decision as parent. Both replicas converged on one settled head, two historical publications and zero unapplied resolutions. Staging a new resolution against the old parent was rejected. |
| Prompt caching | The static response schema and triage contract matched the pre-pack source byte for byte. The earlier launcher comparison covers the transmitted schema and prompts. The in-session path exposed no provider receipt for cached tokens, so actual cache hits and cost savings remain unmeasured. |

### Merge with the managed PHP and Blade port

Branch integration `eb9c044` merges `main` at `7dd2178` into PR #3. The PHP evidence pass retains its position after Python and before the shared template pass. Its request-to-model-attributes relationship inherits the compact catalog's `bounded_local_value` default. The independent compiler oracle matched the 432 ordered rules, all 52 relationships, and every rendered question. A second build reproduced the 95,505-byte ZIP, SHA-256 `ecfe51676a840f08e36a7520100c065dc5e70246d74cd90fa4ceabb37cd88990`.

The added relationship changes the catalog revision to `77977d1c3a0204ffa9cba02f0f05ae9bf9e9770a998d937265fa0c16773843bb`. Rebuild inventories created before this revision before preparing further work. Earlier frozen reports remain readable. The rebuilt inventory changes the inventory, job and bundle fingerprints. The comparison verifies each request against its own binding and compares all remaining request fields.

```sh
python3 docs/catalog_pilot_checks.py pack "$MAIN_ROOT" "$PACK"
python3 docs/catalog_pilot_checks.py explain "$MAIN_ROOT" "$CANDIDATE_CLI"
python3 docs/catalog_pilot_checks.py cli "$MAIN_CLI" "$CANDIDATE_CLI" --catalog-changed --php
python3 docs/catalog_adapter_checks.py "$REVIEWER_CHECKOUT" "$MAIN_CLI" "$CANDIDATE_CLI"
```

All 341 Release solution tests passed. The fixture comparison exercised C#, PHP, role-specific LDAP handling, Value and Comprehensive, and rejection of stale inventories. The static response schema and triage contract matched `main` byte for byte. The offline adapter comparison reproduced the initial and continuation prompts and the transmitted schema.

Paired scans against the `main` Release CLI matched on one and four workers. The same review IDs, deferrals, and request content matched in the merged Release and published Linux x64 Native AOT builds. The published binary SHA-256 was `764dee0e3df261ebfa65ba09a7ff4980a3646e60b0d610f050fcb18964db9519`.

| Pinned source and scope | Evidence / paths | Value reviews / requests | Comprehensive reviews / requests |
| --- | ---: | ---: | ---: |
| [BookStack `8291c02`](https://github.com/BookStackApp/BookStack/tree/8291c026b9f8c4c803199d29727aba95623d666c), `app`, `routes`, and `resources/views` | 1,025 / 166 | 109 / 8 | 318 / 21 |
| [Flask `49943b5`](https://github.com/pallets/flask/tree/49943b5a94413a530761350f04e896f76e8d620e), `src/flask` | 19 / 0 | 5 / 2 | 12 / 3 |
| [Juice Shop `266448a`](https://github.com/juice-shop/juice-shop/tree/266448aba68cd8ba5915f526a128da4fa7bc3f9f), complete checkout | 896 / 97 | 114 / 23 | 128 / 27 |

The Juice Shop in-session replay opened Comprehensive from a newly built manual Value inventory, revalidated the two saved Sol drafts, and preserved the exact Value parent. The CLI rejected a repeated extension. A retained Comprehensive publication round-tripped through two separate local Turso page replicas. The offline launcher comparison matched the transmitted schema across both builds and both turns for the Release and Native AOT comparisons.

## Database family layout

The first operation family brings 61 query rules, 10 parameterization rules and both database relationships under `rules/database/`. Shared origin sets have one YAML source. The compiler collects rule and relationship files and uses stable historical order for existing IDs. The manifest carries source paths and rule capabilities for discovery. The embedded ZIP still supplies the runtime, review renderer and inspection CLI. [Family authoring guide](rule-catalog.md)

The Kotlin split repeats one file-local guidance anchor to keep the expanded review text identical. The SQL relationship binds the `query` role to SQL parameterization. The NoSQL relationship binds different input roles, `nosql_query` and `nosql_expression`. Both appear in a capability search. Inspect the roles before applying either relationship to a rule.

Use Release builds of the base and candidate from separate checkouts. Repeat the CLI and launcher checks on Linux x64 Native AOT for the pilot.

```sh
python3 docs/catalog_pilot_checks.py layout "$BASELINE_PACK" "$CANDIDATE_PACK"
python3 docs/catalog_pilot_checks.py cli "$BASELINE_CLI" "$CANDIDATE_CLI" --php
python3 docs/catalog_adapter_checks.py "$REVIEWER_CHECKOUT" "$BASELINE_CLI" "$CANDIDATE_CLI"
dotnet test --solution Mehscan.slnx -c Release
```

- Compare every compiled payload byte, ordered ID and semantic revision. The manifest may reflect source moves and discovery metadata. Verify that a file rename with its original timestamp updates source provenance on the next incremental build, and that removing the old path leaves no duplicate definitions.
- Compare evidence, paths and review jobs. Read the original saved inventory with the candidate and compare Value and Comprehensive requests and their bindings. Confirm rejection of an incompatible catalog revision. Saved plans and worker bindings still enforce their engine identity.
- Compare actual initial and continuation prompts and transmitted response schema bytes at the offline launcher. Provider cache-hit rates require separate measurement.
- Start from `catalog list --cwe CWE-89 --language kotlin`. Find the Exposed query rule, use its `query` capture and the relationship's input role to find the applicable protection, and open the source files reported by `catalog explain`. Try extending a same-shape API in one matcher and its language fixture. Use the expanded diff to verify exactly which alternatives changed before moving another family.

The Release comparison against `352b6d2` matched every payload byte across 432 rules and 52 relationships, plus the semantic revision `2d1c54c512766d844ac9d81b10057bb84f9cd6c65b33e0c2bdee90a14b307f1b`. All 461 solution tests passed. An incremental rename with the file's original timestamp and the subsequent rename back both updated `catalog explain`. Release and Linux x64 Native AOT matched evidence, paths, review jobs, saved Value and Comprehensive requests, initial and continuation prompts, and the transmitted response schema.

The CLI lookup reached the Exposed query from the Kotlin and CWE filters and located the protection through its query role. A temporary same-shape matcher edit in a separate catalog copy added exactly two alternatives to each of its JavaScript, TypeScript and TSX identities. A repeat build from identical inputs reproduced the ZIP byte for byte.

## Filesystem family layout

The second migration moves 49 rules covering file access, archive entry paths, path canonicalization and containment, plus the five relationships whose sink reads or writes a file. The shared containment mapping stays with those relationships. The uploaded-path relationship belongs with filesystem writes, and the streamed-content relationship belongs with its `file_upload` sink. The Kotlin split copies its existing file-local guidance anchor to preserve the expanded text.

Repeat the same pack, Release, Native AOT and offline launcher comparisons against the database pilot. The discovery test starts with CWE-98 and PHP, finds the file inclusion rule, and follows the archive and uploaded-path relationships to the filesystem family.

All 462 solution tests passed. The layout check matched all 432 ordered rules, all 52 ordered relationships, every payload byte and the semantic revision. Release and Linux x64 Native AOT matched the scan results, saved-inventory requests and bindings, and the offline launcher prompts and response schema. The Release comparison on the pinned Juice Shop checkout matched 896 evidence rows and 97 paths. Reading the same saved inventory reproduced all 114 Value entries and 128 Comprehensive entries, along with their 23 and 27 request files, respectively.

## Upload family layout

The third migration moves 35 rules for upload APIs, uploaded content and paths, and filename validation. C# streaming and Kotlin multipart each keep their related definitions together. The PHP upload move joins the upload API rules. Kotlin script evaluation has its own file under the legacy Kotlin tree.

The upload family owns the streamed-content relationship because its sink is `file_upload`. Upload paths reaching filesystem writes still resolve through `rules/filesystem/relations.yml`. Uploaded content reaching deserialization and XML parsing follows the same sink ownership. The discovery test resolves a C# multipart rule and its storage operation, then finds the filesystem relationship through the Kotlin filename rule.

All 463 solution tests passed. The layout comparison against the filesystem pilot matched all 432 ordered rules, all 52 ordered relationships, every payload byte and the semantic revision. Release and Linux x64 Native AOT matched scan results, saved Value and Comprehensive requests and bindings, and offline launcher prompts and response schema. The Release comparison on the pinned Juice Shop checkout matched 896 evidence rows and 97 paths, including all 13 upload evidence rows.

## Kotlin JDBC typed rule pilot

The two JDBC rules now own their receiver and call shapes in a Kotlin `typed_call` model. Prepared statement tracking is selected explicitly by `jdbc_prepared_uses` and runs in the existing C# analysis. The two shipped rules cover their original call shapes. Try the following edits in a separate copy when changing the authoring model.

| Edit | Expected result |
| --- | --- |
| Allow two arguments for `executeLargeUpdate` on the existing Statement model | Only the typed Statement call emits the existing rule ID. The same-name local method yields no evidence. |
| Add a fresh rule ID for the two-argument `executeUpdate` call | The new model emits its own evidence ID and query capture through the existing resolver. |
| Add `setNString` to the binding methods in `AddPreparedUses` | The added binding is attributed to its own prepared statement alongside that statement's execution. A neighboring preparation retains its own facts. |

The isolated build passed all three authoring trials. The shipped Release suite passed 471 tests. The Release comparison against `d4c10c3` matched complete reports across 37 Kotlin fixtures, including 57 paths and 35 JDBC observations. Six JDBC fixture review-job comparisons also matched. The generated pack differs in the two JDBC entries and manifest. The model transition has a new catalog revision, so rebuild saved inventories before preparing further review work. The compatibility check compares rebuilt Value and Comprehensive requests after verifying each request's binding. [Authoring reference](rule-catalog.md#express-a-matcher-once)

Linux x64 Native AOT matched scan reports and review jobs on the six JDBC fixtures. Both Release and Native AOT matched the offline launcher's initial and continuation prompts and transmitted response schema.

## Kotlin persistence and Spring JDBC

The next slice moves EntityManager and the Spring JDBC template into the typed rule model. A single rule can list several receiver types with a common role map. An individual method can list plain positional call shapes and shapes with a trailing lambda. The counts describe the arguments inside the parentheses.

The tests verify that both persistence package names resolve, that the Spring callback forms capture the SQL argument, and that explicitly typed non-string operands and same-name local receivers are excluded. The existing receiver inheritance tests continue to exercise source-owned overrides and constructor branches.

All 476 Release solution tests passed. The pack comparison against `cae6013` found changes in the two detector entries and the manifest. Expanded call shapes, capture roles and their order matched. Release and Linux x64 Native AOT both matched 37 Kotlin scan reports, including 57 paths and 16 observations from the migrated rules, and six affected review-job reports. Rebuilt Value and Comprehensive request content matched after verifying each inventory binding. The offline launcher reproduced the initial and continuation prompts and response schema. Rebuild inventories for the new catalog revision.

## C# rules and relationships

The C# migration moves 20 shared source files and 38 relationships into operation families. The layout-only build reproduced every payload byte and the semantic revision of `abf93e6`. All 40 authored C# definitions now have family paths.

The executable catalog binds 35 C# pattern definitions to their existing consumers through `csharp_passes`. The other authored entries use procedural detectors or catalog metadata. The scanner keeps the registered evidence order and adds newly bound catalog patterns to the implemented-rule list. The C# discovery view shows all 183 entries, including 143 procedural-only detectors. It also shows the native input-flow builder with its implementation source. The flow builder uses its own operand and control checks to admit C# paths. [C# authoring reference](rule-catalog.md#express-a-matcher-once)

An isolated authoring trial added a relative URI pattern through `csharp_passes: [HttpClients]`. The new ID appeared in the implemented-rule list, emitted its captured operand and resolved to its YAML and C# owner in `catalog explain`.

All 480 Release solution tests passed. Release and Linux x64 Native AOT matched full evidence reports across 70 C# fixture roots, including 1,638 evidence records and 319 paths. All 67 review-job reports matched, and the Native AOT comparison found every emitted C# rule ID in the catalog. Rebuilt Value and Comprehensive request content matched after checking each inventory binding. The offline launcher reproduced the initial and continuation prompts and response schema. Rebuild inventories for the revision containing the pass bindings.

## Complete catalog migration

All 432 authored rules and 52 relationships now live in their operation families. The layout-only pack reproduced the previous payload bytes and semantic revision. C/C++ and Python now load their complete authored catalogs for evidence or definitions. JavaScript, TypeScript and TSX use `evidence: metadata` for the 21 entries previously excluded from their evidence matcher selection. Raw matching still uses those entries. The evidence-selection change affects the three language payloads and manifest, so rebuild inventories for the new revision.

`catalog list` exposes existing procedural registries across languages. `catalog explain` reports the pattern or definition pass, the procedural registry, or the catalog-only status. For rules emitted by project analysis, the same command can read scan evidence to show the reported engine, capture roles and owning pass. An actual Go scan exercised this lookup.

All 483 Release solution tests passed. The Release smoke comparison covered all 12 authored languages. Saved Value and Comprehensive request content matched after each inventory binding was checked. The offline launcher matched both prompts and the transmitted response schema.

Linux x64 Native AOT matched 219 scan reports across the language corpus, including Ruby, Razor and WebForms. Those reports contained 4,368 evidence records and 697 paths. All 212 review-job comparisons and ten raw JavaScript and TypeScript match comparisons also matched. The packaged CLI resolved a project-emitted Go rule from its scan evidence. Rebuilt Value and Comprehensive requests and the offline launcher inputs passed the same comparisons.
