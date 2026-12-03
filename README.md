# Mehscan for .NET 11

Mehscan’s .NET 11 CLI runs structural queries, declarative rules and evidence scans for C#, Razor, Blazor, Web Forms, Go, Rust, Java, Kotlin, JavaScript, JSX, TypeScript, TSX, EJS, Vue, Python, Ruby, PHP, Blade, C and C++. Python evidence currently covers a subset of the reference rules. Scans can target a directory, Git changes or a file list. Every structural-query language uses the C# ast-grep matcher and managed Tree-sitter runtime to parse UTF-8 source. [Port status and verification](MIGRATION.md)

For rule syntax, relationships and the catalog inspection command, see the [catalog authoring guide](docs/rule-catalog.md).

The Build and test workflow produces Native AOT preview archives for Linux x64, Windows x64, Intel macOS and Apple Silicon. [Install a preview archive](docs/dotnet-preview.md)

## Build and run

Install the .NET 11 SDK, CMake 3.20 or newer, and a host C toolchain. The first build restores managed packages from NuGet. CMake builds the filesystem helpers. The managed runtime, external scanners, lexers and compressed parse tables are checked in and build with the .NET SDK. Maintainers can run `python3 native/vendor/refresh.py` to regenerate the archives. It downloads individual C files and headers from the upstream commits in `native/vendor/packages.lock` and verifies each file before packaging it.

From the repository root, run

```sh
dotnet build Mehscan.slnx -c Release
dotnet run --no-build -c Release --project Mehscan.Cli -- scan ./Mehscan --format matches
dotnet run --no-build -c Release --project Mehscan.Cli -- investigate structural ./Mehscan --language csharp --pattern 'Console.WriteLine($VALUE)'
dotnet run --no-build -c Release --project Mehscan.Cli -- investigate --help
```

For a Linux x64 host with GCC and the .NET Native AOT prerequisites, publish with

```sh
dotnet publish Mehscan.Cli -c Release -r linux-x64 -p:PublishAot=true -p:CppCompilerAndLinker=gcc -o publish
./publish/mehscan --help
```

Keep the native filesystem helper library (`mehscan_syntax`) beside the executable. The CMake build targets the host architecture. Linux x64 is the verified platform.

Use `scan --timings` to write a JSON profile to standard error. It records source discovery and reading, parsing and project indexing, declarative pattern counts, path analysis and finalization. Java scans also report grammar initialization, catalog loading, pattern compilation, report materialization and JSON output separately. The normal scan output still goes to standard output. `investigate review-inventory --timings true` includes the same profile. Cached marker continuations report zero scan work.

Linux x64 benchmarks compare the framework-dependent Release build, Native AOT and the Rust v0.19.0 release on a small Razor project, the eShop Blazor storefront, combined .NET fixtures and the scanner’s own source. The results include startup time, memory use and full report equality checks. [Scan performance comparison](benchmarks/scan/README.md)

The `mehscan benchmark ROOT --manifest PATH --format json` command checks a v0.19.0 SAST benchmark manifest against local source. Each fixture runs twice to check deterministic evidence, paths and coverage. Add `--include-optional` to measure optional corpora against their file counts and source-line expectations. Manifests and fixtures must resolve beneath the workspace root.

Use `mehscan evaluate prepare ROOT --manifest PATH` to generate matched trials with source alone, source plus evidence, and source plus candidates. Use `evaluate review-prepare` for verdicts on individual review packets. Each command writes an offline JSON pack to stdout. Score a saved provider response with the same root and manifest using `evaluate score` or `evaluate review-score` and `--responses FILE`. Pack IDs bind responses to the supplied evidence. Pack preparation includes source text. As in v0.19.0, its default scan runs with secret detection disabled.

For .NET, the v0.19.0 matched-source manifest accepts C# files. The verdict selector requires a review with a matching language, location and optional rule ID. Standalone template packets without a language field remain available through `investigate review-jobs` and `investigate review-bundles`.

Run the xUnit suites with `dotnet test --solution Mehscan.slnx -c Release`. [Test projects and coverage](tests/README.md)

## Source layout

`Mehscan.Cli` owns command parsing, dispatch and terminal output. It references `Mehscan.Core`, the scanner and workflow library in the `Mehscan/` directory. Core references `AstGrep` for structural matching and the managed parser, and `Mehscan.Turso` for sync transport and replica handling. Native AOT publishes one `mehscan` executable with the native filesystem helper library beside it.

| Location | Responsibility |
| --- | --- |
| [Mehscan.Cli](Mehscan.Cli) | Command dispatch, options and help |
| [Workspace](Mehscan/Workspace) | Repository discovery, source ranges, ignore rules and changed-file scopes |
| [Scanning](Mehscan/Scanning) and [Languages](Mehscan/Languages) | Scan orchestration, evidence, path candidates and language adapters |
| [Queries](Mehscan/Queries) | Structural, symbol, text and evidence queries |
| [Review](Mehscan/Review) | Inventories, jobs, bundles, planning, state, memory and publication |
| [Mehscan.Turso](Mehscan.Turso) | Hrana transactions, page updates, SQLite WAL and Turso replica formats |
| [Reporting](Mehscan/Reporting) and [Contracts](Mehscan/Contracts) | Output formats, JSON serialization and persisted schemas |
| [Evaluation](Mehscan/Evaluation) | Scan benchmarks and offline review evaluation |

## Adding a language

The scanner discovers files and plans the changed-file scope once. It groups selected files by language, calls each registered evidence pass once per batch, then combines coverage, evidence, paths and diagnostics in report order. A pass owns its parser choice, rule compilation, project indexes and worker loops. [Scan entry point](Mehscan/Scanning/Scanner.cs) · [Pass registry](Mehscan/Scanning/LanguageScan.cs)

1. Put the analyzer under `Mehscan/Languages/<family>/`. Register its grammar IDs and any embedded-template extensions in the pass registry. For a new source extension, also map it to its grammar in repository discovery. [File recognition](Mehscan/Workspace/Repository.cs)
2. Implement `LanguageEvidence Scan(SourceFile[] files, ScanContext context)`. Return one coverage row per selected file, including unreadable files and parse failures. The result carries the active rule IDs and optional diagnostics. A typed `FileEvidence<T>` keeps the analyzer’s evidence and path lists available for project-wide linking. A new evidence record also needs registration on the serialized `EvidenceItem` base type. [Result contract](Mehscan/Scanning/LanguageEvidence.cs) · [Wire types](Mehscan/Scanning/EvidenceReport.cs)
3. Use `context.Workers` for file-level parallelism. For cross-file rules, build the project index before collecting results. On an impact scan, `context.Discovered` supplies surrounding files for resolution and the input batch defines which files to report. The Ruby pass shows a small two-stage implementation. [Scan context](Mehscan/Scanning/ScanContext.cs) · [Ruby scanner](Mehscan/Languages/Ruby/RubyScanner.cs)
4. If review packets need language-specific source context, keep the implementation under the family’s `Review/` directory and connect it through the review dispatcher. Embedded-language readers live under `Templates/`. [Review dispatch](Mehscan/Review/Context/LanguageReviewContext.cs) · [JavaScript review context](Mehscan/Languages/JavaScript/Review/JavaScriptReviewContext.cs)

Use the [language-port checklist](docs/language-port-checklist.md) to verify cross-file resolution, compare scan coverage and review admission, and measure Release Native AOT performance.

## Scanning JavaScript and TypeScript

Run `mehscan scan ./app --format json` to get evidence, bounded security paths and per-file coverage. The scanner recognizes JavaScript, JSX, TypeScript, TSX and the CommonJS and ES module extensions. It scans executable inline JavaScript in EJS templates and inspects scripts, template directives and DOM refs in Vue single-file components. Embedded evidence points to the original file. Use `mehscan investigate structural ./app --language tsx --pattern 'fetch($URL)'` to query a syntax pattern directly.

The source analysis resolves ES imports, CommonJS bindings, package re-exports, TypeScript path aliases, npm and pnpm workspace packages, and local helpers. It includes browser HTML and navigation, request handling in Express, Fastify, NestJS and Next.js, serverless handlers, SQL, filesystem operations and authentication policy. The migration notes give the measured coverage against v0.19.0. [JavaScript and TypeScript verification](MIGRATION.md#javascript-and-typescript)

## Scanning Java

Run `mehscan scan ./service --format json` for Java evidence and bounded source paths. The scanner reads checked-in `.java` files and resolves imports, local types and unique Spring controller-to-service handoffs from source. It covers Servlet and Spring input, JDBC and Spring Data, filesystem and archive operations, HTTP clients, XML and deserialization, output encoding, and security configuration. `investigate review-inventory` exposes the same evidence through Value and Comprehensive selection. [Java verification](MIGRATION.md#java)

## Scanning Kotlin

Run `mehscan scan ./service --format json` for `.kt` and `.kts` evidence. The scanner applies the shared Kotlin catalog, resolves supported JVM receivers, and links Spring MVC and Ktor request operands through bounded helper returns and Spring Data property writes and reads. `investigate review-inventory` exposes Value and Comprehensive selection with source context for Spring method security and configured Ktor modules. Rebuild a saved inventory if the scanner reports a Kotlin analysis revision change. [Kotlin port audit](docs/kotlin-parity-audit.md)

## Scanning Go

Run `mehscan scan ./service --format json` for Go evidence and paths. The Go pass resolves import aliases, receiver types, struct fields, and unique helpers within a package or across scanned packages in a `go.mod` module. It also resolves supported methods promoted through embedded types. It covers HTTP and gRPC inputs, `database/sql`, pgx, sqlx, GORM, XORM, MongoDB, LDAP, process launches, filesystem operations, templates, cookies and transport policy. Fixed SQL stays in evidence and its proof is available in the review inventory audit. Traced SQL inputs enter Value and unresolved query observations enter Comprehensive. [Go verification](MIGRATION.md#go)

## Scanning Rust

Run `mehscan scan ./crate --format json` for Rust evidence and paths. The parser and analyzer run in C# and read `.rs` files, discovered Cargo manifests, and source module declarations. The scan recognizes Axum, Actix, Warp and Iron inputs or output boundaries, SQL and MongoDB calls, filesystem operations, process execution, and outbound HTTP. Cargo targets and source-owned dependencies can supply receiver field types, inherent methods, and helper return types. Cross-file paths can retain the original input and the call that forwards it. Test-only modules are excluded by default.

`investigate review-inventory` also prepares source-bound Rust questions about allocation, archives, unsafe memory, parser availability and credential policy. It preserves fixed SQL proofs and groups unresolved SQL calls by their local query producer when available. Use `investigate rust-advisories` for the separate offline Cargo.lock check. [Rust port verification and limits](MIGRATION.md#rust)

## Repository investigation

| Command | Result |
| --- | --- |
| `investigate provenance ROOT` | Shows literal package entry points and script references, source-map relationships, and generated or distribution headers. Each candidate records the file and SHA-256 of the bytes used. Accepts `--path-prefix`, `--inventory DIR`, `--limit`, and `--journal`. |
| `investigate rust-advisories ROOT --database DIR` | Compares stable crates.io versions in `Cargo.lock` against a local RustSec database. Reports affected versions, patched and unaffected ranges, affected functions and targets, and input hashes. Diagnostics identify incomplete version checks. Accepts `--include-informational false` and `--output FILE`. |
| `investigate native-call-sites ROOT --callee NAME` | Lists C and C++ call expressions with the requested terminal spelling, their arguments, enclosing symbol, and expression context. Recovered files are identified in the response. Accepts `--path`, `--limit`, and `--journal`. |

Provenance inspects up to 8 KiB per source header and 2 MiB per package manifest or source map. It resolves references against discovered repository files. Package scripts are read as text. Advisory matching uses the supplied database snapshot and leaves runtime applicability for review.

## Building reviews from source

```sh
mehscan investigate review-jobs ./app --limit 20 --offset 0
mehscan investigate review-tasks ./app --context-lines 4
mehscan investigate review-bundles ./app --output ./review-run
mehscan investigate review-bundles ./app --inventory ./inventory --review-ids "$review_id" --output ./chunk
```

The first two commands emit a page of reviews or individual reviewer tasks. Bundle generation writes a manifest, request files, a source binding and a response directory. Use `--max-reviews` and `--max-bytes` to bound each request. For a full run, `--max-total-reviews` reserves capacity across capability families and records deferred IDs. A selected run inherits its inventory's repository identity, source scope and material policy. It checks the source fingerprint before publishing. Pass `--ledger` with a selection to catch IDs that already have finalized decisions. Use `--timings true` to write a phase breakdown to standard error.

C# review jobs include bounded helper definitions and call sites, registered routes, ASP.NET authorization and configuration evidence. In repositories containing several services, each review includes framework imports and manifest declarations from the applicable project scope.

A Razor raw-output review can trace its model property through an observed assignment, a bound request input and a matching persistence call. When a view follows the MVC directory conventions, the request can also include its partial, controller action, retrieval helper and model declaration. Reviewers use these locations to check persistence, retrieval and encoding at runtime.

## Working with saved reviews

Use `memory lead-import` to retain a SARIF 2.1.0 artifact as external leads under the repository identity of a saved inventory. The receipt carries the artifact SHA-256, original results and stable origin IDs. Mehscan verifies source locations when the run identifies one applicable revision and the path and line range match the current inventory. Each verified binding carries the file SHA-256. Locations with unresolved URI bases or stale evidence stay open as unbound leads. Reimporting identical bytes preserves origin IDs, and inspection rechecks bindings against the supplied inventory.

```sh
mehscan memory lead-import --source-root . --inventory ../inventory --sarif ../results.sarif
mehscan memory lead-list --source-root . --inventory ../inventory
mehscan memory lead-list --source-root . --inventory ../inventory --artifact SHA256
```

`memory lead-match` inspects candidate review IDs at each verified source location. For a native path it checks both the producer scope and the operation. Submit an attributed request to link a claim to a uniquely scoped review, open a source question, request reassessment, or retain an unresolved question. Use `investigate source-review-plan` for the assignment ID and citations in an open proposal. [Lead match request schema](Mehscan/Contracts/lead-match.schema.json)

```sh
mehscan memory lead-match --project-run ../inventory/project-run.json --artifact SHA256
mehscan memory lead-match --project-run ../inventory/project-run.json --artifact SHA256 \
  --input ../matches.json --output ../matched-inventory
```

Use `--output` when the request opens a source question. The receipt gives the derived project run and the review IDs that need work. A link can reference an applicable decision already in the stream. Subsequent work exposes stored matches under `payload.knowledge.lead_matches`, and a reassessment becomes a premise for the affected review. Record the answer and any supersession through `state record`.

Use `memory lead-propose` to prepare one claim for assisted review. The packet contains the original message, verified scopes, bounded source excerpts and candidate review IDs. `--threat-model` also includes matching flow and check revisions for the project's deployment. Packets contain source text. Keep the packet, reviewer response and receipt together to reproduce a proposal.

```sh
mehscan memory lead-propose --project-run ../inventory/project-run.json --artifact SHA256 \
  --origin ORIGIN_ID --threat-model MODEL_ID > ../proposal-packet.json
mehscan memory lead-propose --project-run ../inventory/project-run.json --artifact SHA256 \
  --origin ORIGIN_ID --threat-model MODEL_ID --packet ../proposal-packet.json \
  --input ../proposal-response.json --model MODEL_VERSION > ../proposal-receipt.json
```

Supply the reviewer with the packet and [lead match request schema](Mehscan/Contracts/lead-match.schema.json). The response envelope contains `packet_id` and `match_request`. An optional `model_links` array contains `claim_id`, `model_candidate_id` and `reason` for each proposed link. Validation checks the current packet and returns a `proposal_only` receipt with the input and output SHA-256 hashes, reviewer contract version and dispositions. After reviewing a draft, set your attribution on the extracted `match_request` and submit it through `memory lead-match`. Model links in the receipt are suggestions for the reviewer who maintains the threat model.

Use `memory model-import` to retain a structured threat model with its flows, checks, exclusions and evidence. Source evidence paths are relative to the scan root. Put deployment evidence beside the model and refer to it by a relative path and its SHA-256. The import verifies citations and deployment scopes and retains the original model and deployment artifact bytes. New revisions name the current head as parent. An exact retry returns the stored revision. [Threat model schema](Mehscan/Contracts/threat-model.schema.json)

```sh
mehscan memory model-import --source-root . --inventory ../inventory --input ../model.json
mehscan memory model-list --source-root . --inventory ../inventory --model MODEL_ID
mehscan memory model-list --source-root . --inventory ../inventory --model MODEL_ID --revision REV
```

For either input, the declared revision can be the `source_fingerprint` from `memory snapshot`, an exact Git HEAD commit, or a `sha256:` digest of the inventory's UTF-8 path-and-hash manifest. The manifest uses source-relative paths ordered by Unicode scalar value, with each row encoded as path, tab, lowercase file SHA-256 and newline. Git-bound citations also have to match the commit's file bytes. Intake preserves source and deployment provenance for later review. Native review decisions are recorded through the review workflow.

Bind a deployment with `project bind --deployment ID` or the `deployment` field in `project prepare` configuration. Use the model's exact deployment ID. Work packages include source-only obligations and obligations for the bound deployment. When the project has no deployment, work packages include source-only obligations. A named model check stays visible even with zero selected native review IDs.

Use `memory model-work` to get a check's revision, evidence, pending reason and `basis_id`. To record an attributed answer, send the `basis_id` and `last_decision_id` as `parent_decision_id` in `memory model-decide`. A named deployment requires its own current deployment evidence. New requirement revisions, replaced or withdrawn evidence and changes to deciding source ranges reopen dependent answers. `--history true` returns earlier model decisions and their original evidence. [Model decision schema](Mehscan/Contracts/model-decision.schema.json)

When evidence for a deferred check changes, the work package asks the reviewer to revalidate its scope and exposes the earlier request as `historical_missing_fact`.

Work packets prioritize open model checks within the context size limit. `omitted_model_checks` counts additional applicable checks available through `memory model-work`.

```sh
mehscan memory model-work --project-run ../inventory/project-run.json --model MODEL_ID
mehscan memory model-decide --project-run ../inventory/project-run.json --input ../decision.json
```

Use `memory model-delta` to compare modeled obligations between a saved baseline and a new inventory in the same repository, stream, and deployment. Capture the baseline before changing source, models, evidence, or catalogs.

```sh
mehscan memory model-delta --project-run ../base/project-run.json > ../model-baseline.json
mehscan memory model-delta --project-run ../head/project-run.json --baseline ../model-baseline.json
```

The comparison reports each check's previous and current evidence, decision, and disposition. `checks_to_review` includes new and pending obligations, changes in their deciding evidence or linked reviews, and checks missing from the current model. Review missing checks to confirm their scope was intentionally retired. A catalog revision change calls for another look at checks that depend on linked reviews. The command reads review memory and leaves assessment and scan execution to the existing workflow.

Native state and retained review reuse use the same deployment binding. Deployment-bound batches can be inspected through local export. The publication format currently accepts source-only reviews.

### Move a review case

Use `memory case-export` to save review memory, versioned models, detector feedback and native review history in one local JSON archive. The archive includes the original SARIF and deployment artifacts along with their digests. Restore it into a fresh persistent project with the same repository identity, repository-relative scope, stream and deployment. Checkout directories may differ. An exact restore retry returns the same archive ID. [Record detector feedback](docs/rule-catalog.md#retain-detection-feedback-from-a-reviewed-case)

```sh
mehscan memory case-export --project-run ../inventory/project-run.json --output ../case.json
mehscan memory case-restore --project-run ../fresh/project-run.json --input ../case.json
mehscan memory case-history --project-run ../fresh/project-run.json
mehscan memory case-open --project-run ../fresh/project-run.json --output ../restored-questions
```

`case-open` builds an inventory from archived source questions on the matching snapshot. Use its project receipt to claim and prepare the next review. Model checks and historical context are available in ordinary work after restore. On a changed checkout, the review identifies stale references for reassessment and retains their history. A new native decision still goes through ordinary review admission.

Restore validates the archive and its required references before committing the case in a single local memory transaction. The archive holds the source hashes and relative citations needed to check the destination and can contain private source excerpts and deployment evidence.

The CLI can open inventories, ledgers and review requests produced by v0.19.0.

```sh
mehscan investigate review-inventory-list --inventory inventory-dir --ledger ledger.json --selection value
mehscan investigate review-inventory-list --inventory inventory-dir --group-by implementation --limit 20
mehscan investigate review-bundle-list --bundle request.json
mehscan investigate review-card --bundle request.json --review-id "$review_id"
mehscan investigate review-sweep --bundle request.json
mehscan investigate review-response-schema --bundle request.json --output response.schema.json
mehscan investigate review-bundle-diff --before previous-run --after current-run
```

Run `review-bundle-list` to get a review ID for `review-card`. A card shows the selected anchor, packed source, and suggested lookups. A sweep collects the cards in source order and shares repeated questions and source excerpts. Conflicting text for the same range produces an error so you can inspect the individual cards. Each review retains its own ID and selected anchor.

Create a review inventory with `mehscan investigate review-inventory ROOT --output DIR`. It records the scan, review IDs, structural identities, admission decisions and coverage for C#, Razor, Blazor and ASP.NET Web Forms. Pass `--files-from PATH` or `--changed-from REF` to prepare a changed-files inventory. `--diff-mode full|impact|files` sets the scan scope. Use `--repository-key KEY` when review identities must follow a repository across checkouts.

Use `investigate source-review-plan ROOT --inventory DIR` to prepare byte-bounded source assignments from a saved inventory. The plan records exclusions for supporting code, including schema-only EF migrations and passive C# data shapes. `--include-supporting-source true` expands the assignment scope. A project close receipt supplies the comprehensive review selection. Use `investigate source-review-check ROOT --inventory DIR --input admission.json` to validate a proposal and its citations against the assigned source. To save those questions for review, run `investigate source-review-admit ROOT --inventory DIR --input admission.json --output NEW_DIR`. The output directory contains the derived inventory, coverage overview and source-bound scan cache. The command returns a review ID for each proposal. Both commands also accept a separate plan file with `--source-plan FILE`.

Use `investigate review-facts ROOT --inventory DIR --notes notes.json --output facts.json` to attach reviewer notes to an inventory. Each note supplies a contract, a statement, source line citations and remaining checks. Reopen it with `--facts facts.json` to verify the citations against the current source. An optional `--contract` selects one set of notes.

Use `--runtime observations.json` in place of `--notes` to record a supplied Kotlin deployment observation. Ktor module and Spring method-security observations bind to the exact review, scan fingerprint and cited source hashes. [Kotlin runtime observation format](docs/kotlin-parity-audit.md#kotlin-runtime-observations)

For a large ASP.NET review, `investigate review-inventory ROOT --continue-from DIR --marker-page N --output NEXT_DIR` opens the next page of mutation-handler questions. The inventory overview records how many markers were recognized, admitted and deferred.

Start a local project review with `mehscan project prepare ROOT --config FILE --output NEW_DIR`. Place the config and output outside the source directory. The JSON config needs a stable `repository_key` and can set a default `stream`. Preparation writes an inventory and a project receipt, and captures a local source snapshot. Pass `--memory-mode temporary` for a run without persistent review memory.

Pass `--syntax-cache DIR` to `project prepare` or `investigate review-inventory` and reuse that directory across scans. Choose a local directory you control outside the source tree and the project output. Mehscan reuses C# parse results for identical source bytes and the same parser build. Each scan rebuilds project context, applies the current rules, and assembles a fresh inventory and review queue. The command receipt reports cache hits and parser calls. Missing, incompatible, or damaged entries trigger a fresh parse. You can delete the cache directory to reclaim its disk space.

With a `remote` in the config, add `--pull true` to read published assessments, file dependencies and resolutions. To compare published reviews for a known baseline, also pass `--base SNAPSHOT --base-inventory FINGERPRINT`. HTTPS and `turso://` endpoints accept a bearer token from `MEHSCAN_TURSO_AUTH_TOKEN`. Local Turso servers can use HTTP on localhost.

Create a dedicated publication database with `mehscan memory sync init --replica FILE --remote URL --repository-key KEY --source-root ROOT`. A second writer can use `memory sync pull` with its own replica file. An existing full-page replica requests the pages changed since its last synchronized revision. The client reapplies unpublished review rows before installing the updated replica. A fresh replica or a rejected page update uses a full snapshot. An unchanged revision needs only a revision check. `memory sync checkpoint` compacts the local WAL offline and preserves the page history needed for a later pull.

For a C# or v0.19.0 publication replica, `mehscan memory sync status --replica FILE --remote URL --repository-key KEY --source-root ROOT` reports the revision, pending changes and WAL sizes. Use `memory sync context` with the same arguments plus `--inventory DIR --stream NAME` to inspect its published and locally staged review context offline. On a full Turso page replica, `memory sync stage` adds a retained batch or a shared resolution. Supply `--close-receipt FILE` or the source, inventory, stream and batch explicitly. `memory sync push` sends staged publications and records the server acknowledgement. Both commands use the v0.19.0 change log, so either CLI can push or inspect staged reviews.

The project receipt records whether the selected context was pulled, cached, uninitialized or unavailable. A busy replica or an unsuccessful network request can use a previously fetched view for the same repository, snapshot, inventory, stream and baseline. The .NET reader uses Turso’s Hrana SQL API and records request and response body sizes. WAL and pending change counts are zero for this read-only session. The revision comes from the server when available. The `changed` flag compares the selected view with the previous cached view for that scope.

Use `mehscan project bind --source-root ROOT --inventory DIR --stream NAME` to attach an inventory to a review stream. The command returns the path to its new `project-run.json`. Open it with `mehscan project resolve --project-run FILE`. A Git-backed inventory needs an explicit repository key at creation time.

Use `mehscan state plan-template --project-run FILE` to generate the initial completion plan. You can also pass `--inventory DIR --source-root ROOT`. The default selects every review ID. With `--policy value --selection policy`, the plan records the reason for each initial deferral. Changed files start as unassessed, including deleted and unsupported files.

Save the template as a JSON file and submit it with `mehscan state plan --project-run FILE --claim CLAIM --input DRAFT --operation-key KEY`. The receipt returns the plan ID. To replace the plan, pass that ID with `--expected-plan-id`. `state status` reports missing decisions, unresolved questions, coverage limits and progress on changed paths. `state history` preserves each revision.

To bind a plan to a reviewer package, add `--skill-root DIR`. The runtime contract records its content hash, worker protocol and research limits. It accepts optional primary and expert provider contracts. Use `mehscan state runtime-template --skill-root DIR` to inspect this contract independently. Native AOT records the SHA-256 of the running executable. Framework-dependent builds bind the managed scanner and its analysis dependencies. A runtime-bound plan identifies the build that prepared it.

Export reviewer work with `mehscan state work --project-run FILE --claim CLAIM`. Save its JSON and pass it to `state record --work-package FILE` or to a plan replacement. The package binds the review IDs, parent decisions, source, plan, pending evidence and applicable knowledge. Use `--review-ids ID,ID` to select a subset. For a runtime-bound plan, supply the same skill and provider contract when requesting and recording work.

For multiple reviewers, reserve a package with `state allocate --project-run FILE --claim CLAIM --work-package FILE --worker LABEL --operation-key KEY`. Pass the returned assignment ID and original package to `state record`. Use `state release` to make unfinished work available again. Tiered review accepts a `--review-execution FILE` receipt with its source-bound assessment files.

Record an open question with `state pending` or a group with `state pending-batch`. Pass `--input FILE` to identify the explicit check on a pending decision or changed path. Use `state fact` to attach an answer and current-source line references. Then `state work --resume-only true` returns decision reviews with fresh evidence. Recording a response updates the review history.

`mehscan memory location --source-root ROOT --inventory DIR` prints the local journal and database paths. `mehscan memory snapshot --source-root ROOT --inventory DIR` captures the source fingerprint and file hashes. Pass a previous snapshot ID with `--base ID` to list added, modified and removed files. Both the .NET and v0.19.0 CLIs can update the same local database.

A manual review stream can span several CLI invocations. Start with the inventory and repository key used to create the review bundles. Keep the journal outside the source root. The claim receipt supplies the owner token and generation for recording and closing the attempt.

```sh
mehscan state claim --store ../journal --stream main --inventory ../inventory --source-root . --attempt-id review-1 --expected-generation 0 --operation-key claim-1
mehscan state record --store ../journal --stream main --inventory ../inventory --source-root . --run ../review-run --generation 1 --owner "$OWNER" --operation-key record-1
mehscan state end --store ../journal --stream main --repository-key "$REPO_KEY" --generation 1 --owner "$OWNER" --operation-key close-1 --status finished
mehscan state history --store ../journal --stream main --repository-key "$REPO_KEY"
```

With a prepared project, save the claim and use the project run returned by `state record` to close the exact admitted report. This example uses `jq` to read that path from the receipt.

```sh
mehscan state claim --project-run ../inventory/project-run.json --attempt-id review-1 --expected-generation 0 --operation-key claim-1 > ../claim.json
mehscan state record --project-run ../inventory/project-run.json --run ../review-run --claim ../claim.json --operation-key record-1 > ../record.json
mehscan state end --project-run "$(jq -r .project_run ../record.json)" --claim ../claim.json --status finished --operation-key close-1 > ../close.json
mehscan report --close-receipt ../close.json --format sarif --output ../findings.sarif
```

Retry an interrupted operation with its original key and arguments to recover its receipt. Use `state status` to see current decisions and outstanding subjects. Use `state history` to include prior attempts, superseded decisions and their provenance. The C# and v0.19.0 CLIs can take turns updating the same manual review stream.

Use `mehscan memory shared-facts --source-root ROOT --inventory DIR --store FILE` to read the audience and import cursor for a local shared-fact cache. Add `--input PAGE` to apply a page of attributed revisions. Review work includes applicable revisions from the enrolled audience and checks them again at admission and close.

A follow-up review can inherit the plan from a sealed close. Run `mehscan state claim --close-receipt FILE --attempt-id ID --operation-key KEY`. The claim checks the report, source snapshot and journal sequence. Add `--policy comprehensive` to extend a full-repository Value plan that was created with `--skill-root`. Use the same scanner build for the continuation.

For a named Comprehensive continuation, pass `--threat-model MODEL.json` to the packaged reviewer with the expanded `--work-plan`. Match each investigated flow and check to the same work-plan ID and question. Include source citations for exclusions and the missing facts for deferrals. The reviewer checkpoints validated answers in persistent review memory and exposes the model in its ledger. A finished close with `result.threat_model` pins an exact model revision, including when the batch has zero native assessments. Use that ID and revision with `memory model-list`. [Threat model schema](Mehscan/Contracts/threat-model.schema.json)

Every Comprehensive checkpoint carries forward its earlier flows and checks. Use an exclusion or deferral to account for scope changes. Checkpoint answers require active cited evidence and a matching deployment artifact for deployment-bound checks. `state status` derives `completion.verification_complete` from the recorded plan, current native decisions, changed-path work, pending questions and the modeled checkpoint. `report --close-receipt` uses the admitted report, the pinned model and independent named checks to show `verification_complete` for the recorded evidence. Read that field in JSON and under `publication` in SARIF, or read the verification status in the Markdown summary. Keep the journal and review memory alongside the close receipt to render modeled outcomes later.

Use `mehscan memory prepare` with the active generation, owner, source, inventory, state store, stream and skill root to get the remaining work package. Eligible settled decisions can carry forward from an earlier finished generation with the same source, plan, runtime and applicable knowledge. The receipt lists reused and remaining review IDs. Use `memory reuse` with an explicit batch and work package to select a retained batch yourself.

To retain decisions when closing a generation, supply `--source-root ROOT --inventory DIR` to `state end`. Add `--memory-store FILE` to choose the database. If retention fails after the journal closes, the receipt reports `pending`. Retrying the same close uses the original generation, even after another attempt starts. To retain an already closed current generation, run `mehscan memory retain --source-root ROOT --inventory DIR --state-store DIR --stream STREAM --generation N`. Retention stores the admitted decisions, cited source, open questions and tracked file and identifier dependencies in one database transaction.

To export the retained assessments and file dependencies for an admitted project, run `mehscan memory export --close-receipt ../close.json`. The CLI checks the close receipt against the journal, findings, source snapshot and retained batch. You can also select a batch directly with `--source-root ROOT --inventory DIR --stream STREAM --batch ID` and an optional `--store FILE`.

Use `mehscan memory import-legacy --legacy ARCHIVE --store FILE --origin NAME` to bring saved reviews from archive versions 1–7 into a local memory database. The importer checks object digests and records historical decisions, questions, evidence ranges and dependencies. Supply `--legacy-objects PACK` if the object database moved. Repeating the import with the same origin and content returns the existing digest. List saved assessments with `mehscan memory legacy-history --store FILE --origin NAME`. Add `--assessment ID` for the supporting records.

Use `memory knowledge-put --source-root ROOT --inventory DIR --input FILE` to record a contributor assertion, inference or source observation. A draft contains `key`, `author`, `origin` and `statement`. For a source observation, include the inventory paths in `source_paths`. The receipt identifies the affected reviews and the new revision. To update an item, send its current revision ID in `parent_revision`. Use `memory knowledge-list --history true` to inspect revisions and `memory knowledge-withdraw --item ID --author NAME --expected-revision ID` to withdraw one. Both commands take the same source root and inventory. All three accept `--store FILE`.

Use `memory assessments --source-root ROOT --inventory DIR --stream STREAM` to read the latest retained generation for that exact snapshot and stream. It includes each decision, open question and cited source range. To check a prior batch against a fresh inventory, use `memory compare --source-root ROOT --inventory DIR --stream STREAM --batch ID`. It reports changed files, source excerpts and sets of files referencing each tracked identifier. Both commands accept `--store FILE`.

Use `memory review-delta` to preview native reviews that need another look. Capture the baseline from a finished retained close receipt before editing the baseline checkout. Bind the head inventory to the same repository, stream, deployment, and memory store containing the retained batch.

```sh
mehscan memory review-delta --close-receipt ../base/close.json > ../review-baseline.json
mehscan memory review-delta --project-run ../head/project-run.json --baseline ../review-baseline.json
```

The report pairs unique review subjects and lists `review_ids_to_recheck` with the observed changes in scanner evidence, dependent files, cited ranges, identifier references, or review premises. Pending judgments and ambiguous bindings require review. Prior reviews with no verified counterpart remain visible in `unmatched_baseline_reviews`. A `dependencies_unchanged` result describes the recorded observations. Decision admission and exact memory reuse continue through the regular review workflow.

For JavaScript, TypeScript and TSX paths where the source is a direct argument of a uniquely identified call, the argument position helps identify the source use. Identical duplicate calls still require review. Bundle preparation uses the identity recorded in a saved inventory. If an older baseline captured a different subject key, the comparison schedules a recheck under the new binding.

Use `investigate review-ledger --inventory DIR --history RUN_ROOT[,RUN_ROOT] --output ledger.json` to consolidate completed decisions from earlier runs. Each history root supplies its inventory overview and bound review requests. Conflicting decisions stay open.

Inventory queries support filters for capability, CWE, path prefix, operand kind and contract. Group by `contract` to find shared evidence questions or by `implementation` to plan source reads. A ledger must match both inventory fingerprints and the entry count. The value queue omits completed entries and reopens deferred questions when their dependencies or related observations warrant another look.

The response schema binds the fingerprint, result count, review IDs and selected anchors to the request. The diff checks each manifest against its request files, compares historical review payloads, and reports whether content, bundle membership, layout or the shared review contract changed. Use `investigate review-bundle-triage` to bind answers to their request, `review-bundle-finalize` to validate responses, and `review-bundle-summary` to inspect the verdicts and outstanding work in a run.

## Reporting reviewed findings

Pass a review run directory or an admitted `--project-run` file to build findings from its manifest, requests and validated responses. Use `--allow-partial true` to export completed bundles while recording the outstanding reviews in the report scope.

Given a project close receipt from either CLI, `report` reads `findings.json` beside the project run named in the receipt. It checks the attempt status, generation and SHA-256 digest before writing an export.

```sh
mehscan report --run review-run --source-root . --format json --output findings.json
mehscan report --close-receipt close-receipt.json --format markdown --output review.md
mehscan report --close-receipt close-receipt.json --format json-sarif --sarif-category mehscan/triaged --sarif-run-id attempt-2 --output export.json
```

The default JSON export includes decision records for all verdicts. Markdown puts unresolved checks first and retains separate locations for findings with a shared remediation. SARIF 2.1.0 exports the confirmed findings and preserves their fingerprints and source paths. Use `--scope-label`, `--project` and `--revision` to replace the corresponding handoff labels.

## C# and ASP.NET analysis

Use `investigate evidence` to filter observations by kind, capability, language or exact path. `investigate enclosing --evidence-id ID` locates the enclosing C# symbol. `investigate units` packs nearby evidence, source and imports for a review, using bounded source windows for templates. `investigate funnel` measures compatible sources and sinks in the same symbol alongside actual linked paths.

Use `investigate structural` and `investigate outline` on `.cs` files. The managed ast-grep matcher uses the checked-in C# tree-sitter grammar. The shipped C# catalog has 40 rules with 169 pattern alternatives. Use `scan --format matches` for their raw matches.

```sh
mehscan investigate structural . --language csharp --pattern 'app.MapGet($ROUTE, $HANDLER)'
mehscan investigate outline . --path Controllers/OrdersController.cs
mehscan scan . --format evidence
```

The evidence scan identifies HTTP input parameters on controller actions and minimal API handlers, and RPC input parameters on gRPC, SignalR and WCF methods. It records the parameter name, declared type when present, binding, and source range. WCF implementations must match the signature of a unique service contract. Framework context, stream writers and service-injected arguments are excluded according to the binding rules.

For `.cshtml` and `.razor`, the built-in markup scan locates `Html.Raw` and directly rendered Blazor `MarkupString` expressions. It distinguishes HTML text, attribute, URL and JavaScript contexts and links recognized encoding controls to their output. For `.aspx` and `.ascx`, it records request-validation settings, inline output, encoding and direct request-to-output paths. Template locations preserve the reference format's UTF-8 byte columns. These passes read the checked-in files directly.

C# evidence also covers deserialization. It resolves five legacy formatter types through imports, aliases, constructors and visible receiver declarations. The nearest discovered `.csproj` supplies the target frameworks, SDK, desktop flags, formatter compatibility package and opt-in setting. The same call can be reported as an active sink, a sink with unknown runtime applicability or a non-executing configuration observation. Typed System.Text.Json reads and request-selected XML serializer types have separate records.

The response-output rules cover raw header values, content-disposition filenames, same-value newline rejection, inline HTML file results and trusted markup. Logger calls distinguish rendered messages, static structured templates and potentially sensitive arguments. Response-body evidence distinguishes writes to a framework console or typed string buffer. HTML encoding observations and their source ranges are available for review. As in v0.19.0, a path marked `protected` can associate an encoder with the same input elsewhere in the method. Inspect its recorded steps before relying on that label.

Classic ASP.NET code-behind scans recognize Web Forms request collections, upload streams, uploaded filenames, script includes and MVC request-validation attributes. A bounded cookie rule links an identity extracted from a decoded cookie to a token issuer when the method uses that identity. It records the link as syntactic evidence.

Filesystem observations distinguish a filename that selects a destination from uploaded bytes written there. The scanner resolves System.IO imports and aliases, honors source and destination argument names on copy and move calls, and records the access mode for `File.Open` and `FileStream`. If the mode depends on a runtime value, the evidence records the outstanding check. A changed-line scan retains the observations used by any returned path.

ASP.NET Core streaming uploads record request bodies, multipart section contents, and filenames parsed from content-disposition headers. Copy operations are linked to file-backed destinations. Request and reader limits are recorded as configuration evidence.

Console input is tracked when its enclosing method has a supported sink. Standalone C# rules cover process executable and argument selection, CodeDOM source compilation, fastJSON and FsPickler deserialization, and SQL Server Management Objects command text. Entity Framework rules resolve context and set declarations across files for legacy raw SQL and database query APIs. SQL observations distinguish a fixed local query from text built by interpolation, concatenation, formatting, or a local append.

Process launch evidence resolves executable and argument operands from direct calls, object initializers, and later assignments. For an interpreter configured through `ProcessStartInfo.ArgumentList`, the scan identifies the argument after its command switch. A C# file with a syntax error retains its `parse_failed` status and can still report intact code outside the invalid range.

ADO.NET and Dapper scans record command constructors, assignments to `CommandText`, parameter binding, and the effective SQL operand. The scanner follows typed receivers through local aliases and inherited fields. It records the command text, parameters, and command type of a locally constructed Dapper `CommandDefinition` when the binding is unambiguous.

ZIP extraction analysis tracks archive entry names into destination paths and reports the guard used for rooted containment. It recognizes typed entries and entries iterated from a known archive, including archives opened through `ZipFile.OpenRead`. Canonicalization and ordinal prefix comparisons also produce separate evidence.

ASP.NET Core scans record minimal API registrations, endpoint guards, middleware ordering, and cookie, token, CORS and proxy settings. For anonymous or antiforgery-exempt state-changing routes, the scanner links observed filesystem, database and other sensitive operations to the route. Registered handlers also record request-selected state changes when the code persists a state field or calls a transition helper.

Directory Services and XPath scans track filter, distinguished-name and expression operands. They distinguish LDAP filter encoding from distinguished-name encoding and record which encoder protects a query. Process scans also report arguments added individually through `ProcessStartInfo.ArgumentList`.

Redirect analysis follows destinations through controller helpers and HTTP response APIs. Paths record local URL generation, matching `Url.IsLocalUrl` guards, and null checks that leave the destination unconstrained.

Outbound HTTP analysis covers typed `HttpClient` and `WebClient` methods, `HttpRequestMessage.RequestUri`, and legacy `WebRequest` factories. It ties a dispatch to its local destination where the syntax establishes that relationship, and records when a hook or reassignment leaves that destination unresolved.

C# scans follow controller-bound inputs through a uniquely resolved service method and an optional repository call. Paths retain each call site and the receiving parameter, including when a changed line is in a different file from the sink.

The C# scanner also follows MongoDB filter construction, Json.NET type-name settings, XML resolver state and PowerShell script invocation. ASP.NET Identity, token generators, key derivation, encryption and JWT signing produce configuration and control evidence.

EF model analysis also follows a request-selected key into a resource lookup, records owner or tenant comparisons in the query, and distinguishes whole-model writes from explicit field mapping. It checks reflected response-field names against sensitive properties declared on the model. An adjacent repeat lookup with the same receiver and stable scalar key links back to the original review.

For a recognized HTTP or RPC input that reaches a supported output, file operation or serializer payload, `security_paths` records the parameter and each supported local alias or projection. A branch-dependent path carries an explicit uncertainty reason. Each report lists its implemented rules. Further C# operation and data-flow passes are tracked in the migration plan.

## Ruby evidence and direct Rails paths

Run `mehscan scan . --format evidence` on a Ruby project. The scanner parses each selected Ruby file once and indexes class declarations, ancestors and method overrides before binding operations. It reads the application source directly.

Impact scans index surrounding Ruby files for Rails ancestry and emit evidence for the selected files. Review bundles can cite a unique helper declared in the same class body when the reviewed operand calls it, including one nested helper call.

| Operations | Evidence |
| --- | --- |
| Rails request access and controller actions | Fixed-key `params` access, raw HTML, inline templates, render-file and send-file paths, redirects and explicit cross-host redirect policy |
| Active Record and Arel | Interpolated query operands, including supported relation chains, with a source location establishing the framework binding |
| Standard library and process calls | File reads and writes, Marshal loading, explicit YAML/Psych unsafe loading, Net::HTTP requests, and interpolated single-command Open3 and Kernel calls |

When a controller action passes a recognized request parameter directly to an operation, `security_paths` links the exact source and sink evidence IDs. Each path records both source ranges and the uncertainty around runtime method dispatch. A local `params` binding, a method override, or ambiguous framework ancestry prevents that link. Library observations that require a load carry its source range.

Evidence reports whose selected scope includes Ruby, PHP, Kotlin, C# or an ASP.NET template use `mehscan.source-evidence/v1`. They combine the selected language records in the `evidence` array and include `security_paths`, which can be empty. The native call-only evidence format is `mehscan.native-call-evidence/v1`. Check the report's `schema_version` when consuming mixed repositories. Each file's coverage count reflects the observations returned after change filtering.

## C and C++ call evidence

```sh
mehscan scan . --format evidence
mehscan scan . --changed-from HEAD --format evidence
```

The `mehscan.native-call-evidence/v1` JSON report lists six call rules and two validation rules. Each observation carries its stable v0.19.0 evidence ID, rule metadata, enclosing function when available, call location, and the full source text and range of each declared operand.

| Capability | What the scanner records |
| --- | --- |
| `buffer_write` | Calls to `memcpy`, `memmove`, `strcpy`, `strcat`, `strncpy` and `strncat` at the expected arity, with destination, source and optional size |
| `external_input` | The catalog's `getenv`, `read`, `recv`, `recvfrom` and `fread` calls and their input operands |
| `format_string_output` | The catalog's printf-family and syslog calls, including the format operand and the first matched variadic operand when present |
| `buffer_capacity_validation` | A resolved copy into a visible byte array whose declared extent covers the literal count, or whose count is the destination's own `sizeof` |
| `string_termination_validation` | A simple assignment of zero to the last element of a positive, fixed-size array after a capacity-checked `strncpy` |

For buffer writes, `callee.resolution` is `file_local` when the translation-unit lookup recognizes the API. The lookup handles qualification, namespace aliases, using declarations, and immutable function-pointer aliases. A shadowed or macro-defined bare name can still produce a `spelling_only` observation, as in v0.19.0. External-input and format-string rules also use `spelling_only` because their catalogs match literal call syntax. `availability` records literal and conditional preprocessor branches, including excluded branches.

For `strncpy`, both validations require an uninterrupted path from the call to the final zero assignment in the same block. A runtime branch, intervening use or return stops the search. A conditional declaration or terminator must share the call's preprocessor branch. The check reads the AST operator for both `sizeof` and the zero assignment, and withholds validation for compound assignments or macro-rewritten destination names. `strncat` records the unknown starting offset within the destination. Spelling-only calls receive no capacity validation.

Each validation's `related_evidence` contains the originating call ID. Its `location` points to the call for capacity or to the assignment for termination. In a changed-line scan, editing only the terminator retains its call for context. The call's `tags` distinguish proven capacity, insufficient capacity, and unproven termination where applicable. These checks describe the destination and copy count. Source extent remains a separate analysis.

The `reachability` field describes the call inside its enclosing function. It records direct literal branches and loop conditions, statements following a return, throw, break or continue, and conditionals where both branches exit. Functions with labels or unstructured jumps receive `unknown`. Lambdas start a new flow scope. Observations in unreachable code stay in the report with their reason. Build-time preprocessor conditions remain in `availability`.

The `literals` object maps each captured call operand to `known`, `partial`, or `unknown`. It preserves numeric spelling, decodes supported narrow strings and joins adjacent literal tokens. An adjacent unresolved macro can leave constant fragments and a reference. An identifier remains a reference until a semantic pass can establish its value. Local buffer validations inherit the originating call's context.

The `coverage` array gives a status and emitted count for each selected language file. A scanned C/C++ file with zero observations is distinct from an unreadable file, a parse failure, or a language with `no_evidence_pass`. Coverage counts include each validation emitted.

## Scanning changes

```sh
mehscan scan . --changed-from HEAD --diff-mode files --format matches
mehscan scan . --changed-from origin/main --merge-base --target HEAD --diff-mode impact --format matches
mehscan scan . --files-from changed-paths.txt --format matches
```

A Git scan compares the base with the working tree, including staged changes and nonignored untracked files. An explicit target must resolve to the clean checkout's HEAD. Git is required only for Git comparisons. A file list accepts one path per line, relative to the scan root or absolute inside it. Blank lines and lines starting with `#` are skipped.

| Diff mode | Files analyzed | Raw matches returned |
| --- | --- | --- |
| `full` (default) | All selected source files | Matches overlapping a changed line, or anywhere in a changed file with no line ranges. A deletion, rename, project configuration or central entrypoint change returns all matches. |
| `impact` | Changed files, siblings in directories with at most 20 analyzable files, and direct importers. Large scopes, deletions, renames and project-wide changes fall back to the full scan. | All matches in the selected scope |
| `files` | Existing analyzable changed files | All matches in those files |

The JSON `impact_scope` records the strategy, result policy, changed paths and snapshot fingerprint. The included-file count reflects the source languages accepted by the managed scanner. Template frontends are scheduled with semantic analysis. A Git change to a symlink binds its target text, and an untracked symlink has a single changed line.

## File exclusions

Directory scans honor repository-local `.ignore`, `.gitignore`, and `.git/info/exclude` files, including the exclusions of nested repositories. Global Git ignore rules are outside the scan scope. Built-in dependency and generated directories such as `vendor/`, `third_party/`, `node_modules/`, and `dist/` are pruned during discovery. Explicit file lists still use these discovery rules.

Default scans skip minified and bundled JavaScript distributions. Recognized DataTables, jQuery, and Jdenticon filenames in served asset directories such as `static/`, `public/`, and `wwwroot/` also require an upstream distribution banner at the start of the file. These assets appear as ignored in coverage and remain available through targeted source lookup. `--include-tests` admits those files for analysis. Built-in directory exclusions apply in every mode.

## What the Rust scanner does

The reference is [meh-security/mehscan v0.19.0](https://github.com/meh-security/mehscan/tree/v0.19.0). The Cargo workspace has eight members. Three implement mehscan's contracts, engine and CLI. Four contain the vendored ast-grep core, configuration, language and outline code. The eighth provides the Go grammar.

| Layer | Current implementation | C# migration status |
| --- | --- | --- |
| Parsing and structural matching | ast-grep 0.45.1, thirteen scanner language modes, mixed PHP, context selectors and metavariable captures | Managed pattern compilation and matching over the same pinned Tree-sitter sources |
| File outlines | 195 bundled item and member extractors for the scanner languages, with field relationships, predicates and signature transforms | Managed execution of the existing YAML extractors |
| Source navigation | Repository discovery, bounded reads and searches, portable locations and JSON query journals | Source, structural, outline, symbol, imports, enclosing-at, references, paths, native call sites, provenance and offline RustSec version checks |
| Declarative detection | 432 rules across 50 YAML catalogs. 415 rules supply 2,219 structural patterns. The other 17 require captures from native analysis passes | Compiles the shipped patterns for the languages present and emits raw matches with semantic capture names |
| Security evidence and candidate admission | Language-specific checks resolve APIs, operands, guards and configuration. Procedural passes add evidence. 51 relation contracts contribute to bounded security paths | C# evidence covers ASP.NET input and output, file operations, streaming uploads, standalone C# and EF model policies. Razor, Blazor and Web Forms templates produce output evidence. All 15 built-in Ruby rules emit scoped evidence and link direct Rails operands. Six C/C++ call rules and two local buffer validation rules emit scoped evidence. The C# CLI exports raw scan JSON, candidate JSON and candidate SARIF, with additional semantic passes still to migrate for other languages |
| Review and reporting | Investigation bundles and identity, review state, Turso memory, project workflows, final reports, benchmark and evaluation commands | C# inspects saved inventories and bundles, validates responses, summarizes runs and exports triaged findings. C# generates inventories and bundles from .NET scans, records manual reviews, retains their decisions and publishes closed project reports. Reviewer assignments, source-bound pending evidence and receipt-based follow-up reviews run against the same journal |

## Output and performance

The default `scan` output lists observations and file coverage. Use `--format matches-text` for the earlier raw pattern listing. `scan --format json` writes the v2.1 raw scan artifact with evidence, security paths, file coverage, CWE coverage and diagnostics. `--format candidates` joins each bounded path to its source, sink and protections. Use `--format sarif-candidates` (or `sarif`) to export the same review candidates to SARIF. Changed-line scans preserve the coverage of the files analyzed and return the evidence needed to interpret the retained paths.

Use `scan --format json --include-provenance` to record the engine version and digest, active catalog revision and ZIP SHA-256, and test-inclusion setting. The engine digest uses the same build identity as `state runtime-template`. Git and file-list scans record their scope and changed-content fingerprint in `impact_scope`. Retain the full source revision or snapshot alongside the report so a rerun can use the same surrounding files.

`scan --format matches` emits one entry per selected source file. Each raw match contains the rule ID, repository-relative location, and declared captures. Files with syntax or read failures carry an explicit status. Ruby receives `no_declarative_rules` in raw matches mode because its detectors are procedural. Use `--format evidence` for Ruby operations and Rails paths. A broad pattern such as a two-argument C call can match ordinary application functions. The C# evidence pass checks the callee and arity before emitting buffer-write observations. Use `report --run` for triaged findings from a saved bundle run.

The managed parser walks the parse tree once and writes visible nodes into an exactly sized, depth-first .NET array. The managed matcher reads UTF-8 spans directly from the source and shares grammar symbol names across file workers. A scan shares compiled patterns between file workers, filters by required literal and syntax kind, and emits results in path order. Locations use byte offsets and one-based Unicode scalar columns. ASCII positions use byte distances directly. Non-ASCII files use indexed continuation-byte counts. Source-generated JSON serialization supports both JIT and Native AOT builds.

Library callers can compile a pattern once and reuse it across documents. Capture ranges are UTF-8 byte offsets into the input. Read captures before advancing to the next match.

```csharp
using AstGrep;

var pattern = new Pattern(Language.Csharp, "Console.WriteLine($VALUE)");
var tree = new SyntaxTree(Language.Csharp, File.ReadAllBytes("Program.cs"));
var matcher = pattern.ForTree(tree);
foreach (int node in matcher.FindAll())
{
    if (matcher.Capture("VALUE") is { } value)
        Console.WriteLine(System.Text.Encoding.UTF8.GetString(tree.Source[value.Start..value.End]));
}
```

For a catalog, construct a `PatternSet<T>` with the rules and a function that selects each rule’s compiled pattern. Calling `set.ForTree(tree).FindAll()` returns each rule, node index and capture matcher in document order.

The C# port includes the rule YAML, outline YAML, and grammar versions from the Rust repository. The original test suite lives in that repository.
