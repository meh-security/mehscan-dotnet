# Migration to C# on .NET 11

The goal is to build, scan, resume existing reviews, and publish reports using the C# CLI and managed ast-grep matcher. The build uses the .NET SDK, CMake, and a C compiler. Ast-grep uses C# grammar lexers and the managed Tree-sitter runtime for all 14 parser modes. The native library supplies filesystem helpers.

The managed runtime under `AstGrep/Parsing/` comes from upstream revision `d34a61e763ffafa550a699750001f70d1dc9b261`. Its error costs, recovery ordering and missing-token states follow tree-sitter 0.26.12 to preserve scan behavior on incomplete files. The grammar lexers and compressed tables can be regenerated with `TreeSitter.Managed.Generator` 1.0.0 (`ts2cs`) on the PATH and `python3 AstGrep/Grammars/generate.py`. The external scanner in `AstGrep/Grammars/CSharpScanner.cs` implements the same grammar revision’s interpolation and raw-string tokens.

Kotlin and Ruby use the same grammar revisions as the previous native build. The managed external scanners preserve Kotlin automatic semicolons, constructor keywords, nested comments and multi-dollar interpolation, along with Ruby operators, percent literals and heredocs. Their lexers and tables regenerate from the checksummed grammar archives. [Kotlin scanner](AstGrep/Grammars/KotlinScanner.cs) · [Ruby scanner](AstGrep/Grammars/RubyScanner.cs) · [Grammar source pins](native/vendor/packages.lock)

On Linux x64, all 5,456,319 syntax rows matched the native parser across 6,377 source files and 646 upstream grammar cases. The comparison included UTF-8 ranges, fields, parent and subtree indices, and recovery flags. The Native AOT builds produced byte-identical scan reports, raw matches and review inventories across 46 scopes covering reference fixtures, eight Kotlin projects and Mastodon. The inventories included 410 Value and 461 Comprehensive reviews.

Use v0.19.0 as the compatibility baseline. Run its released executable separately when comparing outputs. Consumers build and run from this repository alone. Language analysis runs in the scanner. Experimental compiler backends, SDK-driven Razor generation, and interchange of backend snapshots are outside the port’s scope. The original test suite stays in the reference repository. The .NET solution runs its own xUnit tests for the managed parser and matcher, shared scanner and review contracts, and each implemented language family. [Test projects](tests/README.md) [Reference source](https://github.com/meh-security/mehscan/tree/v0.19.0)

| Slice | Deliverable | How to tell it is ready |
| --- | --- | --- |
| 1. Syntax and source navigation | **Landed for the shipped catalogs.** Managed pattern compilation, metavariable capture, outline extraction, source queries, and deterministic raw matches across 14 parser modes. C/C++ call-site lookup includes intact calls in recovered files. Repository provenance and offline RustSec matching are available through the investigation CLI. The native build uses the checked-in filesystem helper source. | Build from a clean checkout, inspect native inputs, then compare source ranges, captures and outlines on the same files under JIT and Native AOT. |
| 2. Changed-scope scans | **Landed for raw matches, C/C++ evidence, and Ruby evidence and direct paths.** Git and explicit file lists drive full, bounded impact, and changed-files-only scans. Scope output records file selection, line ranges, snapshot fingerprint and Git endpoints. | Compare the scope JSON with the reference on working trees, clean commits, merge bases and subdirectory roots. Check retained matches and fallback decisions independently. |
| 3. Semantic evidence and coverage | **Ruby source analysis landed.** All 15 procedural rules, project-scoped framework bindings, and direct Rails parameter paths run in C#. **C# is the current priority.** C# tree-sitter queries and the shipped ast-grep catalog are available. The HTTP and RPC parameter passes cover controllers, minimal APIs, gRPC, SignalR and cross-file WCF contracts. Razor and Blazor markup output, Web Forms inline output and direct Web Forms request paths are implemented. Project-aware legacy deserialization, typed JSON, request-selected XML types, and bounded request-to-serializer paths are implemented. HTTP headers, HTML file and body responses, trusted markup, HTML encoding and logging now produce observations and input paths. Classic ASP.NET request collections, script includes, MVC validation attributes, Web Forms upload storage, and unsigned cookie identity-to-issuer links are implemented. System.IO reads, writes, copy and move operands, and file-open modes feed the bounded path analysis. Console input, process configuration, CodeDOM compilation, fastJSON, FsPickler, SMO commands and project-aware EF raw SQL operations now emit evidence. SQL captures preserve bounded composition and operand origins. EF resource lookups, owner-scoped predicates, whole-model writes, explicit field mappings and reflected response selections use cross-file declarations. Repeated adjacent lookups retain their relationship. ASP.NET Core streaming uploads include request and section streams, multipart filenames, file-backed copies and size-limit configuration. Direct and configured process launches now report executable, argument, shell and SDK binding evidence. C# evidence scanning recovers intact observations in damaged files. ADO.NET command constructors and text setters, Dapper queries, and SQL parameter binding are implemented. Local operand facts retain receiver origins, Dapper command slots and intervening uses. Across the 71 v0.19.0 fixtures containing .NET source, 1,019 observations and 180 paths agree with the release. Comparison covers the 542 C#, Razor/Blazor and Web Forms review packets. The .NET scope excludes F# and VB.NET. **Other languages in progress.** C and C++ buffer-write, external-input and format-string rules now emit evidence IDs, source operands, preprocessor availability and per-file coverage. Local byte-array capacity and final-zero validations now link to the originating copy and survive changed-line filtering. Call and validation records now include structured reachability and operand literal facts. Port each remaining built-in language pass with its source bindings and coverage. Configuration and source-based template analysis follow. | A benign lookalike call and a recognized API call produce the expected different outcomes. Compare evidence IDs, kinds, roles, locations, related evidence, coverage and diagnostics. Mark each language's coverage explicitly until its passes agree. |
| 4. Relations, candidates and exports | Ruby emits its own direct paths. Build the 51 shared relation contracts on admitted evidence. Carry stable identities and provenance through bounded paths, candidate JSON and candidate SARIF. Apply changed-location filtering while retaining evidence required by a returned path. | Compare paths and IDs, result policies and SARIF fingerprints across worker counts and checkout locations. Existing consumers can read the exported formats. |
| 5. Investigation, review and reports | **Saved inventory queries, review cards, bundle sweeps, response schemas and run comparison landed.** The C# CLI can filter a v0.19.0 inventory using its ledger, group entries by contract or implementation, and inspect packed evidence by review ID or across a bundle. The C# CLI validates bound responses, summarizes a run and builds finding reports directly from completed or partial runs. Both saved runs and closed project receipts export JSON, SARIF, Markdown or combined JSON and SARIF. Source planning, validation and admission can extend a prepared inventory with questions bound to quoted source ranges. The CLI generates initial inventories from .NET source, pages ASP.NET mutation markers and assembles a ledger from validated historical runs. Local project preparation, binding and resolution, memory locations and interoperable source snapshots are available. Completion plan and runtime templates support both policies, project receipts, changed-file accounting, provider contracts and tiered review limits. Fresh source can produce paged jobs, per-review tasks and size-limited bundles, including inventory-selected requests. C# review packets resolve helper definitions, call sites, route registrations, request-backed persistence, ASP.NET authorization and relevant framework imports. Manual local attempts support durable claims, recording, supersession, closure and history across both CLIs. Closed local generations can retain assessments, source observations and dependency baselines in the v0.19.0 memory database. Contributor knowledge supports create, revise, list and withdraw with source-scoped applicability and revision checks. Prepared project receipts and private claims support manual recording and closure. The journal retains the report digest, and both CLIs can export the report and retained memory batch from the resulting close receipt. Completion plans support both policies, revision checks, source-bound changed-path evidence and progress reporting. Work packages bind the selected reviews, knowledge, parent decisions and evidence updates. Assignment reservation, tiered receipt validation, source-backed pending facts, audit continuations and exact local memory reuse run through the journal. Both CLIs can import and inspect historical review archives from schema versions 1–7, including split and compressed artifacts. Project preparation can refresh published review context and baseline history from Turso or reuse the v0.19.0 scoped cache. Standalone memory sync status and context inspect existing publication replicas offline. On full Turso page replicas, C# can stage retained batches and resolutions and push unpublished reviews, including changes staged by v0.19.0. The port also initializes and upgrades publication schemas, pulls full page replicas, preserves offline work on refresh, and checkpoints the SDK-compatible WAL and revert history. The standalone writer supports the Turso pages protocol. | Open a reference run, resume it in C#, and produce the same verdict and report. Verify state updates, failure recovery, stale snapshots and synchronization against the persisted formats. |
| 6. Release and cutover | The SAST benchmark command validates fixture rescans and optional corpus truth metrics. Linux x64 cold-process comparisons cover Native AOT and framework-dependent Release builds. Offline evaluation prepares matched-source and review-verdict packs and scores v0.19.0 response files. Package native dependencies and wire the installers and GitHub Action to the new CLI on each supported platform. | Build and exercise release artifacts on each advertised OS and architecture. Compare cold start, scan throughput, peak memory and output stability on the same inputs. Audit source, build inputs and distributed artifacts for Rust before switching the default release. |

Track the ast-grep port against the four crates vendored by mehscan 0.19.0. `core` owns tree matching and metavariables, `config` owns rule composition and transforms, `language` owns parser adapters, and `outline` owns extraction. The current implementation covers the shipped patterns and extractors. As semantic frontends move over, verify any additional matcher, constraint, and transform behavior at its consuming command. [Vendored ast-grep source inventory](https://github.com/meh-security/mehscan/blob/da94021/crates/ast-grep/UPSTREAM.md)

The v0.19.0 corpus has 71 fixture directories containing C#, Razor, Blazor or Web Forms source. The .NET 11 Linux x64 Native AOT build reproduces the full .NET evidence and path arrays in every directory, including all 1,019 observations and 180 security paths. These counts cover the upstream fixture corpus. The CLI also generates source review runs for these 71 directories. The v0.19.0 and .NET readers agree on partial summaries and reports for the generated runs. With synthetic reviewer responses covering all three verdicts, both readers also agree on all 542 review cards, triage for all 161 bundles, all 71 completed summaries and 284 report exports across JSON, Markdown, SARIF and combined JSON/SARIF. All 542 individual .NET review packets match the release, including their decision facts, source locations, open questions and investigation requests. All 44 fixture directories limited to .NET inputs match the complete review job. In mixed-language directories the reference job can also contain reviews for other languages.

### .NET Comprehensive SQL review

The C# SQL pass records proof at the exact SQL-text operand when source establishes a fixed statement or a choice among fixed alternatives. It follows stable locals, constant and initialized readonly fields, uniquely bound zero-argument helpers in the owning type, and nonescaping local `StringBuilder` chains. Dapper `CommandDefinition` retains the envelope and separate parameter values alongside the SQL capture. A fixed operand stays in scan evidence and appears in the admission audit. Unresolved SQL observations go to Comprehensive, and a known shared initializer supplies context for each dependent review ID.

On the 71 upstream .NET fixture directories, Release Native AOT retained all 19 SQL path reviews in Value, deferred 33 unresolved SQL observations to Comprehensive, and removed four fixed queries from the review queue. The Comprehensive SQL count fell from 56 to 52. All scan evidence IDs and non-SQL review IDs matched the preceding build. Hangfire.SqlServer at `8bedc72` and the DbUp SQL Server provider at `7429431` contributed ten unresolved queries, all selected by Comprehensive. Native AOT matched JIT on the application inventories and three focused fixtures. The AOT bundle and source plan retained both adjacent unresolved call IDs under one producer. All 163 Release tests passed.

On the combined .NET fixture workload, fresh-process Native AOT scan medians were 152.6 ms at `6cc03ce` and 152.2 ms with the C# SQL proof pass. The repeat used 25 alternating pairs, four workers, and a warm file cache.

The [C# and Razor parity audit](docs/dotnet-parity-audit.md) covers the same fixture corpus, generated reference probes, and fresh runs on Hangfire, eShop, and nopCommerce.

## JavaScript and TypeScript

The C# ast-grep matcher and tree-sitter runtime parse JavaScript, JSX, TypeScript, TSX and HTML. The scanner resolves ES and CommonJS imports, barrel re-exports, TypeScript path mappings, and npm and pnpm workspace packages. The EJS and Vue adapters preserve original file positions for embedded scripts. Vue single-file analysis also inspects template directives and connects DOM operations to template refs.

Across 69 v0.19.0 fixture directories, all 1,316 JavaScript-family evidence records and all 255 paths touching those files matched the reference. All 40 directories limited to these languages matched the complete scan report, including ordering, coverage and diagnostics. The EJS browser fixture matched all 20 evidence records and eight paths. Five fixtures exercising Vue components and imported helpers also matched the complete scan report, including 37 observations in Vue files. The Vue fixture set overlaps the 69-directory set. Managed and pinned native parsers produced identical syntax-tree rows on 421 upstream JavaScript, TypeScript and TSX inputs and 41 HTML and Vue inputs.

Before the Comprehensive SQL follow-up, the .NET 11 Release build of `investigate review-jobs` matched all 509 JavaScript-family packets across the same 69 directories (259 path reviews and 250 observation reviews). The comparison included captured source ranges, provenance, truncation, decision facts, open questions and investigation requests. All 40 directories limited to JavaScript-family inputs matched the complete review job, including admission and coverage counts. The five Vue and imported-helper fixtures also matched the complete job (31 packets across those fixtures, with some overlap with the 509).

The managed review code follows lexical callers, imported helpers and component props into React, Solid and Vue output. Angular reviews follow explicit component and pipe registrations, inline and external templates, child inputs and Material dialog data. Browser reviews can link a literal fetch route to its registered handler.

### JavaScript and TypeScript Comprehensive SQL

The scanner records a fixed-text proof for modeled SQL sinks when bounded local analysis resolves the text. It handles fixed concatenation, interpolation, conditional branches and simple local helpers. For recognized node-postgres clients, explicit inline query options record the SQL text and bound values separately. Unresolved SQL observations go to Comprehensive, and traced inputs to open SQL operands stay in Value. Calls sharing a resolved local query initializer can share a producer contract while keeping separate review IDs.

Across 69 upstream fixture directories, Release Native AOT closed four CWE-89 reviews with fixed-text proofs and deferred 24 unresolved SQL observations. Value went from 69 to 41 SQL reviews and Comprehensive went from 69 to 65. All raw evidence and path IDs and all non-SQL inventory entries matched the preceding build. Juice Shop at `266448a` kept both SQL path reviews in Value and recorded three fixed-text proofs. A focused run verified that the Native AOT bundle, sweep and source plan kept both unresolved call IDs in one producer contract. All 166 Release tests passed.

Fresh-process Native AOT Juice Shop scan medians were 728.4 ms at `e3e3a93` and 725.7 ms with the JavaScript and TypeScript SQL proof pass. The comparison used 15 alternating pairs, four workers and a warm file cache. Median peak RSS was 199.5 MiB and 200.3 MiB, respectively.

The [JavaScript and TypeScript parity audit](docs/javascript-typescript-parity-audit.md) follows up on Node filesystem bindings, Vue review priority, package policy, and runtime re-exports.

## Java

Java structural queries and scans use the managed tree-sitter runtime and ast-grep matcher over the same UTF-8 syntax tree. All syntax rows matched the pinned native parser across 114 upstream Java fixture files, including inputs with parse errors.

The scanner shares per-file import, type and lexical indexes across the Java passes. It resolves Servlet and Spring MVC inputs, unique controller-to-service handoffs, JDBC and persistence, filesystem and archive paths, HTTP clients and TLS, XML and deserialization, HTML output, cryptography and identity policy. The review inventory puts traced SQL and NoSQL inputs in Value, defers unresolved query operands to Comprehensive, and retains fixed SQL as evidence. Cross-file Spring paths include the controller call in the review packet.

Across 39 v0.19.0 fixture directories, the port emitted 407 Java observations, 46 paths and 157 review packets. It reproduced 390 of 423 reference observations by rule and source range, 34 of 48 path IDs and 131 of 168 review IDs. The remaining differences include multi-step stored command provenance, some repository and identity controls, and review packet context. The 509 existing JavaScript and TypeScript fixture reviews matched the preceding .NET revision.

### Java evidence follow-up

The initial comparison had 33 Rust-only and 17 .NET-only observations by rule and source range. The audit classified each side of that difference.

| Difference | Rust only | .NET only | Disposition |
| --- | ---: | ---: | --- |
| Different source anchors or evidence shape | 6 | 6 | Retain specific JWT and TLS anchors. Attach Spring Data parameter evidence to its query annotation when the named SQL slot is present. |
| Shadowed or unresolved library identities | 14 | 0 | Require a library or project declaration. The stored-command and randomness fixtures have same-package classes that shadow JDK types. |
| Duplicate query or process evidence | 1 | 1 | Keep one process observation for the variadic call and one typed JPA observation for a native query. |
| Spring Data owner selector | 1 | 1 | Recognize the Spring security context and bound principals in derived queries. Keep the custom token helper as a reviewable lookup. |
| Application-specific identity and lifecycle evidence | 4 | 1 | Retain the key-identifier review signal. A token-helper name or application-specific branch alone has insufficient provenance for a control. |
| Java API evidence and control gaps | 7 | 1 | Add the typed Jackson, Spring HTML, Velocity, basename and JDBC cases. Drop the fixed Jackson target control for `Object.class`. |
| Additional typed multipart and path evidence | 0 | 7 | Keep the upload accessors and path normalization observations. |

Stored-value paths link a request-bound property write, a save, and retrieval from the same resolved repository and model field. They carry the persistence evidence and the resolved consumer through the review packet. This bounded relationship leaves row identity and runtime ordering open. Jackson links controls to reads on the same mapper, and Spring owner scope requires an identity from a recognized principal source and a derived query.

The follow-up emitted 412 observations, 46 paths and 159 review packets across the same 39 fixture directories. The reference matches rose to 397 of 423 observations by rule and source range, 39 of 48 paths by source, sink and capability, and 134 of 168 review IDs. All 151 Release tests passed, including positive and negative stored provenance cases. [Java timings](benchmarks/scan/README.md#java-startup-and-repeat-scans)

### Java boundary verification

The port follows parsed URIs through formatting into Servlet redirects, traces individual `ProcessBuilder` arguments, and follows request-bound fields through proven Spring Data selector getters. Review packets cite repository and selector definitions. Argument separation keeps the executable's interpretation of the argument open for review. The JWT rule clears a claim-read finding when the code enforces verification of the same token. JPA and JDBC review context distinguishes query execution from construction and binding. Spring mutation review now covers all four handlers marked by v0.19.0 in the fixture corpus.

The Linux x64 .NET 11 Release Native AOT executable produced byte-identical scan and review JSON to JIT across 39 upstream fixture directories and six focused Java cases. All 157 Release tests passed. Native AOT emitted 417 Java observations, 47 paths and 163 review packets. It matched 397 of 423 reference observations by rule and source range and 135 of 168 review IDs. Matching each path's source and sink by rule, file and line and its capability recovered 46 of the 48 reference paths, up from 45. The two remaining reference paths use a getter that returns a constant and a same-package class that shadows `java.lang.Runtime`. The port also reports a multipart filesystem path with scoped containment evidence.

On the combined 114-file Java workload, median cold scan time was 115.2 ms for Native AOT, 118.2 ms for the preceding Native AOT build at `35a00bf`, and 172.8 ms for Rust v0.19.0. Each executable ran in 18 fresh processes with two scanner workers, a warm file cache and rotating run order. The combined workload has different project boundaries from the per-directory parity check.

### Java Comprehensive follow-up

Release Native AOT generated and validated both policy plans across the 39 upstream fixture directories, including mixed-language inputs. The port selected 148 Java reviews in Value and 163 in Comprehensive. The 15 deferred reviews included 13 medium-impact relationships and two unresolved SQL operands. The Rust v0.19.0 reference selected 157 in Value and 168 in Comprehensive. The port generated review bundles and source assignments for every deferred Java ID.

A focused case exercised a confirmed JDBC path beside two calls that share an unresolved query initializer. Value selected the confirmed path. Comprehensive retained a separate review for each unresolved call and grouped them by the shared initializer and the exact method range. The bundle included the producer excerpt and retained each call identity. The AOT source plan, bundle manifest and sweep matched JIT byte for byte. A discovered Rust file with zero analyzed coverage had no effect on plan binding. All 158 Release tests passed.

The Java SQL evaluator now closes the exact SQL-text operand when source proves it is fixed or selected from fixed alternatives. It resolves text blocks, stable locals, final fields, uniquely bound same-file helpers, and local string builders whose contents stay in scope. The scanner retains the operation and its proof in the evidence and inventory audit. Unknown helper returns, open dispatch and mutable or escaping builders stay reviewable.

On the Apache Fineract provider module at `417d183`, Release Native AOT reduced deferred Java reviews from 317 to 188 and the full Comprehensive queue from 552 to 423. All 129 removals had a fixed-SQL operand proof. Value selected the same 235 review IDs, and all 678 evidence IDs remained present. Spring Petclinic at `d980667` still selected eight reviews under both policies. All 39 upstream fixture directories retained their Java review IDs. The focused cases and both application inventories matched between JIT and Native AOT. All 160 Release tests passed.

Fineract scan medians were 1,097 ms at `33383ae` and 1,068 ms with fixed-SQL evaluation. Both were Release Native AOT builds with four scanner workers, a warm file cache, and seven alternating fresh-process scans per build.

The [Java parity audit](docs/java-parity-audit.md) follows up on JDBC receiver narrowing, URLConnection consumers and fluent Spring Security, and records the remaining differences.

## Kotlin

The Kotlin evidence pass uses the pinned Kotlin grammar and the shared catalog. It resolves Kotlin API ownership, follows bounded Spring MVC and Ktor request operands, and supplies source context to review inventory and packets. The port audit records reference and Native AOT comparisons, review admission differences and the remaining framework limits. [Kotlin parity audit](docs/kotlin-parity-audit.md)

## C#, Java and JS/TS parity recheck

Rust v0.19.0 and Release Native AOT were compared across 131 distinct upstream fixture directories and five application workloads. The family counts overlap on mixed-language fixtures. File coverage and parse status matched by path for all three families. The 51 rule and relation YAML files still match the Rust source pin `da94021` byte for byte. [Audit procedure](docs/language-port-checklist.md#establish-the-reference-baseline-before-porting)

| Fixture family | Directories | Matched observations by rule and byte range | Matched paths by endpoints and state | Comprehensive reviews, Rust → .NET |
| --- | ---: | ---: | ---: | ---: |
| C#, Razor, Blazor and Web Forms | 71 | 1,019 of 1,019 | 180 of 180 | 542 → 538 |
| Java | 39 | 397 of 423 | 43 of 48 | 168 → 163 |
| JS/TS including JSX, TSX, Vue and EJS | 73 | 1,365 of 1,365 | 261 of 261 | 532 → 528 |

- **C# and templates.** Four fixture reviews closed with fixed SQL proofs. Hangfire.SqlServer at `8bedc72` retained all seven SQL sites and their review IDs in Comprehensive. All 14 observations on the eShop Blazor workload from `3c6e531` matched.
- **Java.** Matching endpoints by rule, file, and line recovers three more fixture paths. The remaining two reference paths use a constant getter and a same-package `Runtime` lookalike. Spring Petclinic at `d980667` had eight Comprehensive reviews in both builds. The Fineract provider at `417d183` had 678 .NET observations and 423 Comprehensive reviews, versus 296 and 227 in Rust. Four unmatched Fineract SQL operations use Liquibase `JdbcConnection` after `instanceof` narrowing. A focused probe matched the JDBC call syntax for both wrapper and narrowed receivers, while only the declared `java.sql.Connection` receiver reached .NET evidence. Fineract also exposed differences in `URLConnection` consumers and Spring Security DSL coverage. [JDBC receiver checks](Mehscan/Languages/Java/JavaRules.cs) · [Network checks](Mehscan/Languages/Java/JavaNetwork.cs) · [Spring policy checks](Mehscan/Languages/Java/JavaWebPolicy.cs)
- **JS/TS.** Four fixture reviews closed with fixed SQL proofs. On Juice Shop at `266448a`, all 21 reference SQL sinks matched and both SQL Value reviews were retained. Four of six nonmatching reference paths have corresponding endpoints by rule, file, and line. The two others are NoSQL operations retained in Comprehensive with unresolved provenance. Rust-only observations also cluster around Angular RxJS origins and Node filesystem calls. A focused probe confirmed missing read and write evidence for both import forms of `node:fs.copyFileSync` and write evidence for `node:fs/promises.rm`. [Filesystem roles](Mehscan/Languages/JavaScript/JavaScriptFileRoles.cs) · [RxJS analysis](Mehscan/Languages/JavaScript/JavaScriptRxJs.cs)

Eight mixed-language fixtures initially failed inventory creation because Go's inferred symbols used observation confidence `medium` in a symbol-confidence field. The port now uses `ambiguous` for those inferences, as allowed by the shared wire contract. All inventories completed after the fix and all 198 Release tests passed. [Go symbol binding](Mehscan/Languages/Go/GoRules.cs) · [Regression test](tests/Mehscan.Tests/Languages/Go/GoScanTests.cs)

## Go

Go structural queries and scans share the managed lexer, syntax rows, and ast-grep matcher. The managed rows matched the pinned native parser on all 141 Go files from the reference fixture tree and chi v5.2.1, including one damaged input.

The Go evidence pass combines the shipped catalog with lexical bindings for imports and receiver types, package and module indexes, and bounded local and cross-file flow. It handles HTTP and gRPC request inputs, SQL and MongoDB operations, LDAP, subprocesses, files and uploads, templates, cookies, transport options, and weak password hashing. A prepared statement keeps its original SQL text and bound arguments in separate capture roles. The review queues use fixed-text proofs, Value paths, and Comprehensive query groups with separate review IDs.

Across 38 Go-bearing reference fixture directories, Release Native AOT emitted 248 Go observations and 41 paths. It matched 235 of 255 reference observations by ID, rule, kind and source range, and 35 of 46 paths by both endpoint ranges and state. Remaining parity differences include remote token verification, cookie-backed CSRF, and branch-dependent paths through LDAP, templates and deserialization. A focused Native AOT inventory and bundle check verified fixed SQL proofs, a traced Value path, and two unresolved call IDs grouped under their producer. All 170 Release tests passed.

Both builds scanned 54 files in chi v5.2.1 at `71307f9` with zero parse failures. The Rust v0.19.0 build reported 32 observations and the Native AOT port reported 15. Both produced zero paths. Median fresh-process scan times were 182.3 ms and 95.5 ms over 15 alternating pairs with four workers and a warm file cache. The Native AOT port produced identical reports with one or four workers, and its Juice Shop scan matched the previous .NET build byte for byte.

### Go cross-file SQL receiver resolution

The Go pass indexes named struct fields by package before collecting evidence and resolves each field type using the declaring file's imports. The same-field tests cover declarations in the caller's file and in a sibling file, nested selectors across packages, and ambiguous declarations. All 174 Release tests passed, and the updated Native AOT scan reports matched the previous port byte for byte on all 38 Go fixture directories.

On Miniflux 2.2.7 at `f99dff5`, all three builds scanned 322 files with zero parse failures. The port went from 131 to 259 SQL sink sites and recovered 123 of the 128 sites previously seen only in Rust v0.19.0. Both .NET builds produced zero SQL Value reviews. The updated port retained 241 fixed SQL proofs in the audit and admitted 18 SQL reviews in Comprehensive, up from 129 proofs and two reviews. Rust produced 195 SQL Value reviews. Its five remaining unmatched raw sites are call summaries. Four refer to bound values in fixed queries. The fifth refers to a helper whose SQL operation is in the port's Comprehensive inventory. Median fresh-process scan times were 325.7 ms before the fix, 349.3 ms after the fix, and 1164.1 ms for Rust over nine rounds with four workers, rotating engine order, and a warm file cache.

### Go constructor operands across files

The Go pass links process launches and Gob decoding to keyed field initializers through bounded factory returns and uniquely resolved callers. It records the constructor and operand locations, including actual arguments supplied by the caller. Release Native AOT found both traced operations in Value on a three-file example and produced identical reports with one and four workers. All 186 Release tests passed. Miniflux and the 38 Go fixture directories matched the previous port byte for byte. On Miniflux, fresh-process medians were 334.5 ms before and 328.4 ms after over 11 alternating pairs with four workers and a warm file cache. The paired median ratio was 1.001. [Cross-file coverage](docs/cross-file-coverage.md#implementation-by-language)

### Go embedded methods and ORM queries

The port resolves known methods through uniquely promoted embedded receivers. Local members shadow promoted methods, and candidates at the same depth stay unresolved. Fluent query variables retain their inferred type across assignments while fixed SQL proofs still require a stable operand. XORM captures query text and bound values on typed `Engine` and `Session` receivers alongside the existing GORM checks.

On the Go source from Gogs v0.13.4 at `d958a47`, Release Native AOT increased SQL observations from 53 to 349 across the same 214 files. It recovered 130 sites previously seen only by Rust v0.19.0 and preserved the 53 existing sites. The recovered sites included all 88 previously unmatched GORM-labeled sites. The 80 HTTP query reads stayed outside SQL evidence. Fixed-text proofs increased from 44 to 312 and SQL Comprehensive reviews increased from nine to 37. SQL Value remained zero. All 191 Release tests passed and all 38 Go fixture reports matched the prior port byte for byte. Miniflux kept the same SQL observations and gained two HTTP route registrations. [Gogs revision](https://github.com/gogs/gogs/tree/d958a47a0e9d8747e399c687fdb3ec64a3b1a736)

Go-only fresh-process medians on Gogs were 287.3 ms before the change, 334.6 ms after it, and 1449.2 ms for Rust over 11 rounds with four workers, rotating engine order, and a warm file cache.

### Go catalog parity audit

All 51 rule and relation YAML files at `586f3bb` have the same paths and Git blob IDs as the Rust v0.19.0 source pin `da94021`. The Go catalog has 34 rule IDs and 114 pattern alternatives. Eight IDs use the declarative evidence path with receiver or API checks. The other 26 are referenced by procedural Go collection code. The raw `matches` scan runs catalog patterns independently of evidence admission. [Reference catalog](https://github.com/meh-security/mehscan/tree/da94021/rules) · [Port rule dispatch](Mehscan/Languages/Go/GoRules.cs)

Of 255 Go fixture observations from Rust, 235 match by rule, kind and byte range. Eighteen of the 20 unmatched observations come from procedural rules. The other two have identical YAML in both builds. The SQL parameterization fixture passes a bound argument with unresolved query text, so the port retains the query observation without granting a fixed-text proof. The Casbin fixture uses an undeclared receiver, where the port requires a bound Casbin type. Some procedural items also have port observations with different ranges. The separate path comparison matched 35 of the 46 Rust paths by endpoint ranges and state.

A typed Otto probe identified an implementation gap beyond the fixture comparison. The port's catalog matcher found the `Run` call on the Otto receiver and the same spelling on a local type. Rust emitted evidence for the Otto call. The port emitted neither because its receiver check for this rule names other libraries. The existing pattern can support the correct receiver check with a lookalike test. [Otto YAML](rules/code/extended-boundaries.yml) · [Receiver gate](Mehscan/Languages/Go/GoRules.cs)

On Gogs, the 113 remaining Rust-only SQL sites include 80 HTTP `Query` reads and six subprocess wrapper calls classified as SQL. Three direct calls use an unresolved XORM interface, and 24 are procedural call summaries. Trace those summaries to the callee's actual query text and bound values before using them as parity requirements. The catalog audit found no YAML-only change to apply for these differences. [Language-port checklist](docs/language-port-checklist.md#establish-the-reference-baseline-before-porting)

### Go receiver and SQL summary follow-up

The Otto rule now binds the declared SDK type and aliased constructors. XORM interface evidence requires a concrete engine or session at a bound caller and compatible arguments at the other possible direct calls. The trace follows stable aliases and private parameters within the scan. ORM summaries follow the callee's query operand and report separately bound data as parameterization evidence. [Receiver checks](Mehscan/Languages/Go/GoRules.cs) · [Interface receivers](Mehscan/Languages/Go/GoInterfaceReceivers.cs) · [Focused tests](tests/Mehscan.Tests/Languages/Go/GoBoundaryTests.cs)

The 24 Gogs call summaries from the audit pointed to 13 database handles, seven IDs or models used as data, two branch choices, and two backup inputs. The backup statements derive their SQL identifiers from schema metadata. The port keeps those arguments out of SQL-text summaries and retains the underlying operations for review where their query structure is unresolved.

Release Native AOT recovered the three previously missed XORM calls on Gogs and bound 17 further interface calls. It produced bound-value summaries at 18 of the 24 audited caller sites. SQL observations rose from 349 to 371, fixed-text proofs from 312 to 332, and SQL Comprehensive reviews from 37 to 39. SQL Value remained zero. All 197 Release tests passed. The port matched its previous Miniflux report and all 38 Go fixture reports byte for byte.

On the same Go-only Gogs input, fresh-process medians were 315.8 ms before and 336.9 ms after over 11 alternating pairs with four workers and a warm file cache.

## Rust

Rust source uses the C# tree-sitter runtime, compiled grammar tables and a managed external scanner for raw strings, comments, and numeric token boundaries. Ast-grep patterns, source outlines, rule matches, and the evidence pass share the same UTF-8 rows. Rust parses through the managed grammar in both Release build modes. On 748 reference Rust files, all 3,181,728 syntax rows matched the native parser, including node kinds, positions, fields, and recovery flags. [Managed grammar](AstGrep/Grammars/Generated/Rust.g.cs) · [External scanner](AstGrep/Grammars/RustScanner.cs)

The pass consumes the 28 Rust catalog rules and adds procedural observations for typed web inputs, process and HTTP dispatch, file-open modes, and source-bound review questions. A Cargo project index reads conventional and literal module paths and tracks conditional and test-only file membership. It resolves local and cross-file fields and named helper return types with the imports visible at their declarations. The bounded flow pass follows inputs through local bindings, formatting and related operations. Fixed SQL operands leave an audit proof and repeated unresolved uses can share the query producer in Comprehensive. [Scan pass](Mehscan/Languages/Rust/RustSourceScanner.cs) · [Cross-file coverage](docs/cross-file-coverage.md#implementation-by-language)

The selected native review models cover caller-influenced allocations, archive extraction and entry-path writes, pointer and buffer operations, null state reaching a raw slice, thread-safety assertions, panic cleanup, input indexing, and HTTP and credential policy. The reference has deeper analysis for cross-crate bindings, shared-state and credential-renewal relationships, initialized buffer extents, raw ownership and parser caller guarantees. Rust inventories record a managed source-configuration revision. Use the separate RustSec command for offline Cargo.lock advisory matching.

Release Native AOT matched all 65 reference observations and all ten path IDs across 16 Rust files in nine v0.19.0 fixture directories. The additional observation came from a generic deserialization call with a fixed payload. The review audit closed fixed HTML and SQL operands loaded through literal `include_str!` calls and retained the source-bound questions. Value had 20 Rust entries versus 21 in the reference, and Comprehensive had 21 versus 22. One extra review keeps the traced deserialization input available alongside the two fixed-operand closures.

Miniserve v0.32.0 at `757207b` scanned all 13 Rust files with zero parse failures. The port matched 23 of 26 reference observations and the same five review IDs in both Value and Comprehensive. The unmatched reference observations came from a response header and two WebDAV route-prefix settings. On the reference scanner's 248-file engine, both builds had zero parse failures. All nine reference path IDs matched. The port emitted ten paths in total. Of 384 unmatched reference observations, 376 were `strip_prefix` calls where the port required a filesystem receiver witness. [Miniserve revision](https://github.com/svenstaro/miniserve/tree/757207b76966ee3db3091a3b493714d188e55bd1)

On Miniserve, median fresh-process JSON scan time was 221.8 ms for the Rust release and 99.8 ms for Release Native AOT over seven alternating pairs with four workers and a warm file cache. All 204 Release tests passed, including six focused Rust parser and scan cases.

### Rust project and review follow-up

Cargo bindings now follow source-owned path dependencies, named dependency aliases, inherited workspace dependencies, explicit library roots, and public reexports. Inherent methods bind to the resolved owner across files. A direct forwarding call can carry its original HTTP or file input into a sink in another module or crate. The path records the call-site source range. Opaque Reqwest request builders retain their source-owned factory definition and are deferred to Comprehensive when the endpoint remains unresolved. [Cargo bindings](Mehscan/Languages/Rust/RustCargo.cs) · [Method resolution](Mehscan/Languages/Rust/RustMethods.cs) · [Forwarded inputs](Mehscan/Languages/Rust/RustProjectInputs.cs)

Native review questions now include length publication with same-owner storage and initialization writes or source-bound destructor and trait effects, vector reconstruction ownership, capacity checks and storage reuse, decoded allocation extents, private parser caller bounds and cursor-driven growth, ZIP metadata and archive links, and source-owned shared-state and credential lifecycles. The shared-state question carries the guard, update, model and persistence definitions. The credential question carries the refresh branch, issuer and accepting validator for the same claims type. Each describes the source relationship and the proof the reviewer still needs.

These checks are bounded. Other trait dispatch, generic substitution, macro expansion, and indirect project-wide caller enumeration still have partial coverage. Conditional or ambiguous bindings stay unresolved. The port reads source and manifests to build these relationships.

Release Native AOT was compared with Rust v0.19.0 and the earlier .NET build `d148145`. The counts below cover Rust evidence and reviews only. Review sites were matched by path, line, and rule family, including the Rocket output and redirect rules that correct the reference's framework labels.

| Application | Rust v0.19.0 observations / Value / Comprehensive | Prior .NET observations / Value / Comprehensive | Current .NET observations / Value / Comprehensive | Reference Comprehensive sites matched |
| --- | ---: | ---: | ---: | ---: |
| Vaultwarden 1.34.3 | 57 / 13 / 17 | 54 / 35 / 35 | 473 / 17 / 33 | 17 / 17 |
| ripgrep 14.1.1 | 24 / 52 / 52 | 22 / 53 / 53 | 23 / 56 / 56 | 51 / 52 |


- Vaultwarden scanned 57 Rust files with zero parse failures in both builds. Its additional raw evidence primarily records Rocket request parameters. JSON decode calls require a traced input for review admission. Typed but unresolved Reqwest destinations enter Comprehensive with their factory context. [Vaultwarden revision](https://github.com/dani-garcia/vaultwarden/tree/5d84f17600e179280e44c391b92ee9eecc2b7cdc)
- On ripgrep, the managed scan parsed two files that the reference reported as parse failures and excluded one test-only module. It matched 23 of 24 reference observations at their original sites. Bounded process handoffs recovered three review sites. [ripgrep revision](https://github.com/BurntSushi/ripgrep/tree/4649aa9700619f94cf9c66876e9549d83420e16c)

The port preserved all 65 fixture observation IDs, all ten fixture path IDs, and all 23 Miniserve observation IDs from the prior build. Both app reports were identical with one and four workers. All 209 Release tests passed, including five focused tests for the new relationships and controls.

Median full-repository JSON scan times used seven rotating fresh-process runs per build, four workers, and a warm file cache.

| Application | Rust v0.19.0 | Prior .NET AOT | Current .NET AOT |
| --- | ---: | ---: | ---: |
| Vaultwarden | 6,043.0 ms | 4,484.2 ms | 4,461.4 ms |
| ripgrep | 1,246.9 ms | 289.2 ms | 259.2 ms |

### Rust v0.19.0 review parity

Rust review follows type aliases and reexports to vector receivers, including fields and source-owned helper return types. Allocation review follows successful reads and primitive decodes to the same allocation and retains rejecting guards as evidence. It also recognizes typed async reader fields and signed size reads, with checks for shadowed methods and overwritten headers. [Read extents](Mehscan/Languages/Rust/RustReadExtents.cs)

Raw memory review covers copy ranges, bitwise ownership, vector layout, and destructor helpers. Review follows initialized-prefix publication through a carrier to a public constructor when the storage and size witnesses match. Archive review follows typed entry extraction, metadata permissions, and writes through a source-owned helper. Private parser reviews account for exact chunks and same-chunk length filters, and decoder reviews trace both slice and pointer back-references. Review jobs carry operation-specific questions and source captures. [Raw ownership](Mehscan/Languages/Rust/RustRawOwnership.cs) · [Cleanup helpers](Mehscan/Languages/Rust/RustCleanupHelpers.cs) · [Review contracts](Mehscan/Languages/Rust/Review/RustReviewContext.cs)

Release Native AOT matched all 146 v0.19.0 reviews by rule, function and line across 95 upstream source snippets. It emitted six additional reviews. The port preserved all 65 reference observation IDs and all ten reference path IDs across nine fixture directories. All 213 Release tests passed, and the CLI reopened a v2 managed review inventory.

The app comparison counted Rust source observations and reviews on the same revisions used above. Review-site matching used path, line and rule family, including the Rocket rule names. Scan times are medians of three alternating fresh-process JSON scans on Linux x64 with four workers and a warm file cache. The .NET reports were identical with one and four workers.

| Application | Rust observations / Value / Comprehensive | .NET AOT observations / Value / Comprehensive | Reference Value / Comprehensive sites matched | Rust / .NET scan time |
| --- | ---: | ---: | ---: | ---: |
| Vaultwarden | 57 / 13 / 17 | 475 / 17 / 33 | 13 of 13 / 17 of 17 | 6,003.6 / 4,523.5 ms |
| ripgrep | 24 / 52 / 52 | 23 / 56 / 56 | 51 of 52 / 51 of 52 | 1,269.2 / 284.1 ms |
| Miniserve | 26 / 5 / 5 | 23 / 5 / 5 | 5 of 5 / 5 of 5 | 217.8 / 104.0 ms |

The ripgrep difference comes from a fixed Git command in the build script, which the port closes. Additional Vaultwarden reviews include Reqwest dispatches with unresolved destinations and allocation size calculations. The measured parity covers these workloads and the upstream snippets. General dynamic dispatch, generic substitution and macro expansion still have partial coverage.

Rust module discovery resolves raw identifiers to their conventional filenames and retains plausible paths from unresolved module attributes. The module walk bounds configuration detail and continues along deeper routes. A later false predicate still excludes the file and carries the deciding source span and hash. A definite live route makes the file available. [Module traversal](Mehscan/Languages/Rust/RustModuleTraversal.cs)

Shared-state review accepts a typed row read tied to the same table as a macro-wrapped Diesel write. The review packet includes the row model, persistence method and any resolved source-owned macro and identity guard. It leaves macro execution and database atomicity open for review. [Shared-state scan](Mehscan/Languages/Rust/RustStateBoundaries.cs) · [Review context](Mehscan/Languages/Rust/Review/RustReviewContext.cs)

Release Native AOT agreed with v0.19.0 on the six targeted module and persistence fixtures, including an 80-link module chain. It retained all 146 review sites across the 95-snippet corpus, all 65 reference observations and ten paths, and all 12 cross-file allocation review sites. Rust scan evidence was unchanged on Vaultwarden, ripgrep and Miniserve compared with the preceding .NET build.

## C and C++

Both languages use the managed tree-sitter runtime and generated lexer and parse tables. C++ raw-string delimiters use a managed external scanner. The row comparison covered 980 files from curl, JsonCpp and the fixture corpus. All 1,809,877 rows matched the previous native parser, including byte ranges, fields and parse recovery flags. [C++ scanner](AstGrep/Grammars/CppScanner.cs) · [Pinned table generation](AstGrep/Grammars/generate.py)

The source pass combines the catalog with bounded C-family relationships for external input, libcurl dispatch, filesystem check/use, libxml2 and libarchive options, signed size, fixed-width arithmetic, serialized extents, and heap ownership. The C++ pass distinguishes scalar and array releases, standard unique owners, persistent vector element borrows, and explicit exceptional exits with pending raw pointers. Evidence from intact syntax survives parse recovery. [Source pass](Mehscan/Languages/Cpp/NativeEvidence.cs) · [Ownership](Mehscan/Languages/Cpp/NativeOwnership.cs) · [C++ review markers](Mehscan/Languages/Cpp/CppContainerReviews.cs)

Compilation databases supply literal defines, undefines and explicit C/C++ language flags. Competing commands for one file use the common symbol values. Simple literal CMake, Meson and Bazel declarations supply per-target or per-language defines. Availability follows the selected branch while the scan reads source and metadata as data. [Build profiles](Mehscan/Languages/Cpp/NativeBuildProfiles.cs) · [Static metadata](Mehscan/Languages/Cpp/NativeStaticBuildProfiles.cs)

Quoted includes connect ordinary copy wrappers and braced C++ returns to uniquely resolved constructor definitions. Copy analysis preserves namespace imports, type aliases, subtractive bounds and volatile reads through scalar typedefs. Review packets include the helper definition, copy operation, initializer list and the definition of a proven rejecting helper when available. Proven controls and constant operands remain in scan evidence. Unresolved SQL operands use Comprehensive follow-up unless a traced source already supports a path. [Source index](Mehscan/Languages/Cpp/NativeSourceProject.cs) · [Constructor copies](Mehscan/Languages/Cpp/CppConstructorCopies.cs) · [Review admission](Mehscan/Languages/Cpp/Review/NativeReview.cs)

The C-family project pass traces documented invalidating statuses and subsequent pointer use, callbacks that publish stack addresses to shared state, and record-member allocation and release under ownership flags. Local analysis traces architecture-sensitive allocation macros, state-derived domain limits and failed initialization before an indexed handoff. Allocation macro review starts at the actual aligned input and keeps the target width question open. Required-state review accepts an observed process terminator as protection. The Drogon pass connects literal route registrations and typed handlers, and separates token verification from authorization for the exact resource key. A uniquely resolved verifier body can supply a filter's JWT verification proof. Untyped verification helpers leave authentication open. [Invalidation](Mehscan/Languages/Cpp/NativeInvalidation.cs) · [Callback lifetime](Mehscan/Languages/Cpp/NativeCallbackLifetime.cs) · [State ownership](Mehscan/Languages/Cpp/NativePersistentOwnership.cs) · [Drogon authentication](Mehscan/Languages/Cpp/CppDrogonAuthentication.cs)

Native changed-location scans keep the evidence for both sides of a retained project relationship. Source navigation, inventory and review packets use the original source locations. [Cross-file coverage](docs/cross-file-coverage.md)

The follow-up added nine focused native cases and passed all 239 Release tests. The project fixtures exercised exact status rejection, callback restoration, ownership registration, macro-derived extents, failing conversions, bounded cursor advances and Drogon authentication and authorization. A changed-location scan retained both the changed allocation and its unchanged cleanup sink.

Release Native AOT matched 431 of 434 evidence IDs and all 121 path IDs from v0.19.0 across 49 standalone snippets. The port added one open serialized-blob copy path whose length lacks a fixed-layout proof. The smaller 33-snippet corpus matched 348 of 351 evidence IDs and all 103 path IDs. All missing evidence IDs are opens with explicit write flags, which the port classifies as filesystem writes. Multi-file comparisons matched the documented invalidation paths, callback lifetime states and ownership registration states in both languages. The allocation-size pass anchors the source at the member used by the actual computation. The reference fixture anchors it in a separate validator with an unproven call relationship.

On curl 8.14.1, both review modes returned 26 sites in the port and 30 in v0.19.0, with 24 in common. Six exact nonnegative-size guards closed the reference-only review sites. The port additionally traced two debug-build environment inputs into copies. The heap-release review recovered in this slice carries an open ownership-transfer question at the failing conversion. On JsonCpp 1.9.6, all 20 evidence IDs and the one path ID matched, with zero review sites in both modes.

Median fresh-process JSON scan times were measured over five rounds with rotated scanner order on Linux x64, four workers, and a warm file cache.

| Application | Rust v0.19.0 | Previous .NET AOT | Current .NET AOT |
| --- | ---: | ---: | ---: |
| curl 8.14.1 | 5,579.4 ms | 1,069.1 ms | 1,196.2 ms |
| JsonCpp 1.9.6 | 366.6 ms | 171.6 ms | 161.2 ms |

### Native review and build-profile parity

C++ inventories now record the analysis revision and reopen for source review. Regenerate older C++ inventories that lack the revision. Copy-count proofs use C-family integer bases and signedness, accept effective positive-branch and unsigned nonzero checks, and account for changes on a loop back edge. Vector publication and exceptional cleanup keep compatible conditional alternatives in one observation and exclude macro-rewritten operations. Explicit frees before an early return remain visible when a borrowing call intervenes. A stored ownership transfer bounds that local cleanup relationship. [Inventory writer](Mehscan/Review/Inventory/ReviewInventoryBuild.cs) · [Integer guards](Mehscan/Languages/Cpp/NativeIntegerGuards.cs) · [Container reviews](Mehscan/Languages/Cpp/CppContainerReviews.cs)

The compilation database takes precedence over static metadata. A source file without its own command can inherit consistent symbols from the nearest command directory. Literal CMake, Meson and Bazel scopes and targets contribute build facts and respect repository ignore rules. Malformed compilation databases emit a warning. [Compilation database](Mehscan/Languages/Cpp/NativeBuildProfiles.cs) · [Static profiles](Mehscan/Languages/Cpp/NativeStaticBuildProfiles.cs)

Required-state evidence follows exact visible declarations to an indexed consumer in a second source file. A terminating guard on the exact member can protect the handoff. Architecture guards can close a local allocation extent when the selected rejecting branch bounds the actual macro multiplier and additive overhead. Opaque comparators and runtime macro operands leave the arithmetic question open. Remaining-input and loaded-extent reviews carry scalar declarations, exact caller argument locations and boundaries for mutation or ambiguous callers. [Required state](Mehscan/Languages/Cpp/NativeRequiredState.cs) · [Allocation proof](Mehscan/Languages/Cpp/NativeArchitectureGuards.cs) · [Operand facts](Mehscan/Languages/Cpp/NativeOperandFacts.cs)

All 248 Release tests passed. Native AOT matched both languages' targeted copy-count path states and 38 operand facts per language. The 49-snippet corpus retained all 121 reference path IDs and 431 of 434 evidence IDs. A saved C++ inventory reopened through the source-review command.

On curl, evidence matches rose from 574 to 595 of 598 and path matches from 21 to 34 of 36. The remaining evidence IDs are reference reads for explicit write opens. The two reference-only paths are a signed-size site closed by an exact guard and an alternate allocation origin at a heap site already in review. Both .NET builds returned 26 sites in each review mode, with 24 of 30 reference sites in common. Five reference-only review sites already have a protected path in both scanners. JsonCpp retained all 20 evidence IDs, its one path, and zero review sites.

Median wall times for five four-worker JSON scans on Linux x64, with warmed inputs and a fresh CLI process for each scan.

| Source | Rust v0.19.0 | Previous .NET AOT (`15f2403`) | Current .NET AOT |
| --- | ---: | ---: | ---: |
| curl 8.14.1 | 5,668.2 ms | 1,190.1 ms | 1,491.9 ms |
| JsonCpp 1.9.6 | 350.4 ms | 146.8 ms | 174.4 ms |

### Backend source scans

Memcached 1.6.39 (`62b3447380d3`) exposed two early-exit paths missing from heap ownership review. The POSIX `strtok_r` call borrows the source buffer. The scanner now keeps its ownership relationship across this call when the global API binding is visible. Memcached matched all 591 reference evidence IDs and 49 path IDs. Value and Comprehensive each found 46 sites in .NET and 47 in the reference, with 45 in common. Both scanners mark the two reference-only review sites protected. [Heap lifetime](Mehscan/Languages/Cpp/NativeOwnership.cs)

nghttp2 1.67.1 (`49908f992027`) includes the nghttpx C++ reverse proxy. Parse recovery can place a namespace import outside any recognized scope. The index now skips that import and continues analyzing intact syntax. The .NET scan matched 288 of 359 native evidence IDs and 47 of 68 paths. The remaining reference evidence covers 21 protected `make_unique` ownership paths and eight unlinked C++ file-stream reads. Value and Comprehensive each included one process observation in .NET and zero reference sites. [Call index](Mehscan/Languages/Cpp/NativeCallIndex.cs)

All 249 Release tests passed. Median wall times came from five four-worker JSON scans per backend on Linux x64, with warmed inputs and a fresh CLI process for each scan.

| Source | Rust v0.19.0 | .NET Native AOT |
| --- | ---: | ---: |
| Memcached 1.6.39 | 1,927.5 ms | 381.9 ms |
| nghttp2 1.67.1 | 3,348.7 ms | 651.0 ms |

### C++ file-stream constructors

Standard `ifstream`, `ofstream`, and `fstream` declarations supply filesystem observations for parenthesized and braced path operands. The scanner records the effective default or explicit open mode, retains unresolved mode operands, and uses visible bindings to distinguish file opens from prototypes and known stream moves. Unlinked stream operations remain available in the scan inventory. [C++ file streams](Mehscan/Languages/Cpp/CppFileStreams.cs)

All 251 Release tests passed. Native AOT recovered all eight nghttp2 stream reads with matching reference IDs, captures, and mode facts. The nghttp2 and Memcached security paths and review sites were identical to the preceding .NET build. Over five fresh-process scans with four workers and warmed inputs, median nghttp2 time was 667.3 ms versus 705.1 ms previously. Memcached took 399.9 ms versus 392.8 ms previously.

### Native stream reads and local flow

Typed C++ file streams now contribute `.open()` observations, including file objects declared in an unnamed namespace. Qualified stdio calls share the existing file mode checks. `fdopen` records a descriptor adapter and links to a locally resolved `open` or `openat` when the descriptor binding is stable. `fgets`, POSIX `getline` and `getdelim`, `std::getline`, and typed `istream::read` and `istream::getline` record the destination and available size operands. `fread` retains the element size and element count. [Open modes](Mehscan/Languages/Cpp/CppFileStreams.cs) · [Readers](Mehscan/Languages/Cpp/NativeStreamInputs.cs)

Within one function, the flow pass carries the reader's output or observed count into an existing sensitive operation. A typed `gcount()` can supply the amount from the matching read. Pointer reassignments, output overwrites, ambiguous descriptors and unknown calls limit what the scanner can prove about the stream. Paths from the same reader to the same operation group the payload and count in one review. [Stream origins](Mehscan/Languages/Cpp/NativeStreamOrigins.cs) · [Local flow](Mehscan/Languages/Cpp/NativePaths.cs)

Rust v0.19.0 recognized basic stdio and descriptor opens, `fread`, and direct C++ file-stream constructors. The C and C++ stream fixtures produced zero paths in the reference and four in the port, including the wrapped descriptor and the count reported by `gcount()`. All 254 Release tests passed, including review inventory creation over the `fdopen` relationship.

Native AOT added 11 observations and one path on nghttp2. Value and Comprehensive each returned two review sites, including the file write whose path comes from an environment setting. The `fdopen` observation retains its descriptor while its conditional origin remains unresolved. Memcached added eight read observations and returned 46 sites in each mode. The two scans retained all previous observations and paths. Median four-worker scans over five warmed runs changed from 658.0 to 702.8 ms on nghttp2 and from 400.4 to 367.3 ms on Memcached.

### C and C++ reference recheck

The 31 C and C++ rules in 12 catalog files match the v0.19.0 release source byte for byte. The procedural review compared the reference's registered native passes with the managed source passes. C++ `make_unique` now records owners created by direct assignments and records a factory temporary when the enclosing call consumes it. Standard namespace binding and the complete template argument determine the allocation family. This also covers bounded calls with preprocessor alternatives in the arguments. [C++ ownership](Mehscan/Languages/Cpp/NativeOwnership.cs)

All 255 Release tests passed. The final Native AOT build matched all 121 reference path IDs and 431 of 434 evidence IDs across 49 standalone snippets. The three evidence ID differences are explicitly writable opens classified as reads in the reference.

| Application | Matching evidence IDs / reference | Matching path IDs / reference | Review sites per mode, Rust / .NET |
| --- | ---: | ---: | ---: |
| curl 8.14.1 | 595 / 598 | 34 / 36 | 30 / 26 |
| JsonCpp 1.9.6 | 20 / 20 | 1 / 1 | 0 / 0 |
| Memcached 1.6.39 | 591 / 591 | 49 / 49 | 47 / 46 |
| nghttp2 1.67.1 | 357 / 359 | 67 / 68 | 0 / 2 |

All 68 reference nghttp2 ownership paths match by protected allocation origin. The remaining ID difference anchors the owner at the factory passed to the container. Curl's two reference-only paths represent a size guarded before allocation and an alternate allocation origin at an existing cleanup review. All eight reference-only review sites across the four applications had protected paths in .NET. Native AOT reopened the nghttp2 inventory for source review.

The four apps retained every preceding .NET evidence ID, path ID and review site. Median five-run Native AOT scan times with four workers changed from 693.0 to 688.6 ms on nghttp2 and from 228.7 to 203.6 ms on JsonCpp.

## Shared investigation and publication

Publication interoperability was checked against v0.19.0 on Linux x64 with a local Turso 0.8.4 server. Each CLI pushed reviews staged by the other. A refresh preserved offline changes while incorporating another writer’s publication. Checkpointed replicas retained their pending changes across later pulls. A dropped commit acknowledgement was reconciled against seven complete upstream publications, and a retry advanced the local watermark and cleared the pending count. The C# CLI also recovered an interrupted replica file replacement before reopening it to the reference CLI.

The managed client now requests changed pages for an existing full-page replica. It reconstructs the last synchronized page image from the database and WAL files, applies the server update, and reapplies pending publications before installing the result. A full snapshot covers a fresh replica or an update the client cannot apply. On Turso 0.8.4 with the v0.20.0 reference CLI, a pull into a checkpointed .NET replica with pending work received 61,556 bytes compared with 114,893 bytes for a fresh replica at the same revision. Both CLIs pushed publications staged by the other. A fresh reader saw both competing verdicts, and the managed client retried an incomplete update and a rejected revision with one full snapshot each. [Replica refresh](Mehscan/Review/Publication/ReviewReplicaRefresh.cs) · [Page protocol tests](tests/Mehscan.Turso.Tests/TursoPageSnapshotTests.cs)

The .NET CLI uses the `Mehscan.Turso` library through Core. The library implements the Turso pages and Hrana protocols, the SQLite WAL and the change log used by the replica. Core applies the review publication schema, repository binding, and file replacement policy. A self-hosted deployment runs the upstream Turso server separately, and the Rust Mehscan executable provides the compatibility baseline. [Turso client](Mehscan.Turso/Mehscan.Turso.csproj) · [Core publication flow](Mehscan/Review/Publication/ReviewReplicaRefresh.cs) · [Self-hosted server guide](https://github.com/meh-security/mehscan/blob/v0.20.0/docs/turso-sync-server.md)

Offline evaluation was compared with v0.19.0 on 148 C# source files from the .NET fixtures. All 444 matched trials and their pack ID agreed. A separate manifest selected 509 distinct reviews by language, location and rule ID. Both CLIs produced the same review pack and score report. The 542 packets above describe general investigation coverage. Evaluation requires each manifest selector to identify exactly one packet with a language field.

Keep the existing command as the entry point for each slice. Add a public output format once the underlying analysis and its coverage can support the format's promises. This lets integrations adopt the C# CLI one workflow at a time.

## PHP

The managed mixed PHP grammar and external scanner serve structural queries and source evidence. The PHP pass covers the 35 reference rules, Laravel route and middleware binding, Eloquent query and attribute handoffs, literal Symfony attributes, and raw Blade echoes with original UTF-8 spans. [PHP parity audit](docs/php-parity-audit.md)
