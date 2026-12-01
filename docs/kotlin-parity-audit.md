# Kotlin port audit

The .NET baseline is merged `main` at `d7d98b97f4c19c64757f64643c83359fd6d7e33b`. It recognized `.kt` and `.kts` for structural queries and listed Kotlin as unavailable for source evidence. The reference is Rust v0.19.0 at `29e75b008a1084e4cac5a5e12efe5e1cb9981614`. The released Linux x64 executable has SHA-256 `3a59ec4b15851f85c736457634cb38eec25f75c8bf1260118d24537277bafbdc`. The comparison uses the reference's 37 Kotlin fixture directories and Spring Petclinic Kotlin at `3ff038ca97e7f54890dba21c33267a6d5988b3b7`. [Reference Kotlin source](https://github.com/meh-security/mehscan/tree/29e75b008a1084e4cac5a5e12efe5e1cb9981614/crates/engine/src/code/kotlin) · [Spring Petclinic Kotlin](https://github.com/spring-petclinic/spring-petclinic-kotlin/tree/3ff038ca97e7f54890dba21c33267a6d5988b3b7)

The built-in catalog contributes 53 Kotlin rules across nine Kotlin files and two shared files. Two of the dedicated files match the Rust Git blobs. The other seven already use compact matcher alternatives or call lists in .NET. This port uses the merged catalog as authored and consumes relations through the existing sink-capability lookup. The embedded ZIP matched the merged build at SHA-256 `ecfe51676a840f08e36a7520100c065dc5e70246d74cd90fa4ceabb37cd88990`. The Kotlin scanner adds a procedural Spring MVC source for annotated string parameters. [Catalog](../rules/code/kotlin) · [Shared relations](../rules/relations/security-paths.yml) · [Scanner](../Mehscan/Languages/Kotlin/KotlinScanner.cs)

## Behavior and checks

| Behavior | Evidence and review contract | Verification |
| --- | --- | --- |
| Parsing and API ownership | Kotlin uses the existing native tree-sitter grammar. Resolve exact API owners through imports, aliases, lexical declarations, package types, and selected call factories. The index covers discovered Kotlin files and emits evidence only for selected files and relevant changed lines. | Same-name package type in a sibling file and local shadowing, `.kts`, impact scope, and full JSON at one and four workers. |
| Source to sink | Follow supported scalar Spring MVC and Ktor sources through immutable locals and supported projections, string composition and constructors. Use shared relation source and operand roles. Keep the initial network endpoint separate from effective dispatch policy. | `kotlin-native`, `kotlin-ktor`, `kotlin-ktor-builders`, `kotlin-outbound-dispatch`, and the focused Spring MVC and Ktor tests. |
| Database operands | JDBC, named JDBC, Exposed, persistence and extended queries keep the executable query separate from separately bound values. Source-bound query paths enter Value. Fixed query proof remains in evidence and the admission audit. Unresolved query structure stays available in Comprehensive. Prepared-statement context cites bind, reset, close and execution calls on the exact immutable owner when visible. | `kotlin-jdbc`, `kotlin-generics`, `kotlin-exposed`, `kotlin-prepared-ownership`, the exact-owner regression and the bundle/sweep check. |
| Configuration and operations | Retain observations for supported HTTP clients, redirects, HTML, filesystem, process, upload, script, XML, TLS, cookie, JWT and method authorization APIs. Review only what the observed call establishes. | `kotlin-webclient-policies`, `kotlin-webflux`, `kotlin-tls-trust`, `kotlin-tls-factory-defaults`, `kotlin-uploads`, `kotlin-xml-policies`, and the remaining fixture groups in the comparison. |
| Spring mutation review | A source-owned controller route and a visible mutation-shaped receiver call can open an authorization question without a data-flow path. The marker asks about effective authorization for the operation. | Both engines opened the same five source locations in Petclinic's owner, pet and visit controllers. The .NET test includes an annotated handler containing only a string that resembles a write call. |
| Saved inventories and model contract | Rebuild a pre-port inventory that recorded Kotlin as unavailable before preparing live review work. Existing schema, question definitions and static provider inputs continue through the shared adapter. | The pre-port Kotlin inventory was rejected with a rebuild diagnostic. Non-Kotlin comparison covered scan, investigate and saved review requests for both modes. The offline adapter reproduced both prompts and the same provider schema bytes in four dispatches. |

[Source analysis](../Mehscan/Languages/Kotlin) · [Focused tests](../tests/Mehscan.Tests/Languages/Kotlin/KotlinScanTests.cs) · [Review dispatch](../Mehscan/Review/Context/LanguageReviewContext.cs) · [Language-port checklist](language-port-checklist.md)

## Initial Linux x64 Release Native AOT comparison

| Scope | Kotlin files scanned, Rust / .NET | Exact evidence sites | Exact path endpoints and state | Value, Rust / .NET | Comprehensive, Rust / .NET | Value-deferred, Rust / .NET |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 37 fixture scopes | 50 / 50 | 460 / 460 | 57 / 57 | 237 / 211 | 250 / 231 | 13 / 20 |
| Spring Petclinic Kotlin | 26 / 26 | 0 / 0 | 0 / 0 | 5 / 5 | 5 / 5 | 0 / 0 |

Both engines reported zero Kotlin parse failures. The 460 sites cover all 53 catalog rule IDs and the procedural MVC source. An evidence match requires the same rule, relative path and UTF-8 byte range. A path match uses both exact endpoints and the state. The candidate matched across one and four workers, and Release JIT and Native AOT produced matching scan JSON, inventory admission counts and review site summaries on all scopes. All 347 Release tests passed.

Capture maps differ at 55 sites. Most differences concern JDBC, Exposed and persistence query fragments or URL connection consumers. Canonical query spans remain in .NET, with more limited decomposition of dynamic SQL and numeric fragments. Other differences include WebClient's direct consumer, annotation operands, OkHttp operand detail and individual file and Ktor argument roles. The comparison writes the affected rule IDs and spans alongside both underlying scans.

| Review difference | First divergent decision |
| --- | --- |
| Fixed JDBC, Exposed and similar queries | .NET records fixed query proofs and keeps those observations in the admission audit. `kotlin-jdbc` still delivers both traced SQL paths. |
| JDBC through generics and unresolved Exposed query producers | .NET uses the existing operand-research deferral. In `kotlin-generics`, both sites are present in Comprehensive and the .NET Value queue is empty. |
| Unlinked Ktor literals and fixed scripts | A fixed redirect, fixed client URL, fixed HTML literals and fixed script literals remain scan observations. They account for queue differences in `kotlin-ktor` and `kotlin-uploads`. |
| Lazy WebClient | The .NET queue includes one extra observation for the lazy publisher in `kotlin-webclient`. It carries no dispatch path. Source review still needs evidence of subscription or a terminal consumer. |

Five alternating fresh-process pairs after one warmup per build, with four workers and JSON output to a sink, gave medians of 104.1 ms in Rust and 49.8 ms for .NET on `kotlin-quality`, and 41.9 ms and 48.1 ms on Petclinic. These are local measurements with a warm file cache.

```sh
dotnet build Mehscan.slnx -c Release
dotnet test --solution Mehscan.slnx -c Release --no-build
dotnet publish Mehscan.Cli -c Release -r linux-x64 -p:PublishAot=true -p:CppCompilerAndLinker=gcc -o /tmp/kotlin-aot

python3 docs/kotlin_port_checks.py "$RUST_CLI" /tmp/kotlin-aot/mehscan \
  "$RUST_SOURCE/tests/fixtures" /tmp/kotlin-comparison --project "$PETCLINIC_SOURCE"
python3 docs/catalog_pilot_checks.py cli "$MERGED_DOTNET_CLI" /tmp/kotlin-aot/mehscan --php
```

Use `scan --format matches` for declarative matches and `scan --format json` for emitted evidence. The comparison retains the scans and inventories for both engines, including admission audits and deferred counts. A local `investigate review-bundles` and `investigate review-sweep --bundle` run on the JDBC fixture exercised review delivery. The wire test used a deterministic adapter without a paid provider call.

## Follow-up behavior

| Area | Source facts and boundary |
| --- | --- |
| Query operands | Preserve JDBC, persistence, Exposed and extended query composition at the exact AST span. Separate NoSQL selectors and exact prepared-statement execution from query text. Integer-only interpolation records the representation constraint for the exact template. Fixed SQL remains part of the admission audit. |
| Cross-file returns | Resolve a unique directly called Kotlin helper through its package or an exact import, including aliases. Record its declared return type and forward selected String arguments through immutable locals and bounded return expressions. Cite both call and declaration in the path. Competing declarations, shadowed names, escaped calls and unrecognized bodies leave the path unresolved. |
| WebClient | Keep unused local publishers as source inventory and returned or escaped publishers as review leads. Cite the observed direct consumer, URI overload, last relevant builder settings and the request passed by a bound filter callback. A unique default-name `@Bean` in a source `@Configuration` can provide factory context for an explicit constructor qualifier. |
| TLS | Cite the exact default setter argument, the bound consumer's connection construction, and visible instance policy assignments. Distinguish an instance created before the setter, a subsequent instance, and a subsequent explicit `SSLContext.getDefault()` read. Policy branches, concurrent writers and deployed execution remain review questions. |
| JWT | Connect an exact stable token binding used in both a canonical verification call and decode. Record source order and visible exception handling. Show the algorithm on an owned verifier chain and the last visible expiry-related operation on the signed builder. These observations leave credential acceptance and effective lifetime open for review. |
| Inventory compatibility | An internal Kotlin analysis revision rebuilds pre-change Kotlin inventories before live review work. The catalog pack, triage contract and model response schema keep their original bytes. |

### Follow-up verification

The same 38 scopes still matched all 460 evidence sites, all 57 path endpoints and states, and all five Petclinic authorization review sites. All 352 Release tests passed. Added tests cover exact cross-file parameter forwarding, integer-only query representations, lazy and consumed WebClient chains, an explicit Spring qualifier, TLS construction order and same-token JWT handling.

The 55 initial capture-map differences fell to two. The JDBC fixed-constant observation keeps its fixed query proof and omits the reference's `dynamic_operand`. The WebClient trailing-lambda observation captures the builder function where the reference captures its unused parameter as a URL.

The fixture Value and Comprehensive totals moved from 211 and 231 to 210 and 230. The single removed review is the demonstrably unused WebClient publisher, which remains visible as resource evidence. The unresolved-query deferral count stayed at 20. The nine WebClient policy reviews still appear in both modes. A review bundle and sweep retained original-request forwarding, replacement-request forwarding and filter clearing. The offline adapter repeated both prompt comparisons and all four provider schema checks. A saved inventory from the initial port asked for a rebuild, and the rebuilt cache carries the new Kotlin analysis revision.

## JVM inheritance, stored values and deployment configuration

| Boundary | Source analysis |
| --- | --- |
| Inherited JVM operations | Reuse the Java declaration index for Kotlin calls through closed receiver types. Cite each superclass between the final receiver and the owned SDK method. Any competing declaration or method named on an intermediate class blocks the inheritance proof. Java support files can supply identity during a Kotlin-only selection. |
| Cross-request storage | Link a Spring MVC request value assigned to a declared String property through a constructor or setter, a Spring Data save, and a later read of the same repository, entity and property at an HTML output. Cite the property, input, write and save. Reads support Java Optional, the imported Kotlin `findByIdOrNull` extension and JPA `getReferenceById`. Mutable or escaped models, custom accessors and transient properties interrupt the relationship. The source establishes the storage slot while leaving row identity and deployed database partitioning open. |
| Ktor route registration | Bind a literal module name in checked-in HOCON or YAML to its conventional JVM application extension. Follow unique, source-owned calls into imported application and route extensions, including calls under nested routing blocks. Cite the configuration item and the specific call that registers the route. Computed paths and runtime activation remain review questions. |
| Spring deployment policy | Expose the exact `@EnableMethodSecurity` option relevant to the controller's `@PreAuthorize` or `@Secured` guard, plus visible profile and conditional declarations in the same project. Qualified WebClient providers are scoped to that project as well. Source declarations supply deployment context for review, and deployed activation remains open. |

Runtime-selected inheritance and registrations, computed configuration includes, custom persistence adapters and other deployed behavior still require runtime or deployment evidence. The Kotlin inventory revision rebuilds older analyses before preparing live review work.

All 358 Release tests passed. The 38 pinned scopes reproduced the previous .NET scan JSON and inventory comparison. The Rust comparison still matches all 460 evidence sites and 57 paths, with the same two deliberate capture differences and all five Petclinic authorization review sites. Focused fixtures exercised inherited declarations, property storage, HOCON and YAML mounts, and method-security flags. Fresh review bundles carried the corresponding Java declaration, storage write, Ktor configuration item and Spring profile excerpts. Opening an inventory from the previous Kotlin revision requested a rebuild. Offline non-Kotlin review and provider-wire checks passed.

## Dispatch, explicit storage keys and local configuration graphs

| Behavior | Source contract |
| --- | --- |
| Virtual dispatch | Follow an immutable receiver's exact construction or a bounded `if` or `when` whose every arm constructs a known type. The receiver can have a broader declared type. An intervening override or unknown branch leaves the call unresolved. Source-owned Kotlin and Java superclass declarations provide a shared chain. |
| Custom storage adapters | Follow a uniquely bound member that directly forwards its entity or key parameter to a known Spring Data operation. A transforming or unresolved forwarding body leaves that route open. The path cites the adapter's exact repository operation. |
| Primary keys | Compare explicit stable literals for a unique mapped, non-generated `@Id`. Exclude unequal numeric keys from the relationship. Retain unresolved keys and different string keys for review because database string comparison can depend on collation. A matched key keeps the deployed partition and ordering as open checks. |
| HOCON | Resolve repository-local literal `.conf` includes and local list substitutions. Cite both the included entry and the include or substitution that led to it. Includes remain in discovered source, and cycles, concatenation and unresolved substitutions leave the affected module unresolved. Tokenize directly from file text. |

## Kotlin runtime observations

An operator can attach a structured runtime observation to a saved review with `review-facts`. The scanner matches it to a specific review and exact source declaration, checks both source SHA-256 digests, and writes a reusable source fact with the deployment, build, observation timestamp and artifact digest. Runtime facts retain the operator's reported value even when it differs from the checked-in option. Verify the collector and deployment identity when assessing the observation.

```sh
mehscan investigate review-facts ROOT --inventory DIR --runtime observations.json --output facts.json
mehscan investigate review-facts ROOT --inventory DIR --facts facts.json
```

The input has `schema_version` set to the string `"1"`, a `deployment` identifier, a `build` identifier, an ISO 8601 `observed_at` timestamp with offset, the inventory's `source_fingerprint`, and an `observations` array. Each observation names an existing `review_id`, its file's `source_sha256`, and the supporting `declaration_path`, `declaration_line`, and `declaration_sha256`.

- `kind: "ktor_module_loaded"` adds `module`, the JVM module name reported by the collector and matched to the review's configuration evidence.
- `kind: "spring_method_security"` adds `option` (`prePostEnabled` or `securedEnabled`) and the observed boolean `enabled`, matched to the review's declared guard.

The observation covers a recorded deployment and build. Specific route activation, request-time decisions, and collector authenticity require corresponding runtime evidence. Inventories from previous Kotlin analysis revisions require a rebuild.

### Verification

All 364 Release tests passed. The 38 pinned scopes reproduced the previous .NET scan and review comparison, including 460 evidence sites, 57 paths and all five Petclinic authorization review sites. Six added tests cover constructor alternatives, adapter forwarding with unequal numeric keys, HOCON includes and include cycles, a bound Ktor runtime record and a Spring runtime flag that differs from the source declaration. The published CLI format was exercised by recording and reopening a supplied Ktor observation. The static reviewer schema and non-Kotlin prompt checks passed.

## Additional project snapshots

Linux x64 Release Native AOT at `484ad55c08958271be4a8b1f4f1f07032228b086` was compared with Rust v0.19.0 and the previous .NET build at `c2cef27884b0d82d4ea744a1717f438138ade63e`. Scans used default production discovery. Counts below include Kotlin rules and reviews anchored to `.kt` or `.kts` files. Evidence matches require the same rule, path and UTF-8 byte range.

| Pinned project | Kotlin files scanned | Parse failures | Evidence, Rust / .NET (exact) | Value, Rust / .NET | Comprehensive, Rust / .NET |
| --- | ---: | ---: | ---: | ---: | ---: |
| [KotlinConf app](https://github.com/JetBrains/kotlinconf-app/tree/146e891c150cd1062c6f6c78847ea0aa17fb379d) | 243 | 17 | 19 / 20 (19) | 20 / 13 | 20 / 16 |
| [Komga](https://github.com/gotson/komga/tree/7d089308e120b39adcb6aca1a50f19bb41494a76) | 463 | 0 | 272 / 279 (271) | 60 / 9 | 60 / 9 |
| [Javalin](https://github.com/javalin/javalin/tree/d3819fa2a280828154535aaf2edafb571aa38e6e) | 164 | 0 | 11 / 11 (11) | 4 / 6 | 4 / 6 |
| [Tusky](https://github.com/TuskyApp/Tusky/tree/43ae0bb4556392393a3d759ce42a93f3a003e83a) | 378 | 4 | 5 / 3 (3) | 3 / 1 | 3 / 1 |
| [Ktor samples](https://github.com/ktorio/ktor-samples/tree/17cc63e648867530a4646386b21ba6ea4e3f9a0c) | 174 | 0 | 32 / 32 (32) | 28 / 6 | 30 / 8 |
| [kotlinx.serialization](https://github.com/Kotlin/kotlinx.serialization/tree/6956af2e6073347c7832c3c5b374fa3b5a345956) | 215 | 1 | 1 / 1 (1) | 2 / 1 | 2 / 1 |
| [Ktor](https://github.com/ktorio/ktor/tree/b4c6d17f3bf35e6bda3499237220d89c939511c4) | 1,784 | 40 | 19 / 20 (17) | 12 / 12 | 12 / 12 |
| **Total** | **3,421** | **62** | **359 / 366 (354)** | **129 / 48** | **131 / 53** |

Both engines agreed on the path and parse status of all 3,483 discovered Kotlin files. Five of the 354 exact matches had different capture maps, all in the Ktor samples. Both engines emitted zero paths with Kotlin evidence at both endpoints in these snapshots. The pinned fixture comparison above supplies positive path coverage.

The two .NET builds produced identical scan JSON across all languages and all seven projects. Their saved inventory JSON differed only in the input fingerprint. Running the current build with one and four workers also produced identical scan JSON. Pagination preserved review membership in Value, Comprehensive and the deferred lane. Four bundle selections from KotlinConf, Ktor samples and Tusky rendered the selected review IDs, questions and source excerpts, including two Value deferrals delivered through Comprehensive. These were source-only runs with local review rendering.

| Observation | Source check |
| --- | --- |
| Mutation authorization explains most of the queue gap | Rust opened 63 authorization review markers on Kotlin files and .NET opened zero in this cohort. Both builds had zero marker-budget deferrals. Confirmed missed review sites include Komga's Spring `addLibrary` handler, which calls the application lifecycle and declares an admin guard, and Ktor's typed `post<KweetDelete>` handler, which conditionally calls the DAO write. The Rust count also includes Gradle and navigation code mistaken for routes. A marker asks for authorization review of the operation. [Komga handler](https://github.com/gotson/komga/blob/7d089308e120b39adcb6aca1a50f19bb41494a76/komga/src/main/kotlin/org/gotson/komga/interfaces/api/rest/LibraryController.kt#L83) · [Ktor Resources handler](https://github.com/ktorio/ktor-samples/blob/17cc63e648867530a4646386b21ba6ea4e3f9a0c/kweet/src/main/kotlin/io/ktor/samples/kweet/Delete.kt#L16) |
| Five filesystem evidence sites are missing | Komga uses `RandomAccessFile` in read mode, Tusky uses `FileOutputStream` at two Kotlin sites, and Ktor uses `FileInputStream` at two Kotlin sites. All five were present in the reference scan. [Komga read](https://github.com/gotson/komga/blob/7d089308e120b39adcb6aca1a50f19bb41494a76/komga/src/main/kotlin/org/gotson/komga/infrastructure/koreader/KoreaderHasher.kt#L27) · [Tusky write](https://github.com/TuskyApp/Tusky/blob/43ae0bb4556392393a3d759ce42a93f3a003e83a/app/src/main/java/com/keylesspalace/tusky/ViewMediaActivity.kt#L301) · [Ktor read](https://github.com/ktorio/ktor/blob/b4c6d17f3bf35e6bda3499237220d89c939511c4/ktor-server/ktor-server-core/jvm/src/io/ktor/server/engine/EnvironmentUtilsJvm.kt#L112) |
| Ktor deployment context remains incomplete on real route chains | KotlinConf names `RoutesModuleKt.routesModule` in checked-in YAML and reaches conference routes through the private `Route.yearBasedRoutes` helper. The Kotlin route source evidence was emitted without its module declaration fact. [Configuration](https://github.com/JetBrains/kotlinconf-app/blob/146e891c150cd1062c6f6c78847ea0aa17fb379d/backend/src/main/resources/application.yaml#L10) · [Registration](https://github.com/JetBrains/kotlinconf-app/blob/146e891c150cd1062c6f6c78847ea0aa17fb379d/backend/src/main/kotlin/org/jetbrains/kotlinconf/backend/RoutesModule.kt#L19) |
| Other queue differences reflect existing policy | Fixed JDBC operands in Komga migration code and the Ktor PostgreSQL sample remained scan evidence with fixed-query proof. Javalin gained two Jackson reviews from evidence both engines already emitted. |

To rerun, check out the revisions above in directories matching the project names in the command. The comparison retains both complete scans and inventories. Its printed queue totals include all languages. Filter the inventory entries by a Kotlin path suffix to reproduce the table's review counts.

```sh
mkdir -p "$COHORT/empty-fixtures"
python3 docs/kotlin_port_checks.py "$RUST_CLI" "$DOTNET_CLI" \
  "$COHORT/empty-fixtures" "$NEW_OUTPUT" \
  --project "$COHORT/kotlinconf-app" --project "$COHORT/komga" \
  --project "$COHORT/javalin" --project "$COHORT/tusky" \
  --project "$COHORT/ktor-samples" --project "$COHORT/kotlinx.serialization" \
  --project "$COHORT/ktor"
```

## Follow-up on the project snapshot gaps

- Authorization review now recognizes compound write calls in Spring controllers and checks Ktor routing and typed Resources handlers against their imports and receiver scope. The seven snapshots produced 50 Kotlin authorization reviews and five credential lifecycle reviews, including the cited Komga and Kweet handlers. No markers were deferred by the budget. Gradle scripts, unbound route lookalikes, and handlers that only build responses stayed out of those queues.
- The `java.io` boundary records the exact path and effective constructor mode. It resolves imports and aliases, excludes recognized file descriptor operands, and keeps a dynamic `RandomAccessFile` mode open without choosing a source-to-read or source-to-write path. All five missing sites matched the Rust rule IDs and spans. This brought the cohort to 359 exact evidence sites and 12 additional .NET sites.
- A configured public Ktor module can now mount an extension through a file-private helper in the same file. KotlinConf's two conference-route sources cite the YAML module and both registration calls. A private helper in another file cannot satisfy the call.

The new .NET Value and Comprehensive queues contain 108 and 113 Kotlin entries across the seven projects. The 38 pinned scopes retained 460 exact evidence sites, 57 exact paths and all five Petclinic authorization sites. The Kotlin analysis revision requests a rebuild of earlier Kotlin inventories.

## Caller context, Spring writes and NIO channels

- Saved Kotlin reviews carry the exact typed caller, explicit member declaration, model and direct base declarations, and same-controller Spring binder. A single visible direct implementation can supply context for a call through an interface. Competing implementations leave that relationship unresolved. These source facts use the existing review schema and support assessment of deployed dispatch and actual model binding.
- Spring mutation review cites direct assignments to an injected receiver and follows a uniquely resolved member to a visible write one call away. Komga now covers `updateServerSettings`, `updateLibraryByIdDeprecated`, and `updateBookProgression`. Its marker count increased from 42 to 51. The first page admitted 48 and the continuation admitted the remaining three.
- `FileChannel.open` and `Files.newByteChannel` capture the path and visible open options. Known read and write modes emit the corresponding filesystem evidence. Unresolved options retain the open observation and leave the direction unresolved.

Against Rust v0.20.0, the 45 existing scopes still match all 819 Kotlin evidence sites and 57 exact paths. Two added NIO probes match the reference rule and span. Saved Value and Comprehensive bundles include the caller, binding policy, and model facts. The seven projects contain 114 Kotlin Value entries and 119 Comprehensive entries on the first marker page. Rebuild earlier Kotlin inventories to use the new analysis. [Rust release](https://github.com/meh-security/mehscan/releases/tag/v0.20.0)
