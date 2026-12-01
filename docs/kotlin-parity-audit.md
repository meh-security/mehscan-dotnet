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

## Linux x64 Release Native AOT comparison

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

## Follow-up boundaries

- Kotlin flow ends at unknown calls and mutable local assignments. Cross-file helper return summaries, Java heritage, framework injection, persistence across requests and dynamic route registration still require separate analysis.
- WebClient filters, URI builder and exchange-factory override precedence, effective TLS defaults across calls, and token verification for the exact application operation require more configuration and control tracing. Direct consumer evidence and initial URLs alone do not establish dispatch or final destination.
- Path parity here covers the pinned release fixtures. The broader reference Kotlin implementation includes separate procedural scope, numeric, network, TLS, JWT and identity passes whose complete behavior is outside the comparisons above.
