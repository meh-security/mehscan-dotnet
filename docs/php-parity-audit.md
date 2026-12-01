# PHP port audit

The rebuild starts from .NET commit `a94a62b`. The reference is Rust v0.19.0 at `29e75b008a1084e4cac5a5e12efe5e1cb9981614`. Its Linux executable has SHA-256 `3a59ec4b15851f85c736457634cb38eec25f75c8bf1260118d24537277bafbdc`. The three catalogs containing 35 PHP rule IDs retain their reference Git blob IDs. The port adds an Eloquent attribute relation to the shared relation catalog. The Laravel middleware and mount pass incorporates the surviving recovery excerpts. [Reference](https://github.com/meh-security/mehscan/tree/29e75b008a1084e4cac5a5e12efe5e1cb9981614) · [Recovery record](https://github.com/meh-security/mehscan-dotnet/tree/recovery/2026-11-30/docs/recovery/2026-11-30)

## Rebuilt behavior

| Area | Supported behavior |
| --- | --- |
| Syntax and scope | The scanner and ast-grep use the managed mixed PHP Tree-sitter grammar and external scanner. The evidence pass binds imports, aliases, namespaces, native APIs and selected typed receivers in C#. It tracks ordered local assignments and rejects competing declarations. |
| Request data | Superglobal fields, native associative and object JSON bodies, bound Laravel request methods, and named route parameters can reach supported operands. Unknown calls that can replace a tracked variable interrupt the corresponding proof. |
| Query text | PDO, mysqli, PostgreSQL and selected Laravel, Doctrine and MongoDB APIs retain their distinct query operands. A unique fixed code-relative include can supply a connection in the calling scope. Preparing fixed SQL and binding request values stay separate from executable text. Ordinary Laravel `where()` uses a structured predicate and does not establish a raw SQL sink. |
| Files, process and network | Read and write operands, copy sources and destinations, uploads, file inclusion, commands, cURL handles, stream URLs and certificate verification have separate evidence. Direct process vectors retain the executable separately from arguments. A fixed URL authority stays closed when only its query values vary. Path canonicalization and shell quoting preserve origins for review. |
| Framework data flow | Eloquent model selectors and attribute writes keep distinct operands. Typed repository calls can forward route inputs across files. A model attribute write can retain a subsequent save on the same receiver or a save in a directly supplied transaction closure. |
| Routes and middleware | The project index composes literal Laravel routes, provider mounts, closure groups, fixed files and file arrays passed to `group()` and `withRouting()`, plus middleware exclusions. Controller-only scans can still use supporting registration and middleware files. Custom aliases retain their source declaration for review. Literal Symfony route attributes contribute class prefixes, verbs and local `IsGranted` attributes. |
| Templates and configuration | PHP short echoes and raw Blade echoes retain original byte spans, local markup context, and explicit Blade caller data arrays where they can be resolved. Matching `php.ini` directives appear as checkout configuration facts. |
| Review admission | Fixed SQL stays in scan evidence. Existing code-relative source includes are deferred with an explicit trust assumption. Numeric output and finite literal-only output alternatives close the exact CWE-79 question. A bound encoder retains its source path with the rendering contract open. Structured selectors, validated attribute writes, unresolved inclusion, stream and TLS questions can enter Comprehensive. |

[PHP scanner](../Mehscan/Languages/Php/PhpScanner.cs) · [Evidence and paths](../Mehscan/Languages/Php/PhpEvidence.cs) · [Regression tests](../tests/Mehscan.Tests/Languages/Php/PhpScanTests.cs)

## Reference fixture checks

The Release Native AOT build emitted all 35 PHP rule IDs across eight reference fixture groups and focused local probes. Included database, cURL and JSON body fixtures delivered the same number of paths as the reference. The mixed output handoff fixture emitted four paths compared with two in Rust. The native fixture emitted 166 observations and 47 paths compared with 164 and 50 in Rust. The JSON-body fixture treats `php://input` as a request-body reader and skips filesystem and network review for that literal. A PDO execute call with fixed query text retains its parameterization evidence. Its request-backed values stay out of the query-text path queue.

The reference recorded ordinary Laravel `where()` filters among its raw SQL observations. These filters use structured columns, operators and bound values. The .NET port records raw SQL evidence for explicit raw clauses and query statements.

## Release Native AOT comparison

The managed runtime matched the native PHP syntax rows on all 1,492 PHP fixture and application files in the parser comparison, including byte ranges and hierarchy. The Native AOT executable uses the C# PHP grammar and scanner. Its companion native library no longer exports the PHP grammar. All 277 .NET 11 Release tests passed.

The three builds scanned the same tracked PHP files under `app/` and `routes/` with matching per-file status and zero parse failures. The managed .NET reports matched across one and four workers. Scan times are medians of six fresh-process runs per engine after one warmup, with rotating engine order, four workers and JSON output. Review counts include all inventory pages. The builds use Rust v0.19.0, the initial .NET PHP pass at `37cabfa`, and the managed PHP follow-up at `44d6b41`. Each comparison column lists results in that order. [BookStack](https://github.com/BookStackApp/BookStack/tree/8291c026b9f8c4c803199d29727aba95623d666c) · [Snipe-IT](https://github.com/snipe/snipe-it/tree/34db21b61bce5ff1c80f4d1dbdad599bc83ee1b9)

| App | Files scanned | Scan median (ms) | Observations | Paths | Value reviews / groups | Comprehensive reviews / groups |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| BookStack | 531 | 1,411.9 → 546.7 → 700.8 | 42 → 1,089 → 939 | 0 → 0 → 166 | 131 / 104 → 47 / 37 → 116 / 62 | 134 / 107 → 68 / 55 → 235 / 88 |
| Snipe-IT | 931 | 5,736.8 → 2,057.1 → 2,695.7 | 146 → 1,932 → 2,345 | 0 → 0 → 89 | 158 / 110 → 58 / 45 → 138 / 97 | 172 / 114 → 90 / 64 → 191 / 134 |

BookStack's page update links the route request through the page repository to the base repository's `fill()` and cites the model's `save()` call. Its query helper retains both slug selectors as Eloquent predicates. Snipe-IT's asset update links the validated fields to `fill()` and cites `save()` inside the transaction closure. These paths record reviewable data relationships and the available route context. An AOT review sweep preserved the selector, model persistence, template caller and configuration facts in four review cards.

The Blade scopes added 59 raw output observations in BookStack, with 33 citing literal view callers, and 115 in Snipe-IT, with 24 citing callers. Both parsers reported one failure in the BookStack Blade scope and zero in the Snipe-IT Blade scope. Symfony Demo produced 18 distinct declared method, path and access combinations across 34 source files. Eleven were role-restricted, one authenticated and six had unknown access. [Symfony Demo](https://github.com/symfony/demo/tree/f42980c690b4bf335fa41bbafdb075bb67b719c2)

After integrating the Python port at `7f70330`, all 316 Release tests passed. The combined Native AOT build reproduced the PHP audit reports on BookStack and Snipe-IT and the Python audit reports on Flask and NetBox. The review sweep retained all four tested PHP context facts.

## Value and Comprehensive rereview

The rereview compared individual review entries and implementation groups against Rust v0.19.0 and the preceding .NET AOT build at `0575eed`. It followed the reference's PHP value and output-producer code and its shared admission pass. The app comparison uses the same PHP scopes as above, with separate scopes for tracked Blade templates and Symfony Demo source.

| Boundary | Decision |
| --- | --- |
| SQL text | Keep traced query-text paths in Value and independently unlinked query text in Comprehensive. A nearby connected query cannot consume another call's review. Exact literal-only alternatives close the query-text question. |
| Executable includes | Retain code-relative target facts in Comprehensive. Cite visible writes, copies, renames or uploads to the same file, including writers in supporting unselected files. A visible writer keeps its authority, content and execution order open. |
| Native HTML output | Cite bounded PDO, SQLite, procedural database and file readers and same-file helper producers. A conditional overwrite can leave an earlier producer live. Unknown reference mutation breaks the path, including mutations inside append operands. |
| Blade | Recognize consecutive short echoes and distinguish ordinary quoted attributes, active attributes, script and style. Unlinked raw output stays in Comprehensive, grouped by template. Traced raw output stays in Value. Fixed conditional text alternatives retain an exact operand proof. |
| Symfony | A declared mutating route with a bound Doctrine flush and entity operation or request-handling form gets a Comprehensive authorization review. A same-name manager or a route handler with no bound producer leaves no write observation. |
| Other native boundaries | Preserve a fixed-destination rename's independent source operand. Explicit enabled cURL verification stays in scan evidence. Effectiveness across later option changes remains unproved. |

The table lists Value and Comprehensive review counts as Rust / preceding .NET / updated .NET. Implementation counts use the grouped CLI view after paging the inventories. The three reference rule catalogs still match the pinned Rust blobs.

| Scope | Value reviews | Comprehensive reviews | Comprehensive implementation groups |
| --- | ---: | ---: | ---: |
| BookStack PHP | 131 / 116 / 108 | 134 / 235 / 235 | 107 / 88 / 88 |
| Snipe-IT PHP | 158 / 138 / 119 | 172 / 191 / 190 | 114 / 138 / 137 |
| BookStack Blade | 0 / 2 / 1 | 0 / 61 / 83 | 0 / 61 / 63 |
| Snipe-IT Blade | 0 / 37 / 0 | 0 / 120 / 272 | 0 / 120 / 113 |
| Symfony Demo | 5 / 1 / 1 | 5 / 2 / 8 | 5 / 2 / 8 |

Snipe-IT's extra Blade sites come from consecutive raw echoes in the same template. The grouped view retains separate offsets and review IDs for them. The app PHP scopes kept all 166 BookStack and 89 Snipe-IT paths and matched per-file scan status with the previous .NET build. The reference review-tier fixture retains the writable include and the seven checked producer sites. The output-handoff fixture keeps the two raw request paths and drops two paths that crossed unknown reference mutation. The writer and producer facts survived generation of review bundles and a sweep. All 319 Release tests passed.

The follow-up's Native AOT JSON reports matched across one and four workers. Median fresh-process scan times were 651 → 625 ms on BookStack and 2,769 → 2,523 ms on Snipe-IT, using five alternating pairs, four workers and one warmup per build.

## Static analysis limits

- Request and model propagation is bounded to supported argument slots, assignments and closures. Dynamic dispatch, general branch joins, separate persistence and retrieval requests, and arbitrary computed selectors require additional evidence.
- Blade coverage is limited to raw output and literal view calls with explicit data arrays. Blade directives, framework-wide view composers and Twig output remain outside this slice. Symfony security and route configuration loaded by a running application may add conditions beyond the indexed attributes.
- Checkout `php.ini` facts retain their exact declarations. Effective directives, deployment overrides and complete content trust remain review questions.
