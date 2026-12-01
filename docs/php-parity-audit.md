# PHP port audit

The rebuild starts from .NET commit `a94a62b`. The reference is Rust v0.19.0 at `29e75b008a1084e4cac5a5e12efe5e1cb9981614`. Its Linux executable has SHA-256 `3a59ec4b15851f85c736457634cb38eec25f75c8bf1260118d24537277bafbdc`. The three catalogs containing 35 PHP rule IDs and the shared path relation file have matching Git blob IDs. The Laravel middleware and mount pass incorporates the surviving recovery excerpts. [Reference](https://github.com/meh-security/mehscan/tree/29e75b008a1084e4cac5a5e12efe5e1cb9981614) · [Recovery record](https://github.com/meh-security/mehscan-dotnet/tree/recovery/2026-11-30/docs/recovery/2026-11-30)

## Rebuilt behavior

| Area | Supported behavior |
| --- | --- |
| Syntax and scope | The scanner walks the existing mixed PHP Tree-sitter grammar. The evidence pass binds imports, aliases, namespaces, native APIs and selected typed receivers in C#. It tracks ordered local assignments and rejects competing declarations. |
| Request data | Superglobal fields, native associative and object JSON bodies, bound Laravel request methods, and named route parameters can reach supported operands. Unknown calls that can replace a tracked variable interrupt the corresponding proof. |
| Query text | PDO, mysqli, PostgreSQL and selected Laravel, Doctrine and MongoDB APIs retain their distinct query operands. A unique fixed code-relative include can supply a connection in the calling scope. Preparing fixed SQL and binding request values stay separate from executable text. Ordinary Laravel `where()` uses a structured predicate and does not establish a raw SQL sink. |
| Files, process and network | Read and write operands, copy sources and destinations, uploads, file inclusion, commands, cURL handles, stream URLs and certificate verification have separate evidence. Direct process vectors retain the executable separately from arguments. A fixed URL authority stays closed when only its query values vary. Path canonicalization and shell quoting preserve origins for review. |
| Routes and middleware | The project index composes literal Laravel routes, provider mounts, closure groups, fixed files and file arrays passed to `group()` and `withRouting()`, plus middleware exclusions. Controller-only scans can still use supporting registration and middleware files. Custom aliases retain their source declaration for review. |
| Review admission | Fixed SQL and code-relative includes stay in inventory. A bound encoder preserves the source-to-output path with its context unresolved. The output encoding, unresolved inclusion, stream or TLS questions can enter Comprehensive. |

[PHP scanner](../Mehscan/Languages/Php/PhpScanner.cs) · [Evidence and paths](../Mehscan/Languages/Php/PhpEvidence.cs) · [Regression tests](../tests/Mehscan.Tests/Languages/Php/PhpScanTests.cs)

## Reference fixture checks

The Release Native AOT build emitted all 35 PHP rule IDs across eight reference fixture groups and focused local probes. Included database, cURL and output handoff fixtures delivered the same number of paths as the reference. The native fixture emitted 166 observations and 47 paths compared with 164 and 50 in Rust. The JSON-body fixture treats `php://input` as a request-body reader and skips filesystem and network review for that literal. A PDO execute call with fixed query text retains its parameterization evidence. Its request-backed values stay out of the query-text path queue.

The reference recorded ordinary Laravel `where()` filters among its raw SQL observations. These filters use structured columns, operators and bound values. The .NET port records raw SQL evidence for explicit raw clauses and query statements.

## Release Native AOT comparison

Both engines scanned the same tracked PHP files under `app/` and `routes/` with matching per-file status and zero parse failures. The .NET JSON reports matched across one and four workers. Scan times are medians of five runs per engine after one warmup, with engine order alternating, four workers and JSON output. Review counts include all inventory pages. The .NET build used commit `37cabfa` and passed all 273 Release tests. [BookStack](https://github.com/BookStackApp/BookStack/tree/8291c026b9f8c4c803199d29727aba95623d666c) · [Snipe-IT](https://github.com/snipe/snipe-it/tree/34db21b61bce5ff1c80f4d1dbdad599bc83ee1b9)

| App | Files scanned | Scan median, Rust → .NET | Observations, Rust → .NET | Value reviews / groups, Rust → .NET | Comprehensive reviews / groups, Rust → .NET |
| --- | ---: | ---: | ---: | ---: | ---: |
| BookStack | 531 | 1,531.7 → 584.0 ms | 42 → 1,089 | 131 / 104 → 47 / 37 | 134 / 107 → 68 / 55 |
| Snipe-IT | 931 | 5,383.1 → 2,085.6 ms | 146 → 1,932 | 158 / 110 → 58 / 45 | 172 / 114 → 90 / 64 |

Both engines emitted zero source-to-sink paths in these app scopes. The .NET report bound 347 BookStack routes with unknown access and 500 Snipe-IT routes, split into 401 authenticated, 70 role-restricted and 29 unknown.

## Remaining work

- Restore cross-file Laravel model and query-helper flow through service calls and transaction closures. The historical BookStack page update and Snipe-IT asset update are the checks for recovery.
- Audit Blade rendering and Symfony routes against pinned apps. Retain original template spans and caller or middleware context.
- Finish PHP configuration, output context and per-operand guard parity. The scan still uses the existing native C PHP parser. Conditional or indirect producers and runtime-selected includes remain bounded by static evidence.
