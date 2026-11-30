# Python port audit

This rebuild starts from the November 29 .NET commit `a94a62b`. The reference is Rust v0.19.0 at `29e75b008a1084e4cac5a5e12efe5e1cb9981614`. Its Linux executable has SHA-256 `3a59ec4b15851f85c736457634cb38eec25f75c8bf1260118d24537277bafbdc`. [Language-port checklist](language-port-checklist.md) · [Reference](https://github.com/meh-security/mehscan/tree/29e75b008a1084e4cac5a5e12efe5e1cb9981614)

## Managed parser

Python structural queries, outlines, declarative rules and the evidence pass use the managed parser over UTF-8. The managed and native parsers produced identical node kinds, fields, byte ranges, parent and subtree indices, and flags on 455 files. The corpus included 91 Rust fixture files, Flask source, and the Open WebUI backend. Both parsers reported errors on the same two files. The shipped native library no longer exports the Python grammar. [External scanner](../AstGrep/Grammars/PythonScanner.cs) · [Parser regression](../tests/AstGrep.Tests/ManagedSyntaxTests.cs)

## Source evidence

| Slice | Implemented behavior |
| --- | --- |
| API identity | Resolves absolute imports, aliases and unshadowed builtins for supported calls. Parameters, writes, uncertain imports and repository-owned top-level modules can prevent a match. File-only scans use the same module shadowing index. |
| Supported operations | Emits catalog evidence for selected process, outbound HTTP, dynamic code, deserialization, filesystem write, hash, trusted markup and XPath APIs. Maps supported keyword operands, observes explicit subprocess shell modes, and distinguishes explicit NumPy and Torch load options. |
| Request reads | Binds Flask's imported request object and recognized typed Django, DRF, FastAPI and Starlette request parameters. Traces matching request reads that appear directly in supported call operands using the shared path relations. |
| Review | Supplies bounded operand facts to the existing review inventory. Preserves raw observations alongside direct paths. |

Remaining parity work includes SQL and ORM receiver binding, package imports and re-exports, mounted and included routes, authorization policies, local and cross-file propagation, and Python-specific review admission and grouping. [Scan](../Mehscan/Languages/Python/PythonScanner.cs) · [Source tests](../tests/Mehscan.Tests/Languages/Python/PythonBindingTests.cs)

## Release Native AOT comparison

| Pinned scope | Scanned files | Evidence, Rust / .NET | Value, Rust / .NET | Comprehensive, Rust / .NET | Median scan, Rust / .NET |
| --- | ---: | ---: | ---: | ---: | ---: |
| Flask `src/flask/` | 24 | 21 / 5 | 14 / 5 | 14 / 5 | 150.3 / 99.0 ms |
| Open WebUI `backend/open_webui/` | 262 | 558 / 96 | 332 / 68 | 333 / 68 | 3,779.8 / 758.0 ms |

The scans used the same tracked Python file lists and default test exclusions. An additional 97 Flask files and 410 Open WebUI files were reported as ignored in each engine. Both engines scanned without parse failures. The .NET reports matched across one and four workers. Timings are five fresh-process pairs after warm-up, alternating execution order with four workers and JSON output. Open WebUI review counts include five Rust mutation pages. The two app scans had zero traced paths in either engine. A two-handler .NET Native AOT fixture verified both direct request paths through inventory creation. All 273 .NET 11 Release tests passed. [Flask fixture revision](https://github.com/pallets/flask/tree/49943b5a94413a530761350f04e896f76e8d620e) · [Open WebUI fixture revision](https://github.com/open-webui/open-webui/tree/926f826eaef6179c092a936eede6c7363e425975)

All five Flask evidence spans and 95 of 96 Open WebUI evidence spans matched Rust by rule and byte range. The 95 include all 54 outbound HTTP, both process launch and both dynamic code observations. The largest Open WebUI gaps are 294 route entrypoints and 63 SQL query, SQL expression and parameterization observations. The lower review counts and scan times reflect the subset of coverage in this checkpoint.
