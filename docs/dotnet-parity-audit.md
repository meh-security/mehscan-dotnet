# C# and Razor parity audit

The reference was Rust v0.19.0 at `29e75b008a10`. The initial .NET build was Linux x64 Release Native AOT at `5c7574e`. The rule and relation directories matched byte for byte, including the 40 C# rules across 31 YAML files. The audit followed the reference's declarative matcher, procedural C# passes, project context, Razor and Web Forms passes, and review admission. It also checked 12 source probes from reference tests that generate inputs for SQL binding, hashing, LDAP and XPath, and HTML file responses. [Language-port checklist](language-port-checklist.md) · [C# scan](../Mehscan/Languages/Dotnet/CsharpScanner.cs) · [Template scan](../Mehscan/Languages/Dotnet/Templates/TemplateScanner.cs)

## Coverage and review comparison

File and parse coverage matched by path for C#, Razor, Blazor, and Web Forms. The table counts matching evidence by rule and byte range, paths by full record, and review sites by file, line, and rule. Multiple review IDs at the same site count once. [Reference fixtures](https://github.com/meh-security/mehscan/tree/29e75b008a1084e4cac5a5e12efe5e1cb9981614/tests/fixtures)

| Workload | Matched source/status rows | Matched evidence spans | Matched path records | Value sites, Rust / .NET | Comprehensive sites, Rust / .NET |
| --- | ---: | ---: | ---: | ---: | ---: |
| 71 fixture directories | 170 | 1,019 | 180 | 514 / 477 | 541 / 537 |
| 12 generated probes | 14 | 50 | 0 | 41 / 11 | 41 / 39 |
| Hangfire.SqlServer | 36 | 7 | 0 | 7 / 0 | 7 / 7 |
| eShop WebApp | 44 | 14 | 0 | 2 / 2 | 2 / 2 |
| nopCommerce Nop.Web | 1,829 | 912 | 9 | 257 / 257 | 267 / 267 |

Review listings were paged through `matching_count`. The nopCommerce site and review-ID comparison also exhausted all 14 mutation inventory pages. Both scanners found the same 560 marker IDs and admitted them in the same page order. [Marker continuation](../Mehscan/Review/Markers/ReviewMarkerInventory.cs) · [nopCommerce Nop.Web at `83662c9`](https://github.com/nopSolutions/nopCommerce/tree/83662c986a6be929b84fa765764dd346f84008d4/src/Presentation/Nop.Web)

- **SQL.** The four fixture sites absent from .NET Comprehensive each had a fixed SQL operand proof. The .NET build deferred 33 additional fixture SQL sites to Comprehensive. Two Dapper probe sites closed with proofs at the exact query text inside `CommandDefinition`. The envelope and separately bound values remain available in the evidence. Hangfire's seven unresolved SQL sites all reached Comprehensive, and its source plan linked them to two assignments. Both scanners reported incomplete parsing in the same four Hangfire files. The source plan retained those files with scoped text fallback. [Fixed SQL](../Mehscan/Languages/Dotnet/CsharpFixedSql.cs) · [Hangfire.SqlServer at `8bedc72`](https://github.com/HangfireIO/Hangfire/tree/8bedc72533ad8a09fe8fa6666505518e2cc700c2/src/Hangfire.SqlServer)
- **Logging.** The initial .NET inventory added one Comprehensive review for eShop's rendered log call. All three callers of the helper pass fixed messages, and the scan has no source-to-message path. C# rendered-message review now requires a path to the log operand. The scan retains the observation, and sensitive-value reviews retain their existing admission. [Inventory admission](../Mehscan/Review/Inventory/ReviewInventoryBuild.cs) · [Regression test](../tests/Mehscan.Tests/Languages/Dotnet/CsharpScanTests.cs) · [eShop WebApp at `3c6e531`](https://github.com/dotnet/eShop/tree/3c6e531a6063676ece317644f72172fb42a935b3/src/WebApp)

All 265 Release tests passed. The final Native AOT build reproduced the initial scan reports on all 86 workloads. The logging admission fix removed the single eShop review from Comprehensive and its deferred subset.

## Native AOT scan timing

Each build ran seven fresh scans per directory after a warm-up, alternating run order with four workers and JSON output. These are whole-directory timings, which include other supported inputs in those directories. The .NET measurements use the initial build at `5c7574e`.

| Workload | Rust median | .NET Native AOT median |
| --- | ---: | ---: |
| Hangfire.SqlServer | 624 ms | 116 ms |
| eShop WebApp | 268 ms | 164 ms |
| nopCommerce Nop.Web | 16.49 s | 2.58 s |
