# JavaScript and TypeScript parity audit

The reference was Rust v0.19.0 at `29e75b008a10`. The initial .NET build was Linux x64 Release Native AOT at `dc76969`. The rule and relation directories matched byte for byte, including 129 JavaScript-family and HTML rules across 32 YAML files. The audit covered the 73 fixture directories from the earlier recheck, three generated reference probes, and three pinned applications. It followed the filesystem, module resolution, browser, template, and review passes. [Language-port checklist](language-port-checklist.md) · [JavaScript scan](../Mehscan/Languages/JavaScript/JavaScriptAnalysis.cs)

## Coverage fixes

- **Node filesystem effects.** Recognize bound `node:fs` and `node:fs/promises` copy, rename, and removal calls. A copy captures the origin and destination in separate read and write observations. A rename keeps both affected paths on its write observation. [Filesystem operations](../Mehscan/Languages/JavaScript/JavaScriptFileOperations.cs)
- **Vue HTML producer review.** An unresolved `v-html` observation with no component input or bound operand origin is deferred to Comprehensive. Raw evidence and the review ID remain available for producer research. A source anywhere in the component can keep the review in Value, including when its script and template use different symbol scopes. [Vue scan](../Mehscan/Languages/JavaScript/Templates/VueSfc.cs) · [Inventory admission](../Mehscan/Review/Inventory/ReviewInventoryBuild.cs)
- **Node package policy.** Record the default `cors()` policy for the bound package. Retain a bound, single-argument `js-yaml.load` call as evidence when the nearest manifest declares a compatible v4 dependency and the file has no explicit write to the loader. Custom options and unresolved dependency versions retain their own review behavior. [CORS policy](../Mehscan/Languages/JavaScript/JavaScriptIdentity.cs) · [YAML package policy](../Mehscan/Languages/JavaScript/Review/NodeYamlReview.cs)
- **Runtime re-exports.** Modules with unsupported syntax cannot supply exported helper summaries. A valid TypeScript type-only star export still permits separate runtime re-exports. The scanner retains valid local syntax and source evidence in damaged files. [Module resolution](../Mehscan/Languages/JavaScript/Modules/JavaScriptModuleGraph.cs)

## Matched coverage and review sites

Evidence matches use rule and byte range and retain repeated records. Review sites use file, line, and rule. Multiple review IDs at a site count once. [Reference fixtures](https://github.com/meh-security/mehscan/tree/29e75b008a1084e4cac5a5e12efe5e1cb9981614/tests/fixtures)

| Workload | File and status rows matched | Reference evidence spans matched | Value sites, Rust / .NET | Comprehensive sites, Rust / .NET |
| --- | ---: | ---: | ---: | ---: |
| Reference fixtures | 454 | 1,365 of 1,365 | 473 / 445 | 525 / 521 |
| Generated probes | 43 | 36 of 41 | 18 / 20 | 18 / 20 |
| Juice Shop | 673 | 892 of 915 | 111 / 108 | 123 / 122 |
| Next.js Commerce | 66 | 6 of 6 | 6 / 6 | 6 / 6 |
| Vue RealWorld | 35 | 3 of 3 | 1 / 1 | 2 / 2 |

All 269 Release tests passed. The final Native AOT scan matched all 261 fixture path records. Ten Vue fixture reviews moved from Value to Comprehensive's deferred subset while retaining their IDs. Juice Shop recovered 11 filesystem records and two default CORS observations. It shared 65 of 67 reference path endpoint sites and 61 of 77 complete path records. Both scanners matched all 14 mutation review IDs and both pages. The source plan grouped the two deferred NoSQL selector reviews into one assignment. The malformed-module probe lost three unsupported summaries and paths, and six of seven reference paths across the generated probes matched. [Juice Shop at `266448a`](https://github.com/juice-shop/juice-shop/tree/266448aba68cd8ba5915f526a128da4fa7bc3f9f) · [Next.js Commerce at `f7521d5`](https://github.com/vercel/commerce/tree/f7521d57d29f0eb3d23c1399cf9bb299d61fcd21) · [Vue RealWorld at `d461064`](https://github.com/gothinkster/vue-realworld-example-app/tree/d461064469586211b0d9c87457e47093e8e6116e)

## Review differences

- Twelve extra reference RxJS sources on Juice Shop were unused as path origins. The shared browser-storage path into an Angular HTML consumer is guarded in .NET. The reference reports it as direct. [RxJS analysis](../Mehscan/Languages/JavaScript/JavaScriptRxJs.cs)
- The six extra typed Express records include repeated detections for two destructured URL reads and two header reads. The .NET scan records the destructured bindings and the generic header reads. Two NoSQL selector sites retain their exact Comprehensive reviews for unresolved provenance. [Express ingress](../Mehscan/Languages/JavaScript/JavaScriptExpress.cs) · [NoSQL screening tests](../tests/Mehscan.Tests/Languages/JavaScript/NoSqlResearchTests.cs)
- Two Juice Shop responses pass a cross-file helper's object result to `res.send`. The .NET inventory uses that return shape to close the HTML interpretation question and keeps both raw sink records. [Response operand review](../Mehscan/Languages/JavaScript/Review/JavaScriptReviewOperands.cs)
- Juice Shop declares js-yaml v3. Its loader review remains in Value. The default-schema rule applies to an owned v4 call. [YAML package policy](../Mehscan/Languages/JavaScript/Review/NodeYamlReview.cs)
- The generated probes still expose a returned-parameter helper path missing from .NET and review differences around explicit `js-yaml` schemas and imported fixed server destinations. These are separate from default-schema policy and malformed runtime re-exports. [Generated Node probes](https://github.com/meh-security/mehscan/tree/29e75b008a1084e4cac5a5e12efe5e1cb9981614/crates/engine/tests/node)

## Native AOT timing

Medians use five fresh scans per build after a warm-up, with four workers, JSON output and a warm filesystem cache. Run order rotated by build. These timings cover each entire application directory.

| Workload | Rust | .NET before | .NET updated |
| --- | ---: | ---: | ---: |
| Juice Shop | 3,479 ms | 820 ms | 816 ms |
| Next.js Commerce | 318 ms | 164 ms | 164 ms |
| Vue RealWorld | 164 ms | 114 ms | 114 ms |
