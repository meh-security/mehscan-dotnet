# November 30 workspace recovery

The recovery started from the saved GitHub history and the record on `recovery/2026-11-30`. The original working tree, complete uncommitted diffs, and original validation artifacts were unavailable. This branch reconstructs behavior that could be identified from the notes and checked against the reference. It also incorporates the separate PHP recovery for integration verification. [Saved record](https://github.com/meh-security/mehscan-dotnet/blob/recovery/2026-11-30/docs/recovery/2026-11-30/README.md)

| Area | Recovery status |
| --- | --- |
| Python | Rebuilt and merged in PR #1, including the Open WebUI review grouping and Django selector follow-up. |
| PHP | Rebuilt in PR #2. That branch carries its own Native AOT and review audit. |
| Go | The receiver and ORM commits `70bb6b1` and `aa188cb` are on `main`. This branch adds bound Mongo request-filter evidence across resolved source-owned helpers and restores request-to-Gob paths through a standard reader in standalone excerpts. |
| Rust | The parity commits `c0ec3e0` and `9e215e9` are on `main`. This branch also uses the concrete implementation type as the symbol for unsafe thread-transfer reviews. The notes identify further uncommitted Rust edits without enough detail to reconstruct them. |
| Ruby | Rebuilt the managed grammar and external scanner, along with bounded Rails operand flow. Local assignments, interpolation, concatenation, and conditional expressions retain source spans. Ambiguous writes stop the trace, and fixed literal concatenations are excluded. |
| JavaScript and shared scope | Nested Git exclusions and verified vendor banners survived in `19574a9`. This branch restores a generic generated-browser-asset exclusion using Emscripten runtime markers, asm.js, served location, and compact output. |
| Shared review and checklist | The Python grouping changes survived in PR #1. The recovery record describes other shared edits without their implementations. |

[Python PR](https://github.com/meh-security/mehscan-dotnet/pull/1) · [PHP PR](https://github.com/meh-security/mehscan-dotnet/pull/2)

## Verification

The reference is Rust v0.19.0 at `29e75b0`. Ruby tree-sitter rows matched the previous native parser across 3,919 files from Redmine, Mastodon, and a focused parser probe. The comparison covered node kinds, parent and field links, byte ranges, and error flags. The shipped Ruby syntax route uses the managed parser. [Reference release source](https://github.com/meh-security/mehscan/tree/29e75b008a1084e4cac5a5e12efe5e1cb9981614)

Across 38 Go fixture directories, 235 of 255 reference observation sites and 36 of 45 endpoint-line path pairs matched. The two new paths connect a typed HTTP request-read source to Gob through `strings.NewReader`. The only observation removed from the prior port came from a MongoDB excerpt whose qualified helper had no import. A cross-package test covers the resolved helper and checks that overwriting the decoded filter ends its request provenance. The residual comparison includes remote token verification, conditional session and HTML flows, route policy context, LDAP provenance, and a SQL parameterization observation where the query text remains unknown.

Across nine Rust fixture directories, all 65 reference observation sites and all ten endpoint-line path pairs matched. The port retains one additional deserialization observation already present before the recovery. A separate audit of 126 standalone Rust excerpts matched 76 of 77 reference review sites by rule, path, line, and symbol. The remaining reference marker comes from a route excerpt without a framework binding.

Go, Rust, and Ruby app scans produced the same coverage, evidence, and paths as the prior .NET Native AOT build. Results agreed with one and four workers. The following counts are for source files of the indicated language, with review inventories paged through the admission budget.

| App and revision | Scanned files | Observations | Value / Comprehensive |
| --- | ---: | ---: | ---: |
| Gogs `d958a47`, Go | 214 | 956 | 121 / 160 |
| Miniflux `f99dff5`, Go | 312 | 774 | 100 / 126 |
| Vaultwarden `5d84f17`, Rust | 57 | 475 | 17 / 33 |
| Miniserve `757207b`, Rust | 13 | 23 | 5 / 5 |
| ripgrep `4649aa9`, Rust | 79 | 23 | 56 / 56 |
| Redmine `84ba9ec`, Ruby | 650 | 0 | 0 / 0 |
| Mastodon `cbb1085`, Ruby | 1,807 | 4 | 0 / 4 |

Ruby scan medians increased from 291 to 320 ms on Redmine and from 428 to 448 ms on Mastodon. Each median uses seven alternating fresh-process runs with four workers and warm file caches. Redmine retained the same six parse failures in both builds.

The generated JavaScript probe used two published browser distributions that contain Emscripten output, stored under different filenames. The previous .NET Native AOT scan was stopped after more than two minutes. The rebuilt scan finished in 0.17 seconds and retained coverage for the server source. The classifier regression also checks the same generated bytes outside a served path and checks unbundled text with the same marker names. [Published package v1.8.2](https://www.npmjs.com/package/viz.js/v/1.8.2) · [Published package v2.1.2](https://www.npmjs.com/package/viz.js/v/2.1.2)

The combined recovery passed all 325 Release tests and built with .NET 11 Native AOT on Linux x64. The combined binary preserved the seven app scan reports above. It also preserved coverage, observations, paths, and all saved review IDs on the PHP app scopes. BookStack retained 166 paths and 108 Value and 235 Comprehensive reviews. Snipe-IT retained 89 paths and 119 Value and 190 Comprehensive reviews. The compiled JavaScript probe retained its file decisions after integration.

## Cross-language recovery recheck

This pass compared Rust v0.19.0 at `29e75b0`, the last saved .NET commit before the workspace loss at `a94a62b`, and the combined recovery at `d437fd3`. Both .NET binaries were Release Native AOT on Linux x64. It ran 180 reference fixture directories, one Rails probe from the recovered tests, and 20 application source scopes. The app scopes covered eShop, Juice Shop, Spring Petclinic, curl, JsonCpp, Gogs, Miniflux, Vaultwarden, Miniserve, ripgrep, Redmine, Mastodon, Flask, NetBox, Open WebUI, BookStack, Snipe-IT, and Symfony Demo. BookStack and Snipe-IT also had separate Blade scopes. The earlier Petclinic revision was unavailable, so this pass pinned `6b2ad3e`.

Each fixture scan used the same directory and each app scan used the same tracked file list across the three binaries. Evidence matches compare rule ID, file, and exact byte range. Path matches compare both endpoint rules, files and lines, capability, and state. Review counts in the table are distinct file, line, and rule sites. Listing pagination and mutation-marker continuations were exhausted for Value and Comprehensive. Kotlin remains outside the recovered language set.

| Language | Reference evidence spans matched | Reference path sites matched | Value sites, Rust / .NET | Comprehensive sites, Rust / .NET |
| --- | ---: | ---: | ---: | ---: |
| C# | 968 / 968 | 177 / 177 | 483 / 446 | 510 / 506 |
| Razor, Blazor, Web Forms | 51 / 51 | 2 / 2 | 31 / 31 | 31 / 31 |
| JavaScript, TypeScript, JSX, TSX | 1,316 / 1,316 | 252 / 252 | 456 / 428 | 496 / 492 |
| EJS, Vue, and HTML | 49 / 49 | 6 / 6 | 17 / 17 | 29 / 29 |
| Java | 397 / 423 | 44 / 48 | 156 / 148 | 167 / 163 |
| Go | 235 / 255 | 37 / 46 | 90 / 74 | 102 / 95 |
| Rust | 65 / 65 | 10 / 10 | 21 / 20 | 22 / 21 |
| C and C++ | 39 / 39 | 18 / 18 | 18 / 16 | 18 / 16 |
| Python | 228 / 432 | 9 / 69 | 111 / 49 | 123 / 89 |
| PHP | 293 / 380 | 49 / 67 | 101 / 97 | 139 / 141 |

The table uses only the reference fixture directories. The release fixtures contain no Ruby or Blade files. Redmine and Mastodon matched the saved .NET app reports. The Rails probe adds a propagated request-to-file path. The Blade app scopes produced 83 BookStack and 272 Snipe-IT Comprehensive entries in the recovery.

Across the measured fixtures and applications, the recovery retained every coverage status, exact evidence span, endpoint path site, and Value or Comprehensive site previously shared by the reference and the last saved .NET build. Go removed one earlier .NET-only MongoDB decode observation where the helper was unbound. The code catalog changes from the reference add Python API symbols in six files. The relation changes add upload content to two existing relations and add a PHP model-attribute relation.

### PHP recovery gaps found by the recheck

- **BookStack page update.** The saved notes record both route slugs reaching the write under one implementation and the inherited permission check for the selected page. At `d437fd3`, each slug reaches its query predicate and the request fields reach `BaseRepo::update`. Comprehensive puts the two selector reviews and the write review in three implementation groups. The packet cites the controller's `checkOwnablePermission` call. The helper definition and the selected model's handoff to the write were missing. [Controller action](https://github.com/BookStackApp/BookStack/blob/8291c026b9f8c4c803199d29727aba95623d666c/app/Entities/Controllers/PageController.php#L217) · [Inherited permission helper](https://github.com/BookStackApp/BookStack/blob/8291c026b9f8c4c803199d29727aba95623d666c/app/Http/Controller.php#L84)
- **Snipe-IT asset update.** The saved notes record the implicitly bound route asset reaching the transaction and the request's `authorize()` override in the review. At `d437fd3`, the path begins at `validated()` inside `applyAssetUpdate` and reaches `fill()`, with the scan retaining the later transaction save. The packet lacks a source fact for `UpdateAssetRequest::authorize()` and the route-selected asset handoff. The PATCH and PUT registrations are present on the public controller action. [Controller action](https://github.com/snipe/snipe-it/blob/34db21b61bce5ff1c80f4d1dbdad599bc83ee1b9/app/Http/Controllers/Api/AssetsController.php#L912) · [Form request](https://github.com/snipe/snipe-it/blob/34db21b61bce5ff1c80f4d1dbdad599bc83ee1b9/app/Http/Requests/UpdateAssetRequest.php#L21)

### Completed PHP recovery

- **BookStack.** Both slugs now reach the write in `BaseRepo::update` through the same model returned by the lookup. The selected-model and assigned-field reviews share the exact write's Comprehensive implementation group. The two earlier selector paths remain in scan evidence. Their separate reviews are represented by the extended write paths. The two slug review packets include the inherited `checkOwnablePermission` definition.
- **Snipe-IT.** The model path starts at the typed `$asset` argument on the PATCH and PUT action, follows it into `applyAssetUpdate`, and shares a Comprehensive group with the validated attribute path. Both packets include the concrete `UpdateAssetRequest::authorize()` override and the save in the transaction.

Authorization remains an open review question on these paths. The AOT scans retained every preceding observation and raw path. BookStack gained six model-write paths and Snipe-IT gained two across the selected scopes. Snipe-IT also gained 12 observations because the lookup can now read the previous value during the right-hand side of an ordinary reassignment. Reports matched with one and four workers. Review bundles and review sweeps retained the authorization excerpts. All 327 Release tests passed.

The nine upstream PHP fixture scopes retained their preceding evidence and paths. The JSON-body fixture gained one path through the built-in `is_null()` guard. A scan limited to the write file kept the selected-model paths in both apps. Across seven alternating four-worker Native AOT runs, median scan time went from 713 to 749 ms on BookStack and from 2,731 to 2,701 ms on Snipe-IT.

### Reference differences that remain

- C# and JS/TS each have four Rust-only fixture Comprehensive sites with fixed-SQL closures in .NET. Both scanners emitted the same four observations and four Comprehensive sites across the two Ruby apps. The Rust source fixture differences cover a fixed query and fixed HTML loaded from source files. The native C/C++ evidence and path matches survived, with the known fixed or protected review differences.
- Java and Go retain their saved coverage on the measured inputs. Java's remaining endpoint gaps involve a constant getter and a same-package API lookalike. Go still differs on the documented token verification, route policy, and session or LDAP cases. These differences were present at the saved checkpoint. [Java audit](java-parity-audit.md) · [Go fixture comparison](#verification)
- Python has the largest remaining reference path difference. For example, the upload fixtures use an unbound `request` parameter, and the Django selector fixture imports models without declaring them in the fixture. Open WebUI reproduced 94 recovery paths, 65 Value reviews and 384 Comprehensive reviews. NetBox reproduced three selector paths. The four reference redirect sites retain unresolved destination reviews. The full set of unmatched fixture endpoints includes both weaker reference binding assumptions and unresolved coverage. [Python audit](python-parity-audit.md)
- PHP retains the stream-wrapper and SQL-parameter distinctions in its separate audit. The raw reference counts include filesystem and network classifications for `php://input`. They also include query-text paths for data passed to a fixed PDO statement. The pinned app runs reproduced Laravel mount evidence, raw Blade output, and Symfony route observations. [PHP audit](php-parity-audit.md)
