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
