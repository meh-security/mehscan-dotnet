# November 30 recovery

The working tree became unavailable before today's port work was committed. The restored GitHub checkout starts at `a94a62bb42a1b68cb3e6bdfb3a472fd5d50f6824`. The original working tree, temporary comparison reports, and binaries were absent when the replacement workspace was checked. This directory preserves the source excerpts and measured results retained in the conversation.

The files under `source/` use their original repository-relative paths with a `.txt` suffix. They depend on missing PHP implementation files and belong outside the build until those files are recovered or rebuilt. The measurements here are historical results from the original workspace.

## PHP implementation recovered from the validation record

- The managed parser was compared against the native PHP syntax tree on the 531-file BookStack scope and mixed-syntax probes. The comparison covered normalized kinds, fields, byte ranges, parent relationships, and error flags.
- The PHP catalog smoke scan exercised all 35 rule IDs. Three catalogs and the shared path relations were checked by Git blob ID against Rust v0.19.0. The public tag resolved to `29e75b008a1084e4cac5a5e12efe5e1cb9981614` during the source re-review. The earlier executable recorded SHA-256 `3a59ec4b15851f85c736457634cb38eec25f75c8bf1260118d24537277bafbdc`.
- The original port bound request reads, database receivers, shell and direct process operands, fixed code-relative includes, file operations, cURL handles, and output encoding evidence. One reference probe produced 10 evidence records and three paths in each scanner. The .NET scan produced one Value review to Rust's two, with four Comprehensive reviews in each. The encoded HTML path stayed unresolved pending output context.
- The BookStack page-update route followed both slugs through `PageQueries` to the write in `BaseRepo`. Both path reviews shared an implementation group. The review cited the inherited permission check for the selected `Page` and left the policy outcome unresolved.
- Snipe-IT's implicit Laravel model binding followed an `Asset` into a helper and a `DB::transaction` closure. The review included `UpdateAssetRequest::authorize` as source context while retaining the unresolved policy state.
- The last route slice composed fixed prefixes, groups, and provider mounts. It resolved static Kernel and bootstrap middleware, applied exclusions per route, and loaded conventional route support for controller-only scans. BookStack's custom `auth` case remained unresolved because its middleware conditionally allows guests. Snipe-IT's asset route resolved to PATCH and PUT on `/api/v1/hardware/{asset}`, with the `auth:oidc,api` gate. The `/api/v1/client` registration excluded the `api` group.

[BookStack source](https://github.com/BookStackApp/BookStack/tree/8291c026b9f8c4c803199d29727aba95623d666c) · [Snipe-IT source](https://github.com/snipe/snipe-it/tree/34db21b61bce5ff1c80f4d1dbdad599bc83ee1b9) · [Rust v0.19.0](https://github.com/meh-security/mehscan/tree/29e75b008a1084e4cac5a5e12efe5e1cb9981614)

## Last verified PHP comparison

| Pinned scope | Files | Paths | Value reviews / groups | Comprehensive reviews / groups | Deferred reviews / groups | Previous → current median |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| BookStack `app/` and `routes/` | 531 | 10 | 29 / 27 | 43 / 39 | 14 / 12 | 349.2 → 368.8 ms |
| Snipe-IT `app/` and `routes/` | 931 | 22 | 43 / 43 | 107 / 83 | 64 / 40 | 1,213.3 → 1,233.1 ms |

The comparison used six fresh-process pairs in alternating order and four workers, with warmed filesystem caches. It compared the previous and current Release Native AOT builds. Both builds reported identical review IDs, group counts, and path records on each scope. Current output matched across one and four workers. All 354 Release tests passed in the original workspace. Snipe-IT had 501 route registrations, with 402 authenticated, 70 role-restricted, and 29 unresolved after the route slice. All 347 BookStack registrations remained unresolved for access. Both applications had zero parse failures.

## Open PHP work from the source re-review

1. Support fixed route files and literal file arrays passed directly to Laravel `group()` and `withRouting()`. Compare prefixes, middleware, and route metadata in full and controller-only scans. [Laravel router](https://github.com/laravel/framework/blob/12.x/src/Illuminate/Routing/Router.php#L466) · [Bootstrap routing](https://github.com/laravel/framework/blob/12.x/src/Illuminate/Foundation/Configuration/ApplicationBuilder.php#L140)
2. Measure Blade raw output using the BookStack export views and a fixed-output control. Preserve original ranges and verify review grouping. [BookStack export](https://github.com/BookStackApp/BookStack/blob/8291c026b9f8c4c803199d29727aba95623d666c/resources/views/exports/book.blade.php#L8)
3. Add a Symfony comparison for imported route prefixes, controller guard context, and typed Doctrine operations. [Symfony Demo route config](https://github.com/symfony/demo/blob/main/config/routes.yaml)
4. Verify Rust parity for raw conditional value arms and protection tied to individual copy operands. [Conditional flows](https://github.com/meh-security/mehscan/blob/v0.19.0/crates/engine/src/code/sql_flow.rs#L3405) · [Copy protection](https://github.com/meh-security/mehscan/blob/v0.19.0/crates/engine/src/code/sql_flow.rs#L4529)

## Other changes present in the lost working tree

The recorded working-tree status included a managed Python parser, Python language passes and review context, an Open WebUI Value admission and grouping follow-up, and Python regression tests. It also included managed Ruby grammar work, additional Ruby flow and review code, Rust and Go coverage changes, JavaScript changes, shared review and scan changes, and edits to the port checklist. This record establishes their presence in the original working tree. Their complete diffs and validation artifacts are still needed.
