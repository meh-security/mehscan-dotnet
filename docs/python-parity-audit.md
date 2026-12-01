# Python port audit

This rebuild starts from the November 29 .NET commit `a94a62b`. The reference is Rust v0.19.0 at `29e75b008a1084e4cac5a5e12efe5e1cb9981614`. Its Linux executable has SHA-256 `3a59ec4b15851f85c736457634cb38eec25f75c8bf1260118d24537277bafbdc`. [Language-port checklist](language-port-checklist.md) · [Reference](https://github.com/meh-security/mehscan/tree/29e75b008a1084e4cac5a5e12efe5e1cb9981614)

## Managed parser

Python structural queries, outlines, declarative rules and the evidence pass use the managed parser over UTF-8. The managed and native parsers produced identical node kinds, fields, byte ranges, parent and subtree indices, and flags on 455 files. The corpus included 91 Rust fixture files, Flask source, and the Open WebUI backend. Both parsers reported errors on the same two files. The shipped native library no longer exports the Python grammar. [External scanner](../AstGrep/Grammars/PythonScanner.cs) · [Parser regression](../tests/AstGrep.Tests/ManagedSyntaxTests.cs)

## Initial evidence checkpoint

| Slice | Implemented behavior |
| --- | --- |
| API identity | Resolves absolute imports, aliases and unshadowed builtins for supported calls. Parameters, writes, uncertain imports and repository-owned top-level modules can prevent a match. File-only scans use the same module shadowing index. |
| Supported operations | Emits catalog evidence for selected process, outbound HTTP, dynamic code, deserialization, filesystem write, hash, trusted markup and XPath APIs. Maps supported keyword operands, observes explicit subprocess shell modes, and distinguishes explicit NumPy and Torch load options. |
| Request reads | Binds Flask's imported request object and recognized typed Django, DRF, FastAPI and Starlette request parameters. Traces matching request reads that appear directly in supported call operands using the shared path relations. |
| Review | Supplies bounded operand facts to the existing review inventory. Preserves raw observations alongside direct paths. |

[Scan](../Mehscan/Languages/Python/PythonScanner.cs) · [Source tests](../tests/Mehscan.Tests/Languages/Python/PythonBindingTests.cs)

## Initial Release Native AOT comparison

| Pinned scope | Scanned files | Evidence, Rust / .NET | Value, Rust / .NET | Comprehensive, Rust / .NET | Median scan, Rust / .NET |
| --- | ---: | ---: | ---: | ---: | ---: |
| Flask `src/flask/` | 24 | 21 / 5 | 14 / 5 | 14 / 5 | 150.3 / 99.0 ms |
| Open WebUI `backend/open_webui/` | 262 | 558 / 96 | 332 / 68 | 333 / 68 | 3,779.8 / 758.0 ms |

The scans used the same tracked Python file lists and default test exclusions. An additional 97 Flask files and 410 Open WebUI files were reported as ignored in each engine. Both engines scanned without parse failures. The .NET reports matched across one and four workers. Timings are five fresh-process pairs after warm-up, alternating execution order with four workers and JSON output. Open WebUI review counts include five Rust mutation pages. The two app scans had zero traced paths in either engine. A two-handler .NET Native AOT fixture verified both direct request paths through inventory creation. All 273 .NET 11 Release tests passed. [Flask fixture revision](https://github.com/pallets/flask/tree/49943b5a94413a530761350f04e896f76e8d620e) · [Open WebUI fixture revision](https://github.com/open-webui/open-webui/tree/926f826eaef6179c092a936eede6c7363e425975)

All five Flask evidence spans and 95 of 96 Open WebUI evidence spans matched Rust by rule and byte range. The 95 include all 54 outbound HTTP, both process launch and both dynamic code observations. The largest Open WebUI gaps are 294 route entrypoints and 63 SQL query, SQL expression and parameterization observations. The lower review counts and scan times reflect the subset of coverage in this checkpoint.

## Framework routes and SQL rebuild

- Route evidence binds exact FastAPI and Flask constructors and composes their static prefixes across includes and registrations. Django `path` includes resolve a source-owned URLconf. Relative imports and simple router re-exports participate in the project index. A file-list scan can use unselected route configuration without emitting its evidence.
- Effective route metadata cites the registration chain. Exact Django login and permission decorators can supply access evidence from an imported handler. FastAPI `Depends` and `Security` contribute dependency source excerpts with policy effectiveness left unresolved.
- SQL evidence binds raw SQLAlchemy and Django expression constructors and supported DB-API, asyncpg and SQLAlchemy receivers. The receiver analysis can follow typed parameters, locally owned pool fields and return values, and context-manager aliases. SQL text, separate bound parameters, and open local query-value flow retain independent captures.
- Proven fixed SQL stays in raw evidence and the suppression audit. Unbound dynamic SQL expressions feed Comprehensive producer research. Open query paths remain in Value. Grouping uses exact callable ranges so distinct methods with the same name retain distinct groups.

The remaining Python work includes broader Django and DRF router and settings behavior, deeper framework and ORM resource tracking, and broader cross-file value propagation. [Route index](../Mehscan/Languages/Python/PythonProject.cs) · [SQL analysis](../Mehscan/Languages/Python/PythonSql.cs)

### Release Native AOT validation

| Pinned scope | Evidence, previous → current | Value reviews / groups | Comprehensive reviews / groups | Median scan time, previous → current |
| --- | ---: | ---: | ---: | ---: |
| Flask | 5 → 5 | 5 / 3 | 5 / 3 | 108.6 → 106.0 ms |
| Open WebUI | 96 → 849 | 74 / 68 | 81 / 73 | 706.9 → 868.2 ms |

Both checkpoints used the pinned file lists above and preserved the same coverage and parse statuses. The current reports matched with one and four workers. Timings are the medians of five fresh-process pairs after warm-up, alternating execution order on four workers. All 279 .NET 11 Release tests passed.

Open WebUI matched 291 of Rust's 294 route sites by file and line. The other three are calls to a local `path` helper that builds a downstream URL. The current scan reports 689 route sites, including additional HTTP verbs such as PATCH and DELETE. A file-list scan of `routers/auths.py` reproduced the `/api/v1/auths/` mount and source-backed dependency facts.

The SQL pass matched all 34 raw expression sites, all eight parameterization sites, and 10 of 21 DB-API query sites. Eleven additional Rust DB-API sites still need receiver evidence, including the DB-API connection passed through SQLAlchemy event callbacks. Open WebUI's inventory suppressed 32 proved fixed SQL operands and kept seven expression research entries in Comprehensive across five groups. [Open WebUI route definitions](https://github.com/open-webui/open-webui/blob/926f826eaef6179c092a936eede6c7363e425975/backend/open_webui/routers/templates.py) · [Connection events](https://github.com/open-webui/open-webui/blob/926f826eaef6179c092a936eede6c7363e425975/backend/open_webui/internal/db.py)

## DB-API receiver handoffs

The scanner binds SQLAlchemy `connect` listeners on identified engines, including an async engine's sync bridge and small source-owned engine factories. A connection can reach a cursor through bounded local helpers and aliases. A private instance method can receive a driver connection from a known call in its class. Competing unresolved callers and escaped callable references invalidate those inferences.

SQL retains its exact text and fixed-text proof independently of the connection type. A query composed only of literal text and bound environment lookups remains open for Comprehensive review. The review sweep carries shared callback excerpts and the environment definition for each operand. A query containing other unresolved inputs remains in Value when its executable consumer is bound.

[SQLAlchemy callbacks](../Mehscan/Languages/Python/PythonConnectionCallbacks.cs) · [Instance argument binding](../Mehscan/Languages/Python/PythonMethodInputs.cs) · [Cross-file SQL configuration](../Mehscan/Languages/Python/PythonSqlConfiguration.cs)

Open WebUI now matches all 21 Rust DB-API sites and reports 22 total. The eleven recovered sites include eight SQLite callback operations and three Oracle schema operations reached through an instance method. Five have fixed SQL. The six environment-dependent operations share one Comprehensive implementation group, with each environment declaration cited from `env.py`. The same six producer facts were available when only `internal/db.py` was selected. Reopening the group through the review sweep reused callback excerpts and retained all six review IDs.

| Pinned scope | Value reviews / groups | Comprehensive reviews / groups | Fixed SQL suppressions | Median scan time, previous → current |
| --- | ---: | ---: | ---: | ---: |
| Flask | 5 / 3 | 5 / 3 | 0 | 102.2 → 100.6 ms |
| Open WebUI | 74 / 68 | 87 / 74 | 37 | 829.3 → 836.9 ms |

Both Release Native AOT builds used the same pinned scopes and parse statuses. The current reports matched across one and four workers. Timings use five fresh-process pairs after warm-up in alternating order with four workers. All 284 .NET 11 Release tests passed.

## Cross-file request operands

Request reads can reach an existing sink through source-bound module functions, import aliases, and simple package re-exports. The scanner maps each actual call to its own parameter positions, including positional-only and keyword-only parameters. It follows supported local assignments, SQL string composition, direct calls, and awaited `asyncio.to_thread` handoffs. This checkpoint covered argument flow. The final audit below covers bounded return flow.

File-only scans require the source and sink evidence to be selected. Changed-location scans retain the endpoints of paths that touch a changed hop, even when the endpoint files or lines were untouched. Independent call sites keep their own path and review IDs. The review inventory groups them under the shared sink implementation. [Call binding](../Mehscan/Languages/Python/PythonForwardedInputs.cs) · [Regression tests](../tests/Mehscan.Tests/Languages/Python/PythonHandoffTests.cs)

The Release Native AOT fixture traced an awaited worker handoff and a regular call through a package re-export to the same outbound operation in a sibling module. Its two paths reopened as two reviews in one implementation group. With just the worker call changed, the Git diff scan returned that path and both endpoint records.

| Pinned scope | Evidence | Paths | Value reviews / groups | Comprehensive reviews / groups | Median scan time, previous → current |
| --- | ---: | ---: | ---: | ---: | ---: |
| Flask | 5 | 0 | 5 / 3 | 5 / 3 | 107.1 → 102.0 ms |
| Open WebUI | 860 | 0 | 74 / 69 | 87 / 75 | 840.0 → 878.2 ms |

Both app scans retained the same coverage and evidence IDs. The current reports matched across one and four workers. Open WebUI gained one implementation group because the callable ranges distinguish two outbound loader methods named `load` in one file. In the phase profile, Open WebUI project analysis rose from 42.4 to 66.7 ms. Timings use nine fresh-process pairs after warm-up in alternating order with four workers. All 287 .NET 11 Release tests passed.

## Bound mutation review

- Flask and FastAPI POST, PUT, PATCH, and DELETE registrations can open an authorization question when the handler reaches a recognized write. Supported effects include filesystem removal and moves, DB-API literal INSERT, UPDATE, and DELETE, and SQLAlchemy text and DML executed on a bound receiver. The scanner follows stable module functions and awaited worker handoffs through selected source files.
- Route aliases and multiple effects share one review per handler. The review bundle preserves the registration, bounded cross-file call sites, and exact effect excerpts. Changed-location scans retain the review when a recorded call site or write changes. Questions enter Comprehensive with the existing marker budget while the reviewer establishes resource scope and caller authority.
- A removal of a locally owned `NamedTemporaryFile` by its generated name stays out of mutation review. The proof requires the standard-library constructor, default path selection, and a file object whose uses are limited to reading its path and closing it. The filesystem observation remains available.

This checkpoint covered bound Flask and FastAPI handler effects. Later checkpoints cover Django and DRF registration, session providers, owned instance methods and ORM selectors. [Mutation analysis](../Mehscan/Languages/Python/PythonMutations.cs) · [Regression test](../tests/Mehscan.Tests/Languages/Python/PythonMutationTests.cs)

The Release Native AOT scan produced identical ordinary reports before and after the change, and across one and four workers. Flask stayed at 5 reviews in 3 groups in both modes. Open WebUI stayed at 74 Value reviews in 69 groups. Comprehensive rose from 87 reviews in 75 groups to 93 reviews in 81 groups. Three new handler reviews cite SQLAlchemy DML and three cite filesystem effects. The bound temporary-file check removed ten plugin-loader cleanup questions from the initial result. The review sweep for `reset_upload_dir` kept both awaited filesystem effects under one review ID. A Flask fixture verified ten reviews across two marker pages, with both continuation IDs reopened through the sweep. All 288 .NET 11 Release tests passed.

The median scan time was 97.5 → 97.1 ms for Flask and 885.9 → 849.4 ms for Open WebUI. The run used the pinned file lists and nine fresh-process pairs after warm-up, alternating the builds with four workers.

## Routed request inputs

The URLconf index now binds untyped request parameters for registered Django functions, DRF functions decorated with `api_view`, and HTTP methods on resolved Django views and DRF APIViews. It resolves exact source imports, including relative module aliases. Literal DRF permission classes and explicit HTTP method decorators contribute route metadata. Locally rebound parameters and lookalike classes stay unresolved.

Flask, FastAPI and Django routes identify named path inputs at their parameter declarations. Django regular-expression routes recognize named groups. Local paths can follow unique assignments and supported operand composition from the binding to the sink. A Django or DRF handler with a known mutating method can enter Comprehensive through the existing bound-write review budget. File-list scans retain cross-file registration locations and only emit evidence in selected files.

On the reference route fixture, all three named Django parameters are now represented. The port anchors each source to its declaration and cites the use in a traced path. The reference anchors sources at uses. The registered command/deserialization and template fixture groups each gained an open path from a bound request. The remaining fixture gaps cover filesystem and parser boundaries, template proof, settings and credential policy, ORM selectors, source uploads, and OpenAPI handlers.

Release Native AOT kept Flask at 5 Value and 5 Comprehensive reviews and Open WebUI at 74 Value and 93 Comprehensive reviews. Open WebUI added 358 route-parameter records and four request reads. The reports matched across one and four workers. Median Open WebUI scan time was 840.3 → 827.4 ms over seven fresh-process pairs after warm-up, alternating the builds on four workers. All 289 Release tests passed.

## Bound API boundaries

The evidence pass now reads Python rule definitions and symbol tables directly. The structural match command continues to compile and use the YAML patterns. The scanner binds filesystem modes and `pathlib` receivers, HTTP redirects and HTML responses, explicit HTTP TLS verification settings, PyYAML loader policy, SAX external entity configuration, and XPath on recognized lxml values. Local flows follow URL decoding, base64 decoding, path joins and canonicalization, and referenced fields in literal string formats. Review sweeps preserve cross-file route registration excerpts for routed inputs.

Open paths through filesystem operands enter Value. Standalone file boundary questions remain in Comprehensive when the path producer is unresolved. A unique local literal can settle a fixed operand, and an unknown PyYAML loader stays available for Comprehensive version and configuration review.

| Pinned scope | Evidence before → after | Value reviews / groups before → after | Comprehensive reviews / groups before → after | Median scan ms before → after |
| --- | ---: | ---: | ---: | ---: |
| Flask | 5 → 14 | 5 / 3 → 5 / 3 | 5 / 3 → 7 / 5 | 104.8 → 96.9 |
| Open WebUI | 1,222 → 1,374 | 74 / 69 → 65 / 61 | 93 / 81 → 161 / 141 | 913.4 → 954.9 |
| NetBox | 126 → 230 | 43 / 29 → 43 / 29 | 43 / 29 → 80 / 41 | 1,781.7 → 1,850.8 |

Release Native AOT comparisons used seven alternating fresh-process pairs after warm-up and four workers. One-worker and four-worker reports matched. NetBox was pinned to `d05e1acf407f1d8bfcae05ff60adfdb7cbaf38e3`, with 777 scanned Python files and zero parse failures in both engines. Its largest remaining reference differences are Django route registrations, request binding through class dispatch, and ORM selectors. All 291 Release tests passed. [NetBox revision](https://github.com/netbox-community/netbox/tree/d05e1acf407f1d8bfcae05ff60adfdb7cbaf38e3)

## Django querysets and URLconf assemblies

The scanner identifies Django models from source-backed inheritance chains. It follows local queryset aliases, supported chain methods, standard managers and bound `QuerySet.as_manager` constructors. Known wildcard exports preserve imported class bindings when the source proves they cannot replace a name. Competing exports stay unresolved. A lookup review cites the model, selector, and earlier queryset filters. Update payload values have their own role and do not become lookup selectors. An exact same-query owner predicate tied to a bound request principal contributes control evidence.

The raw SQL pass recognizes `Model.objects.raw`, keeps fixed SQL and separately bound parameters in inventory, and traces supported request operands into dynamic SQL. A bound queryset write can contribute to the registered-handler mutation review. Django URLconf scanning now follows constant list concatenation and list unpacking. Recognized `include` calls preserve the registration even when the included handler is computed at runtime.

On NetBox, Release Native AOT added 275 route registrations and 58 ORM observations. Value reached 48 reviews in 33 groups and Comprehensive reached 146 in 95 groups. Open WebUI and Flask kept their previous review counts and evidence. The median NetBox scan was 1,957.9 → 2,053.5 ms over seven fresh-process pairs after warm-up, with identical results across one and four workers. All 292 Release tests passed. Class dispatch through inherited and generated routes, framework settings, and SQLAlchemy session and model wrappers remain open.

## Runtime policy and NoSQL

The runtime pass records explicit Django and Flask settings and resolves PyJWT signing and verification calls through imports. Static settings flags and token policy questions feed Comprehensive deployment and identity review. A hardcoded signing key remains a Value question, with the literal redacted in reports and review excerpts. A mutated or unresolved options container cannot establish a signature control.

The query pass binds PyMongo and Motor collections and boto3 DynamoDB clients and tables. Request data can reach whole filters, nested query values and DynamoDB expressions. Fixed MongoDB filters distinguish ordinary scalar values from untrusted document structure. Bound DynamoDB condition builders carry fixed attribute names and separate values. A mutated container is left for query-shape research. Supported writes can contribute to the registered-handler mutation review.

All 294 Release tests passed. Release Native AOT kept Value at 5, 65 and 48 reviews in Flask, Open WebUI and NetBox respectively. Open WebUI added three Comprehensive reviews and NetBox added one. Median scan times were 101.7 ms, 933.0 ms and 2,000.3 ms respectively, with matching one-worker and four-worker reports.

## OpenAPI, templates, uploads, and credential logs

OpenAPI operation IDs can bind to source-owned Connexion handlers. Explicit contract parameters and JSON body names supply request inputs and cite the contract location. Static contracts retain declared route metadata and do not establish deployment. The two pinned OpenAPI fixtures recovered all four reference paths, including a local Jinja render and cross-file producer calls.

Django and Flask rendering can bind named context values to a unique repository template. Evidence cites explicit raw output, disabled autoescaping, or supported inline script interpolation at the actual slot. An ordinary escaped slot or an ambiguous template name remains outside this evidence. Review sweeps retain the template excerpt. The reference Django template fixture now produces four paths. The remaining path requires a proved HTML formatting control.

The upload pass distinguishes a bound multipart filename from byte content and a server-generated temporary path. Source-file writes use the bound handle, write mode and destination suffix, and preserve content exposure independently of path selection. Credential logging requires an exact logger and a request-backed credential field. Bounded prefix output, length-only logging and unrelated receivers remain outside that finding.

All 298 Release tests passed. Native AOT kept the three pinned apps at their previous Value and Comprehensive review counts. Open WebUI gained 12 upload observations. Median scan times were 97.6 ms for Flask, 947.9 ms for Open WebUI and 1,934.3 ms for NetBox over seven alternating fresh-process pairs after warm-up. One-worker and four-worker reports matched.

## SQLAlchemy session providers and owned methods

Bound source context managers can supply a SQLAlchemy session across files. The scanner checks the manager decorator, the entered context, and each reachable yield, including a session value narrowed by an exact `isinstance` branch. Query review retains provider source excerpts. An unentered manager remains an unresolved consumer.

Stable source-owned class instances can supply methods across module aliases and re-exports. Argument flow accounts for the implicit receiver and requires the actual async handoff. Mutation review follows those calls to bound DML or staged SQLAlchemy writes with a commit on the same session and branch. The standard mutation budget retains one review per handler.

On Open WebUI, Native AOT recognized 76 mutation handlers across two pages of 48 and 28. Comprehensive grew from 164 reviews in 144 groups to 234 in 214 groups, with Value staying at 65 in 61 groups. Scan evidence was identical on all three pinned apps. The median scan was 99.6 ms for Flask, 934.4 ms for Open WebUI and 2,041.9 ms for NetBox. All 299 Release tests passed.

## Final Python behavior audit

The two catalogs contain the same 46 Python rule IDs in 31 YAML files. Twenty-five files have matching Git blob IDs. The six differences add API symbol bindings for filesystem reads, canonicalization, HTML encoding, redirects, redirect validation and URL parsing. The Release Native AOT evidence command advertises all 46 IDs, plus bound HTTP certificate verification and Jinja template evaluation. Structural matching still uses the YAML patterns. The scan additionally emits framework and flow evidence from the managed parser. [Python scan dispatch](../Mehscan/Languages/Python/PythonScanner.cs) · [Rule catalog](../rules/code)

| Area | Verified behavior |
| --- | --- |
| Requests and routes | Registered Flask, FastAPI, Django, DRF and Connexion handlers contribute request observations and named route inputs. Django and DRF support known class bases, literal ViewSet registrations, explicit action maps and declared action permission classes. Selected files can cite registration in surrounding files. |
| Cross-file values | Stable source functions and owned methods map arguments and single-return values per call site. Tests cover keyword-only and positional-only parameters, direct and awaited calls, worker handoffs and changes to a helper body. A literal caller stays independent of a request-backed call to the same helper. |
| SQL and datastore boundaries | Django's default connection and indexed connection registry, DB-API drivers, and SQLAlchemy sessions and pools can bind actual query consumers. Fixed text and parameter binding are tracked separately, including a finite set of literal SQL alternatives. Django and SQLAlchemy lookup records keep their selector distinct from values written. PyMongo, Motor and DynamoDB observations retain query shape and input placement. |
| Authorization and assignments | Bound route, permission and storage facts feed review. Explicit DRF ModelSerializer fields can expose assignment of sensitive attributes through a validated save, with model and serializer excerpts. Literal read-only declarations and save-time overrides narrow the exposed fields. Mutation review requires a recognized write reached from the handler. |
| File, parser and output boundaries | Filesystem modes can be fixed by a literal branch or an exact early rejection guard. Bound calls cover path reads and writes, redirects, HTML output and encoders, parser configuration, templates and upload content. Flask handlers can establish an HTML response from a dynamic string with a literal markup fragment. A bound byte request body survives literal decoding before parsing. Path containment, redirect policy and output encoding apply to the exact operand and branch. Network allowlist evidence leaves client parsing, DNS and unresolved redirects available for review. |
| Identity and deployment | Framework settings, explicit cookie flags, bound TLS settings and PyJWT policy provide review evidence. Flask cookie decoding and authenticated Fernet decryption have separate evidence. Decoding a cookie leaves any identity consumer unresolved. Signing-key captures and review excerpts redact hardcoded key material. |
| Review and continuation | Fixed SQL and separately bound values stay in inventory. Lookup paths that establish a selector enter Comprehensive until the response, mutation or caller policy is established. Protected operand paths enter Comprehensive with control IDs. A Native AOT sweep reopened two SQLAlchemy selector reviews in one implementation group with zero Value entries. The query sweep cited the provider and calling route, and the protected paths retained the exact control evidence. |

The fixture audit checks 16 reference groups. The Django HTML and template group recovered all five reference paths, including bound HTML encoding. The two OpenAPI groups and the Flask SQL, HTML, file and redirect group each recovered all four paths. The XML fixture recovered the path through decoded request bytes. The port anchors named route inputs to declarations and records the actual use in the path. It keeps scoped URL and authentication declarations as evidence while runtime effects are established. [Python regression tests](../tests/Mehscan.Tests/Languages/Python)

Open WebUI's reference-only HTML captures include templates used to build model messages. They have no HTML response or template-output consumer in those calls. Its reference credential-log capture in `main.py` points to an unrelated exception log.

On NetBox, direct Django cursor binding recovered ten SQL operations. Six have fixed text, including middleware that chooses between two literal transaction modes. The four open query texts originate in database-generated statements or model-specific SQL builders.

### Django routes and value flow follow-up

Source-owned URL factories can register literal Django patterns through `include()`. The scan cites both the generated pattern and its mount, including when a file-list scan selects only the view. Nested wildcard re-exports preserve existing imports when their export sets exclude the bound name. Class view binding checks the source-owned dispatch chain for a cooperative `super().dispatch()` call before it uses the handler's request and route parameters.

NetBox's member-removal view uses an explicit `as_view()` registration. The scan now follows its route key through `get_device()` and into `VirtualChassis.objects.filter(master=device).first()`. The selected identity belongs in Comprehensive while the effective queryset and permission policy are established. The redirect calls retain their unresolved destination context. [NetBox URLconf](https://github.com/netbox-community/netbox/blob/d05e1acf407f1d8bfcae05ff60adfdb7cbaf38e3/netbox/netbox/dcim/urls.py#L189-L195) · [View implementation](https://github.com/netbox-community/netbox/blob/d05e1acf407f1d8bfcae05ff60adfdb7cbaf38e3/netbox/netbox/dcim/views.py#L5404-L5484)

Operand flow joins reaching assignments through bounded `if`, `elif` and `else` branches. It uses the last preceding assignment and excludes an arm that exits before the sink. Source-owned helpers can return from several bounded branches, using the actual arguments from each call site. The `v2-python-p3b` fixture now traces the shell command through the reassigned local and branch join. Prefix removal still leaves that operand open.

Rust's TLS rules match assignments to `verify` and `check_hostname`. The port now retains those settings on bound Requests sessions and SSL contexts when a runtime expression or CA bundle supplies the value. Those settings enter Comprehensive. Explicit disabling retains its existing review treatment, and verification-enabling constants stay out of the queue.

### Remaining Python gaps

- **Runtime Django registries.** Computed model registries, ambiguous inherited handlers and opaque dispatch remain unresolved. NetBox's `get_model_urls` still assembles routes from a runtime registry. Four reference redirect paths depend on `self.get_return_url`; the effective destinations remain review context in both engines. [NetBox registration helper](https://github.com/netbox-community/netbox/blob/d05e1acf407f1d8bfcae05ff60adfdb7cbaf38e3/netbox/netbox/utilities/urls.py)
- **Flow through unsupported control and storage.** Loops, exception handlers, `finally` overrides, indirect calls and aliasing through mutable state remain outside bounded return and assignment tracing.
- **Effective runtime HTTP verification.** A bound setting captures a policy input for Comprehensive. Clients supplied by opaque factories and effective deployment overrides remain unresolved.
- **Source and receiver proof.** Fixtures with untyped `request` or `cursor` parameters and no registration or caller, or with absent Django model declarations, stay unresolved at binding. Focused .NET tests cover those boundaries with declarations, request registration and shadowing cases. [Python regression tests](../tests/Mehscan.Tests/Languages/Python)

### Release Native AOT comparison

| Pinned scope | Scanned files | Evidence, Rust → .NET | Paths, Rust → .NET | Value reviews / groups, Rust → .NET | Comprehensive reviews / groups, Rust → .NET | Median scan, Rust → .NET |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Flask | 24 | 21 → 19 | 0 → 0 | 14 / 11 → 5 / 3 | 14 / 11 → 12 / 8 | 151.2 → 106.6 ms |
| Open WebUI | 262 | 558 → 1,489 | 0 → 94 | 332 / 309 → 65 / 61 | 333 / 310 → 383 / 300 | 3,600.0 → 928.5 ms |
| NetBox | 777 | 883 → 592 | 5 → 0 | 234 / 193 → 52 / 37 | 293 / 206 → 151 / 100 | 8,848.2 → 2,102.2 ms |

Both builds used identical pinned file lists and matched per-file scan and exclusion status. Both reported zero parse failures. The .NET JSON reports were identical with one and four workers. Timings use five alternating fresh-process pairs after warm-up, with four workers and JSON output. Review counts include all marker pages. Open WebUI's 94 selector paths stay in Comprehensive with the exact linked lookup. Its 76 bound mutation reviews fill two pages of 48 and 28. All 305 .NET 11 Release tests passed. [Verified source commit](https://github.com/meh-security/mehscan-dotnet/commit/739f1eafbac6be1760169790ea11a3c3eb74beca)

### Follow-up Native AOT verification

| Pinned scope | Evidence before → after | Paths before → after | Value reviews / groups before → after | Comprehensive reviews / groups before → after | Median scan before → after |
| --- | ---: | ---: | ---: | ---: | ---: |
| Flask | 19 → 19 | 0 → 0 | 5 / 3 → 5 / 3 | 12 / 8 → 12 / 8 | 99.7 → 94.5 ms |
| Open WebUI | 1,489 → 1,490 | 94 → 94 | 65 / 61 → 65 / 61 | 383 / 300 → 384 / 301 | 900.6 → 903.0 ms |
| NetBox | 592 → 739 | 0 → 3 | 52 / 37 → 63 / 48 | 151 / 100 → 215 / 139 | 2,029.6 → 1,938.6 ms |

The before and after builds matched per-file scan status. The updated build emitted identical reports with one and four workers. Timings are medians of five alternating fresh-process pairs after warm-up. The three NetBox paths cover the route inputs to the device lookup and the lookup result fed into the second selector. All three paths and the four unresolved redirect sites stay in Comprehensive. The review sweep reopened the second selector with its URL registration, view and model evidence. The 11 additional Value reviews are HTML and trusted markup observations exposed by the corrected import binding. Bound runtime TLS settings added one Comprehensive review on Open WebUI and two on NetBox. The reference process fixture produced one propagated command operand path. All 308 .NET 11 Release tests passed.
