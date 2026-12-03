# Language and framework coverage

Mehscan recognizes syntax and applies evidence checks in each language. A check can identify an input, an operation, a control, or a bounded connection between them. Whether a connection can be traced depends on the language, framework, and code shape. Use the scan's file coverage rows and the review's open checks when explaining what was assessed. [Read scan output](scanning.md#read-or-export-results)

| Source | What to look for |
| --- | --- |
| C#, Razor, Blazor, Web Forms | HTTP and RPC input, routing and authorization, database and file operations, rendering, serialization, and configuration. [C# and ASP.NET](#c-and-aspnet) |
| JavaScript, JSX, TypeScript, TSX, EJS, Vue | Browser and server inputs, HTML and navigation, SQL, filesystem access, and auth policy. JavaScript in EJS and scripts and template directives in Vue cite the original file. [JS and TS audit](https://github.com/meh-security/mehscan-dotnet/blob/main/docs/javascript-typescript-parity-audit.md) |
| Java | Servlet and Spring inputs and controller-to-service handoffs, JDBC and Spring Data, filesystem and archives, outbound HTTP, XML, deserialization, and security configuration. [Java audit](https://github.com/meh-security/mehscan-dotnet/blob/main/docs/java-parity-audit.md) |
| Kotlin | Spring MVC and Ktor request operands, bounded helper returns, Spring Data, JDBC, and deployment context for Ktor modules and method security. Rebuild older inventories when the CLI reports an analysis revision change. [Kotlin audit](https://github.com/meh-security/mehscan-dotnet/blob/main/docs/kotlin-parity-audit.md) |
| Go | HTTP and gRPC, database clients and ORMs, LDAP, processes, filesystem operations, templates, cookies, and transport policy. [Go verification](https://github.com/meh-security/mehscan-dotnet/blob/main/MIGRATION.md#go) |
| Rust | HTTP inputs and outputs for Axum, Actix, Warp, and Iron, database calls, filesystem, process and HTTP operations. Inventory work also covers allocation, archives, unsafe memory, parser availability, and credential policy. [Rust verification](https://github.com/meh-security/mehscan-dotnet/blob/main/MIGRATION.md#rust) |
| Python | Structural queries and a subset of semantic evidence, including selected Flask, FastAPI, Django, and DRF bindings. [Python audit](https://github.com/meh-security/mehscan-dotnet/blob/main/docs/python-parity-audit.md) |
| PHP and Blade | PHP source and template evidence with selected framework and binding support. [PHP audit](https://github.com/meh-security/mehscan-dotnet/blob/main/docs/php-parity-audit.md) |
| Ruby | Calls in Rails and the standard library, with direct request paths when bindings resolve. [Ruby and Rails](#ruby-and-rails) |
| C and C++ | Native API calls, operand and reachability facts, buffer checks, and broader native paths. [Native calls](#c-and-c-native-calls) · [Native port verification](https://github.com/meh-security/mehscan-dotnet/blob/main/MIGRATION.md#c-and-c) |

Structural queries use the managed parser and ast-grep matcher over UTF-8. Cross-file evidence uses supported bindings. For example, JS and TS resolve ES imports, CommonJS bindings, re-exports, TS path aliases, and npm and pnpm workspaces. Go can resolve import aliases, receiver fields, promoted methods, and local helpers across a scanned module. Rust uses discovered Cargo manifests and modules to resolve supported dependencies, receiver types, and helpers. [Cross-file coverage by language](https://github.com/meh-security/mehscan-dotnet/blob/main/docs/cross-file-coverage.md)

## C# and ASP.NET

| Source area | Evidence |
| --- | --- |
| Handler inputs and mutations | Action parameters and bindings for MVC and minimal APIs, gRPC, SignalR, and WCF. WCF needs a unique contract signature. Middleware and endpoint rules recognize route registration, authorization, antiforgery, and sensitive state changes. |
| Templates and response handling | `Html.Raw` and Blazor `MarkupString` with HTML text, attribute, URL, or JavaScript context. Web Forms inline output, request validation, and encoding. Response headers, filenames, body writes, log messages, and raw markup. |
| Files, uploads, and archives | Distinct destination filenames and written bytes, file access mode, multipart sources and limits, file-backed copy operations, and ZIP entry containment guards. Classic ASP.NET evidence includes request collections, uploads, script includes, and request-validation attributes. |
| Data access | EF context and set types across files, raw SQL, local text construction, ADO.NET and Dapper command text and binding, MongoDB filters, LDAP and XPath operands, and request-selected resource or model fields. |
| Serialization and execution | Legacy formatter types and their project compatibility settings, typed System.Text.Json, request-selected XML serializer types, Json.NET settings, XML resolvers, process executable and arguments, PowerShell, CodeDOM, and supported standalone serializers. |
| Destinations and controls | HTTP request destinations and dispatch, redirect controls, supported encoding, cookie and token configuration, CORS and proxies, identity, key derivation, encryption, and JWT signing. |

Inspect a path's recorded steps before relying on a `protected` label. An encoder can be associated with the same input elsewhere in the method. Paths through supported service and repository calls cite each call site and receiving parameter. Paths with branch-dependent evidence or unresolved bindings carry uncertainty. Parse recovery can report intact code while the coverage row stays `parse_failed`. C# review bundles can include routes, authorization settings, helpers and call sites, scoped project imports, and Razor model assignments or retrieval code. [C# and Razor audit](https://github.com/meh-security/mehscan-dotnet/blob/main/docs/dotnet-parity-audit.md)

## Ruby and Rails

Use `mehscan scan . --format evidence`. The Ruby pass indexes classes, ancestry, and overrides before binding Rails calls. Impact scans can use surrounding files for that index. Bundles can cite a unique helper within the same class and one nested helper call.

The scan covers fixed-key `params`, render, send-file and redirect operations, supported Active Record and Arel patterns, filesystem operations, Marshal and YAML/Psych calls, Net::HTTP, and selected process calls. A direct path links exact input and operation evidence and records dispatch uncertainty. A local `params` binding, override, or ambiguous ancestry can prevent a link. Library observations cite their applicable load.

## C and C++ native calls

Use `mehscan scan . --format evidence` for call and operand facts. The call-only schema, `mehscan.native-call-evidence/v1`, identifies call and validation rules, evidence IDs, enclosing functions, and source ranges. Mixed evidence for languages such as Ruby, PHP, Kotlin, C#, and ASP.NET templates uses `mehscan.source-evidence/v1`. Read `schema_version`, `coverage`, and `security_paths` when consuming mixed reports.

- **Calls and operands.** Buffer writes, external input, and format output observations record the applicable API spelling and argument positions. A buffer call can resolve through qualifications, namespace aliases, using declarations, and immutable function pointers. A `spelling_only` match carries less binding evidence than `file_local`.
- **Buffer checks.** Capacity validation cites a visible byte array and a fixed count or its own `sizeof`. A supported `strncpy` termination check cites a zero assignment on the same uninterrupted path in the same preprocessor branch. The call's tags and related evidence distinguish proven and unproven checks. These checks describe the destination and copy count. Source extent is a separate question.
- **Context.** `availability` describes preprocessor conditions. `reachability` records supported branch and exit reasoning and reports unknown flow for labels or unstructured jumps. `literals` records known, partial, or unknown operands. Unreachable observations remain visible with their reason.

Use `investigate native-call-sites` to look up a callee in context. [Source lookups](scanning.md#look-up-specific-evidence)
