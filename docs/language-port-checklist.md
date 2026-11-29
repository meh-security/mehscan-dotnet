# Language-port checklist

See [cross-file coverage by language and check type](cross-file-coverage.md) for the current implementation and gaps.
The [Java](java-parity-audit.md), [C# and Razor](dotnet-parity-audit.md), and [JavaScript and TypeScript](javascript-typescript-parity-audit.md) audits show how to apply the checklist to existing ports.

## Establish the reference baseline before porting

1. Pin the reference source revision and its executable. Run the reference on the selected fixtures and projects before implementing the port. Use a small project with direct API calls and an application that exercises different libraries, wrappers, or project configuration. Save scan and review outputs so each implementation slice can reuse the same baseline.
2. Walk the reference from the scan entry point. List rule and relation catalogs, language and shared passes, project indexing, build or module settings, and review admission. Follow dispatch into shared code, where a language can gain behavior without a file named for that language. Compare the path and Git blob ID of each relevant YAML file.
3. Record one row per behavior that can change output. Include the reference entry point, the API forms and binding it accepts, the expected captures and path state, the review disposition, and a probe that demonstrates it. Search both the fixture tree and tests that generate their own input. Keep focused .NET tests for distinct regressions, including an ambiguous or same-name negative case where identity matters.
4. Keep a separate list of common API forms seen in the selected projects. Check for gaps in both scanners. In C++, the reference exposed missing file-stream constructor evidence and protected `make_unique` paths. The same applications showed that typed stream `.open()` and common line readers needed coverage beyond the reference. [C++ backend scans](../MIGRATION.md#backend-source-scans) · [Stream reads](../MIGRATION.md#native-stream-reads-and-local-flow)

## Resolve declarations before collecting evidence

- Build the language's project index before running rules that depend on cross-file binding. Resolve each declaration with its own imports and lexical scope. Key the index by the language's package, module, or namespace identity as appropriate. Leave ambiguous bindings unresolved.
- Build the index once per scan batch and share it as read-only data across workers. For an impact scan, index the surrounding files needed for resolution and emit results for the selected files. [Scan context](../Mehscan/Scanning/ScanContext.cs) · [Go scanner](../Mehscan/Languages/Go/GoScanner.cs)
- Check the facts each rule requires. A field's declared type can identify a method's API. A rule that captures the inputs passed to a constructor also needs a trace to the constructor call. [Go process collection](../Mehscan/Languages/Go/GoFilesAndProcesses.cs)

## Test that moving a declaration preserves the result

- Run the same rule with the declaration next to the use and in a sibling file. Check the observation at the call site, its operand captures, and any traced path or fixed-operand proof. Compare the relevant fields, since the source range can move when the layout changes.
- Include a same-name declaration from a different scope or package. When both declarations can enter the index and the scanner cannot disambiguate them, verify that it leaves the binding unresolved. [Test setup](../tests/README.md) · [Go cross-file tests](../tests/Mehscan.Tests/Languages/Go/GoScanTests.cs)

## Compare each implementation slice on the pinned inputs

Use a pinned project revision and identical scan scope for the previous .NET build, the port, and the reference scanner when available.

1. Check file selection and parse failures. Use `scan --format matches` to isolate declarative matches, then `scan --format json` to verify emitted evidence. For each missing operation, check the receiver identity and operand captures. A pattern, capture, or field the runtime already consumes can change in YAML. Missing dispatch, bindings, argument mapping, or flow summaries need code changes. [Catalog compiler](../Mehscan/Scanning/RuleCatalog.cs) · [Go rule dispatch](../Mehscan/Languages/Go/GoRules.cs)
2. Compare traced paths by source, sink, and state, including protected paths. When IDs differ, compare the source ranges and actual operands, such as SQL query text and its separately bound values. Verify guards for the exact operand before treating a difference as an equivalent or stronger proof.
3. Compare Value, Comprehensive, and deferred entries. Page through the inventory listings and continue any budget-deferred mutation markers before counting missing reviews. Check the inventory audit for fixed-operand proofs and reopen an inventory for source review. For each difference, record the first stage that diverges and classify it as an equivalent result, an intentional behavior change, or an open gap. Prioritize lost open paths and incorrect protection ahead of evidence-only differences.

Automate the comparisons and rerun them as each behavior lands. Include operation-level differences in the report so stable totals can be traced to their sources. The existing performance script checks full JSON equality, which is useful for equivalent builds. A port with justified output differences needs a comparison that reports evidence, paths, and review admission separately. [Performance comparison script](../benchmarks/scan/compare.py)

Run the Release tests during development. For the final comparison, use Release Native AOT with the same worker count, output format, and cache conditions. Run fresh processes in alternating or rotated order and record median times alongside the coverage counts. [Scan benchmarks](../benchmarks/scan/README.md)

In Miniflux, Go's missing cross-file receiver binding hid SQL sites even though the build scanned 322 files with zero parse failures. Indexing named struct fields recovered 123 sites previously seen only by the reference scanner. Value stayed at zero while the audit gained 112 fixed SQL proofs and Comprehensive grew from 2 to 18 reviews. [Miniflux comparison](../MIGRATION.md#go-cross-file-sql-receiver-resolution) · [Go catalog audit](../MIGRATION.md#go-catalog-parity-audit)
