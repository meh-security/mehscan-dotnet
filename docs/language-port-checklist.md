# Language-port checklist

See [cross-file coverage by language and check type](cross-file-coverage.md) for the current implementation and gaps.

## Resolve declarations before collecting evidence

- Build the language's project index before running rules that depend on cross-file binding. Resolve each declaration with its own imports and lexical scope. Key the index by the language's package, module, or namespace identity as appropriate. Leave ambiguous bindings unresolved.
- Build the index once per scan batch and share it as read-only data across workers. For an impact scan, index the surrounding files needed for resolution and emit results for the selected files. [Scan context](../Mehscan/Scanning/ScanContext.cs) · [Go scanner](../Mehscan/Languages/Go/GoScanner.cs)
- Check the facts each rule requires. A field's declared type can identify a method's API. A rule that captures the inputs passed to a constructor also needs a trace to the constructor call. [Go process collection](../Mehscan/Languages/Go/GoFilesAndProcesses.cs)

## Test that moving a declaration preserves the result

- Run the same rule with the declaration next to the use and in a sibling file. Check the observation at the call site, its operand captures, and any traced path or fixed-operand proof. Compare the relevant fields, since the source range can move when the layout changes.
- Include a same-name declaration from a different scope or package. When both declarations can enter the index and the scanner cannot disambiguate them, verify that it leaves the binding unresolved. [Test setup](../tests/README.md) · [Go cross-file tests](../tests/Mehscan.Tests/Languages/Go/GoScanTests.cs)

## Compare each scan stage on a real project

Use a pinned project revision and identical scan scope for the previous .NET build, the port, and the reference scanner when available.

1. Check file coverage and parse failures first. Compare raw evidence by source location and rule or capability so a missing observation can be traced back to parsing, binding, or matching.
2. Compare traced paths by source, sink, and state. Inspect the actual operand flowing to the sink, such as SQL query text and its separately bound values.
3. Compare Value, Comprehensive, and deferred entries. Check the inventory audit for fixed-operand proofs. Trace a smaller queue back to the underlying evidence and record the reason for any difference you keep.

Run the Release tests during development. For the final comparison, use Release Native AOT with the same worker count, output format, and cache conditions. Run fresh processes in alternating or rotated order and record median times alongside the coverage counts. [Scan benchmarks](../benchmarks/scan/README.md)

In Miniflux, Go's missing cross-file receiver binding hid SQL sites even though the build scanned 322 files with zero parse failures. Indexing named struct fields recovered 123 sites previously seen only by the reference scanner. Value stayed at zero while the audit gained 112 fixed SQL proofs and Comprehensive grew from 2 to 18 reviews. [Miniflux comparison](../MIGRATION.md#go-cross-file-sql-receiver-resolution)

## Audit reference rule coverage

Compare the path and Git blob ID of each rule and relation YAML file against the pinned reference. For each relevant rule, find where the language pass dispatches it, resolves the receiver and captures the operands. Include procedural evidence rules from the reference source and paths that use the resulting observations.

Use `scan --format matches` to isolate the port's catalog matches, then `scan --format json` to check whether the language pass emits those matches as evidence. A YAML-only change fits when the rule already runs with the correct bindings and the gap is a pattern, capture, or rule field the existing runtime consumes. A missing dispatch, rejected receiver, wrong argument mapping in code, or absent flow summary needs an implementation change. [Catalog compiler](../Mehscan/Scanning/RuleCatalog.cs) · [Go rule dispatch](../Mehscan/Languages/Go/GoRules.cs)

Compare each reference-only observation by capability, source range, receiver and operand. Check for an equivalent observation at a different span and verify any fixed or bound input before changing review admission. Record whether the case is covered, a justified difference, or an open gap. Use a focused positive case and a same-name negative case before rerunning fixtures and a representative repository. [Go catalog audit](../MIGRATION.md#go-catalog-parity-audit)
