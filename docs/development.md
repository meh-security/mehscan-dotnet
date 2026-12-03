# Develop Mehscan

## Build and run

Install the .NET 11 SDK, CMake 3.20 or later, and a host C toolchain. The first build restores packages from NuGet. CMake builds the native filesystem helpers. The managed runtime, external scanners, lexers, and compressed parse tables are checked in and build with the .NET SDK.

Run these from the repository root.

```sh
dotnet build Mehscan.slnx -c Release
dotnet run --no-build -c Release --project Mehscan.Cli -- scan ./Mehscan --format candidates
dotnet run --no-build -c Release --project Mehscan.Cli -- investigate structural ./Mehscan --language csharp --pattern 'Console.WriteLine($VALUE)'
dotnet test --solution Mehscan.slnx -c Release
```

On Linux x64 with GCC and the .NET Native AOT prerequisites, publish and run the standalone scanner.

```sh
dotnet publish Mehscan.Cli -c Release -r linux-x64 -p:PublishAot=true -p:CppCompilerAndLinker=gcc -o publish
./publish/mehscan --version
```

Keep the native filesystem and SQLite libraries beside the executable. The CMake build targets the host architecture. CI builds and tests archives for all four [preview platforms](dotnet-preview.md).

Maintainers can regenerate the checked-in grammar archives with `python3 native/vendor/refresh.py`. It downloads C files and headers from the pinned upstream revisions and verifies them against `native/vendor/packages.lock`. [Build workflow](https://github.com/meh-security/mehscan-dotnet/blob/main/.github/workflows/build-and-test.yml) · [Test projects](https://github.com/meh-security/mehscan-dotnet/blob/main/tests/README.md)

## Find the implementation

| Location | Responsibility |
| --- | --- |
| `Mehscan.Cli` | Command options, dispatch, and terminal output. |
| `Mehscan/Workspace` | Source discovery, ranges, ignore rules, and changed-file scopes. |
| `Mehscan/Scanning` and `Mehscan/Languages` | Scan orchestration, language passes, evidence, and bounded paths. |
| `AstGrep` and `Mehscan/Queries` | Managed parsing and matching, source lookups, and structural queries. |
| `Mehscan/Review` and `Mehscan.Turso` | Inventories, planning, state, memory, replication, and publication. |
| `Mehscan/Reporting` and `Mehscan/Contracts` | Output formats, serialization, and persisted schemas. |
| `Mehscan/Evaluation` | Scan benchmarks and offline review evaluation. |

The .NET port retains the reference rule and outline catalogs and uses the pinned Tree-sitter grammars. The migration record tracks what changed from the standalone scanner and gives parity comparisons at specific versions. [Migration record](https://github.com/meh-security/mehscan-dotnet/blob/main/MIGRATION.md)

## Add a detector or a language

Start with the catalog when an existing pass can recognize the operation or relationship. Inspect the expansion, verify it with fixtures, and check the affected review outcomes. [Rule authoring guide](https://github.com/meh-security/mehscan-dotnet/blob/main/docs/rule-catalog.md)

For a new language pass, discovery plans the scope once and the scanner calls each pass on its language batch. The pass owns its parser, compiled rules, indexes, and workers. The scanner combines evidence, paths, coverage, and diagnostics in report order. [Pass registry](https://github.com/meh-security/mehscan-dotnet/blob/main/Mehscan/Scanning/LanguageScan.cs)

1. Add the analyzer under `Mehscan/Languages/<family>/` and register the grammar IDs and embedded template extensions. Map any new extension in repository discovery.
2. Implement `LanguageEvidence Scan(SourceFile[] files, ScanContext context)`. Return coverage for every selected file, including unreadable files and parse failures, plus active rule IDs and any diagnostics. Use `FileEvidence<T>` for project-wide linking. Register new wire records on `EvidenceItem`.
3. Use `context.Workers` for file-level parallelism. Build cross-file indexes before gathering results. On impact scans, `context.Discovered` gives surrounding files for resolution. Emit results for the input batch.
4. Keep language-specific review context under the language's `Review/` directory and connect it through the review dispatcher. Put embedded-language readers under `Templates/`.

Check cross-file resolution, coverage, review admission, and Release Native AOT performance. [Language-port checklist](https://github.com/meh-security/mehscan-dotnet/blob/main/docs/language-port-checklist.md) · [Ruby pass example](https://github.com/meh-security/mehscan-dotnet/blob/main/Mehscan/Languages/Ruby/RubyScanner.cs)

## Measure performance and check compatibility

Use `scan --timings` or `investigate review-inventory --timings true` for a JSON profile on standard error. The normal result still goes to standard output. The profile includes discovery and reading, parsing and indexing, structural patterns, path analysis, and finalization. Java also breaks out grammar initialization, catalog loading, pattern compilation, materialization, and JSON output. Cached marker continuations report zero scan work. [Scan performance comparisons](https://github.com/meh-security/mehscan-dotnet/blob/main/benchmarks/scan/README.md)

```sh
mehscan benchmark ROOT --manifest PATH --format json
mehscan evaluate prepare ROOT --manifest PATH
```

The benchmark runs each v0.19.0 manifest fixture twice to check deterministic evidence, paths, and coverage. Add `--include-optional` to include optional corpora. Manifests and fixtures resolve within the workspace root.

Evaluation prepares matched trials with source, source and evidence, or source and candidates. Use `evaluate review-prepare` for per-packet verdict trials. Score responses with `evaluate score` or `evaluate review-score` using the same root, manifest, and `--responses FILE`. Pack IDs bind responses to the original inputs. Packs include source text. With v0.19.0 manifests, the default scan disables secret detection, the .NET matched-source path accepts C# files, and verdict selection requires a matching language, location, and optional rule ID. Use `investigate review-jobs` or `investigate review-bundles` for standalone template packets without a language field.

## Use the matcher from code

Compile a pattern once and reuse it across syntax trees. Capture ranges are UTF-8 byte offsets. Read captures before advancing to the next match.

```csharp
using AstGrep;

var pattern = new Pattern(Language.Csharp, "Console.WriteLine($VALUE)");
var tree = new SyntaxTree(Language.Csharp, File.ReadAllBytes("Program.cs"));
var matcher = pattern.ForTree(tree);
foreach (int node in matcher.FindAll())
{
    if (matcher.Capture("VALUE") is { } value)
        Console.WriteLine(System.Text.Encoding.UTF8.GetString(tree.Source[value.Start..value.End]));
}
```

Use `PatternSet<T>` with a selector for each rule's compiled pattern. `set.ForTree(tree).FindAll()` returns each rule, node index, and capture matcher in document order.

The parser stores visible nodes in a depth-first array. Matchers read UTF-8 spans, share grammar symbol names and compiled patterns across file workers, and filter by required literals and syntax kinds. JSON locations use byte offsets and one-based Unicode scalar columns, with template-specific conventions documented in coverage. Source-generated serialization supports JIT and Native AOT.
