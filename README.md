# Mehscan for .NET 11

This migration starts with the parser, structural matcher, declarative rule scan, and source queries. The managed CLI runs independently of the Rust executable. Tree-sitter and its generated grammars remain native C.

## Build and run

Install the .NET 11 SDK, CMake 3.20 or newer, and a host C toolchain. The first build restores YamlDotNet from NuGet and downloads the grammar sources from crates.io. CMake verifies their SHA-256 hashes against the pins in `native/CMakeLists.txt` and reuses the checked-in Go grammar.

From the repository root, run

```sh
dotnet build Mehscan.slnx -c Release
dotnet run --no-build -c Release --project Mehscan -- scan ./Mehscan --format matches
dotnet run --no-build -c Release --project Mehscan -- investigate structural ./Mehscan --language csharp --pattern 'Console.WriteLine($VALUE)'
dotnet run --no-build -c Release --project Mehscan -- investigate --help
```

For a Linux x64 host with GCC and the .NET Native AOT prerequisites, publish with

```sh
dotnet publish Mehscan -c Release -r linux-x64 -p:PublishAot=true -p:CppCompilerAndLinker=gcc -o publish
./publish/mehscan --help
```

Keep the native syntax library beside the executable. The CMake build targets the host architecture. Linux x64 is the verified platform.

## What the Rust scanner does

The reference is [meh-security/mehscan v0.19.0](https://github.com/meh-security/mehscan/tree/da94021). The Cargo workspace has eight members. Three implement mehscan's contracts, engine and CLI. Four contain the vendored ast-grep core, configuration, language and outline code. The eighth provides the Go grammar. The existing Roslyn and TypeScript backends provide additional compiler facts.

| Layer | Current implementation | C# migration status |
| --- | --- | --- |
| Parsing and structural matching | ast-grep 0.45.1, thirteen scanner language modes, mixed PHP, context selectors and metavariable captures | Managed pattern compilation and matching over the same pinned Tree-sitter sources |
| File outlines | 195 bundled item and member extractors for the scanner languages, with field relationships, predicates and signature transforms | Managed execution of the existing YAML extractors |
| Source navigation | Repository discovery, bounded reads and searches, portable locations and JSON query journals | Source, structural, outline, symbol, imports, enclosing-at, references and paths |
| Declarative detection | 432 rules across 50 YAML catalogs. 415 rules supply 2,219 structural patterns. The other 17 require captures from native analysis passes | Compiles the shipped patterns for the languages present and emits raw matches with semantic capture names |
| Security evidence and candidate admission | Language-specific checks resolve APIs, operands, guards and configuration. Procedural passes add evidence. 51 relation contracts contribute to bounded security paths | Rust owns semantic evidence, paths, candidate JSON and candidate SARIF |
| Review and reporting | Investigation bundles and identity, review state, Turso memory, project workflows, final reports, benchmark and evaluation commands | Rust owns these commands and their persisted formats |

## Output and performance

`scan --format matches` emits one entry per selected source file. Each raw match contains the rule ID, repository-relative location, and declared captures. Files with syntax or read failures carry an explicit status. Ruby currently has procedural detectors in Rust and receives the status `no_declarative_rules` here. A broad pattern such as a two-argument C call can match ordinary application functions. The Rust admission pass resolves the callee before producing buffer-write evidence. Use the Rust CLI for vulnerability candidates and triaged findings during migration.

The managed matcher indexes a tree in depth-first order and works on UTF-8 byte spans. A scan shares compiled patterns between file workers, filters by required literal and syntax kind, and emits results in path order. Locations use byte offsets and one-based Unicode scalar columns. ASCII positions use byte distances directly. Non-ASCII files use indexed continuation-byte counts. Source-generated JSON serialization supports both JIT and Native AOT builds.

The C# port includes the rule YAML, outline YAML, and grammar versions from the Rust repository. The original test suite lives in that repository.
