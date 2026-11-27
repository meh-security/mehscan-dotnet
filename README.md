# Mehscan for .NET 11

Mehscan's C# CLI runs structural queries and declarative rule scans, including scans scoped to Git changes or a file list. The ast-grep matcher is managed C#. Tree-sitter and its generated grammars are C. The migration plan tracks the remaining work through release cutover. [Migration plan](MIGRATION.md)

## Build and run

Install the .NET 11 SDK, CMake 3.20 or newer, and a host C toolchain. The first build restores managed packages from NuGet. CMake verifies and extracts the checked-in C source archives and builds them alongside the Go grammar. For a grammar update, maintainers can regenerate the archives with `python3 native/vendor/refresh.py` using the upstream versions and checksums in `native/vendor/packages.lock`.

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

## Scanning changes

```sh
mehscan scan . --changed-from HEAD --diff-mode files --format matches
mehscan scan . --changed-from origin/main --merge-base --target HEAD --diff-mode impact --format matches
mehscan scan . --files-from changed-paths.txt --format matches
```

A Git scan compares the base with the working tree, including staged changes and nonignored untracked files. An explicit target must resolve to the clean checkout's HEAD. Git is required only for Git comparisons. A file list accepts one path per line, relative to the scan root or absolute inside it. Blank lines and lines starting with `#` are skipped.

| Diff mode | Files analyzed | Raw matches returned |
| --- | --- | --- |
| `full` (default) | All selected source files | Matches overlapping a changed line, or anywhere in a changed file with no line ranges. A deletion, rename, project configuration or central entrypoint change returns all matches. |
| `impact` | Changed files, siblings in directories with at most 20 analyzable files, and direct importers. Large scopes, deletions, renames and project-wide changes fall back to the full scan. | All matches in the selected scope |
| `files` | Existing analyzable changed files | All matches in those files |

The JSON `impact_scope` records the strategy, result policy, changed paths and snapshot fingerprint. The included-file count reflects the source languages accepted by the managed scanner. Template frontends are scheduled with semantic analysis. A Git change to a symlink binds its target text, and an untracked symlink has a single changed line.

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
