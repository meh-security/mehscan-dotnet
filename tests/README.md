# Testing Mehscan

Run the suite from the repository root with the .NET 11 SDK and the same CMake and C toolchain used to build the scanner.

```sh
dotnet test --solution Mehscan.slnx -c Release
dotnet test --project tests/AstGrep.Tests/AstGrep.Tests.csproj -c Release
dotnet test --project tests/Mehscan.Turso.Tests/Mehscan.Turso.Tests.csproj -c Release
dotnet test --project tests/Mehscan.Tests/Mehscan.Tests.csproj -c Release -- --filter-namespace Mehscan.JavaScript.Tests
dotnet test --solution Mehscan.slnx -c Release --coverlet --coverlet-output-format cobertura --results-directory TestResults --results-directory-layout per-module
```

The solution uses xUnit v3 on Microsoft.Testing.Platform. The coverage command writes per-project Cobertura XML reports. These runs use original local fixtures and need no reference scanner, language servers, external services, or application framework installations.

| Location under `tests/` | Contracts under test |
| --- | --- |
| `AstGrep.Tests` | Managed tree rows, UTF-8 ranges, error recovery, parser reuse, capture rollback, variadic matching, pattern-set dispatch and outline extraction |
| `Mehscan.Turso.Tests` | Hrana transaction requests and replies, page updates, SQLite change records and replica WAL recovery |
| `Mehscan.Tests/Core` | Source ranges, repository discovery, deterministic mixed-language scans, change scopes and fingerprints, candidate identity, review pagination, saved requests and response validation |
| `Mehscan.Tests/Languages/Dotnet` | ASP.NET request binding, WCF signatures, API ownership, SQL parameters, process arguments, C# recovery, Razor, Blazor and Web Forms |
| `Mehscan.Tests/Languages/JavaScript` | Express paths, TypeScript aliases and workspace exports, scoped output, React callers, Angular templates, Vue and EJS offsets |
| `Mehscan.Tests/Languages/Java` | Managed AST matches, Servlet and JDBC paths, Spring handoffs and security policies, archive containment, XML controls, and review admission |
| `Mehscan.Tests/Languages/Kotlin` | Package and lexical shadowing, Spring MVC and Ktor request paths, exact JDBC operands and prepared-statement context, scripts, impact scope, and mutation review admission |
| `Mehscan.Tests/Languages/Go` | Import and receiver binding, request paths, SQL proof and review grouping, and module-scoped summaries |
| `Mehscan.Tests/Languages/Rust` | Imported extractors and SQL, Cargo modules and path dependencies, cross-crate input paths, local length proofs, and source-bound buffer, shared-state and credential reviews |
| `Mehscan.Tests/Languages/Cpp` | Native call navigation, local buffer evidence, preprocessor availability and reachability |
| `Mehscan.Tests/Languages/Ruby` | Cross-file Rails ancestry, Ruby library and call-shape recognition, unreadable source and syntax errors |

For a new language pass, add a folder under `Mehscan.Tests/Languages` and use the namespace `Mehscan.<Language>.Tests` for focused runs. Put cross-language behavior in `Mehscan.Tests/Core`.

Use `TestRepository` in `Mehscan.Tests/Support` for scanner and review tests that need multiple files, manifests or a changed-file scope. It creates an isolated temporary directory and removes it after the test. Assert the observable contract that matters, such as an exact capture range, the source and sink IDs on a path, or the absence of evidence for an unrelated call.
