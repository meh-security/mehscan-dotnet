# Testing Mehscan

Run the suite from the repository root with the .NET 11 SDK and the same CMake and C toolchain used to build the scanner.

```sh
dotnet test --solution Mehscan.slnx -c Release
dotnet test --project tests/AstGrep.Tests/AstGrep.Tests.csproj -c Release
dotnet test --solution Mehscan.slnx -c Release --coverlet --coverlet-output-format cobertura --results-directory TestResults
```

The solution uses xUnit v3 on Microsoft.Testing.Platform. The coverage command writes per-project Cobertura XML reports. These runs use original local fixtures and need no reference scanner, language servers, external services, or application framework installations.

| Project | Contracts under test |
| --- | --- |
| `AstGrep.Tests` | Managed tree rows, UTF-8 ranges, error recovery, parser reuse, capture rollback, variadic matching, pattern-set dispatch and outline extraction |
| `Mehscan.Core.Tests` | Source ranges, repository discovery, deterministic mixed-language scans, change scopes and fingerprints, candidate identity, review pagination, saved requests and response validation |
| `Mehscan.Dotnet.Tests` | ASP.NET request binding, WCF signatures, API ownership, SQL parameters, process arguments, C# recovery, Razor, Blazor and Web Forms |
| `Mehscan.JavaScript.Tests` | Express paths, TypeScript aliases and workspace exports, scoped output, React callers, Angular templates, Vue and EJS offsets |
| `Mehscan.Java.Tests` | Managed AST matches, Servlet and JDBC paths, Spring handoffs and security policies, archive containment, XML controls, and review admission |
| `Mehscan.Cpp.Tests` | Native call navigation, local buffer evidence, preprocessor availability and reachability |
| `Mehscan.Ruby.Tests` | Cross-file Rails ancestry, Ruby library and call-shape recognition, unreadable source and syntax errors |

Use `TestRepository` for scanner and review tests that need multiple files, manifests or a changed-file scope. It creates an isolated temporary directory and removes it after the test. Assert the observable contract that matters, such as an exact capture range, the source and sink IDs on a path, or the absence of evidence for an unrelated call. For a new language pass, add a suite beside the existing language projects and keep cross-language behavior in the core project.
