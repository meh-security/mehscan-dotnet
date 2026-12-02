using AstGrep;
using System.Text.Json;

namespace Mehscan;

internal static partial class Program
{
    private static void RunInvestigation(string command, string root, Dictionary<string, string> options, QueryJournal? journal)
    {
        var repo = new Repository(root);

        void Emit<T>(Func<T> query, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> info)
        {
            T value;
            try { value = query(); }
            catch (Exception e) when (journal != null)
            {
                journal.Append(null, e.Message);
                throw;
            }
            journal?.Append(JsonSerializer.SerializeToElement(value, info), null);
            Write(value, info);
        }

        if (command is "units" or "evidence")
        {
            Emit(() =>
            {
                var filter = ScanInvestigation.Filter(options.TryGetValue("--language", out var lang) ? ParseLanguage(lang).ToString().ToLowerInvariant() : null,
                    options.GetValueOrDefault("--kind"), options.GetValueOrDefault("--capability"), options.GetValueOrDefault("--path"));
                var index = new ScanInvestigation(repo);
                if (command == "evidence") return index.Evidence(filter, ReadPositiveNumber(options, "--limit", 200));
                int context = options.TryGetValue("--context-lines", out var value) ? int.TryParse(value, out int n) ? n : -1 : 20;
                return index.Units(filter, ReadPositiveNumber(options, "--limit", 25), context);
            }, OutputContext.Default.JsonObject);
        }
        else if (command == "enclosing")
            Emit(() => new ScanInvestigation(repo).EnclosingById(RequireOption(options, "--evidence-id")), OutputContext.Default.QueryEnclosing);
        else if (command == "funnel")
            Write(new ScanInvestigation(repo).Funnel(), OutputContext.Default.JsonObject);
        else if (command == "rust-advisories")
        {
            if (!bool.TryParse(options.GetValueOrDefault("--include-informational", "true"), out bool include))
                throw new ArgumentException("--include-informational requires true or false");
            var result = Advisories.Inspect(repo.Root, RequireOption(options, "--database"), include);
            WriteResult(result, OutputContext.Default.AdvisoryReport, options.GetValueOrDefault("--output"));
        }
        else if (command == "native-call-sites")
            Emit(() => NativeCallSites.Find(repo, RequireOption(options, "--callee"), options.GetValueOrDefault("--path"), ReadPositiveNumber(options, "--limit", 200)),
                OutputContext.Default.QueryNativeCallResults);
        else if (command == "provenance")
            Emit(() => CodeProvenance.Inspect(repo, options.GetValueOrDefault("--path-prefix"), ReadPositiveNumber(options, "--limit", 200),
                options.GetValueOrDefault("--inventory")), OutputContext.Default.ProvenanceReport);
        else if (command == "paths")
            Emit(() => TextQueries.Paths(repo, RequireOption(options, "--name"), ReadPositiveNumber(options, "--limit", 200)), OutputContext.Default.QueryListString);
        else if (command == "references")
        {
            if (!bool.TryParse(options.GetValueOrDefault("--summary", "false"), out bool summary))
                throw new ArgumentException("--summary requires true or false");
            Query<List<SourceMatch>> Find() => TextQueries.References(repo, RequireOption(options, "--symbol"), options.GetValueOrDefault("--path"),
                options.GetValueOrDefault("--path-prefix"), ReadPositiveNumber(options, "--limit", 20));
            if (summary) Emit(() => TextQueries.Summarize(Find()), OutputContext.Default.QueryListReferenceGroup);
            else Emit(Find, OutputContext.Default.QueryListSourceMatch);
        }
        else if (command == "outline")
            Emit(() => Symbols.File(repo, RequireOption(options, "--path")), OutputContext.Default.QueryFileOutline);
        else if (command == "import-targets")
            Emit(() => new JavaScriptNavigation(repo).ImportTargets(RequireOption(options, "--path")), OutputContext.Default.QueryListImportTarget);
        else if (command == "export-target")
            Emit(() => new JavaScriptNavigation(repo).ExportTarget(RequireOption(options, "--path"), RequireOption(options, "--name")), OutputContext.Default.QueryJsonObject);
        else if (command == "enclosing-at")
            Emit(() => Symbols.At(repo, RequireOption(options, "--path"), ReadPositiveNumber(options, "--line")), OutputContext.Default.QueryEnclosing);
        else if (command is "imports" or "symbol")
            Emit(() => Symbols.Find(repo, RequireOption(options, "--name"), options.GetValueOrDefault("--path"), options.GetValueOrDefault("--path-prefix"),
                ReadPositiveNumber(options, "--limit", 200), command == "imports"), OutputContext.Default.QueryListSymbol);
        else if (command == "source")
            Emit(() => Queries.Source(repo, RequireOption(options, "--path"), ReadPositiveNumber(options, "--start-line"), ReadPositiveNumber(options, "--end-line")), OutputContext.Default.QuerySourceMatch);
        else
            Emit(() => Queries.Structural(repo, options.GetValueOrDefault("--path"), ParseLanguage(RequireOption(options, "--language")),
                RequireOption(options, "--pattern"), ReadPositiveNumber(options, "--limit", 200)), OutputContext.Default.QueryListSourceMatch);
    }

    private static Language ParseLanguage(string value) => value.ToLowerInvariant() switch
    {
        "c" => Language.C, "cpp" or "c++" => Language.Cpp, "cs" or "c#" or "csharp" => Language.Csharp,
        "java" => Language.Java, "kt" or "kts" or "kotlin" => Language.Kotlin,
        "js" or "javascript" => Language.Javascript, "ts" or "typescript" => Language.Typescript,
        "tsx" => Language.Tsx, "py" or "python" => Language.Python, "php" => Language.Php,
        "go" or "golang" => Language.Go, "rs" or "rust" => Language.Rust, "rb" or "ruby" => Language.Ruby,
        _ => throw new ArgumentException($"Unsupported language '{value}'")
    };
}
