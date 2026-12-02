using System.Text.Json;

namespace Mehscan;

internal static partial class Program
{
    private static void Catalog(ReadOnlySpan<string> args)
    {
        if (args.IsEmpty || args[^1] is "--help" or "-h")
        {
            Console.WriteLine("mehscan catalog explain RULE_OR_RELATION_ID [--evidence SCAN_JSON]");
            Console.WriteLine("mehscan catalog list [--cwe CWE-ID] [--language LANGUAGE] [--capability CAPABILITY]");
            return;
        }
        if (args is ["explain", var id])
        {
            Write(RuleCatalog.Explain(id), OutputContext.Default.JsonObject);
            return;
        }
        if (args is ["explain", var observedId, "--evidence", var path])
        {
            using var stream = File.OpenRead(path);
            using var report = JsonDocument.Parse(stream);
            Write(RuleCatalog.Explain(observedId, report.RootElement), OutputContext.Default.JsonObject);
            return;
        }
        if (args[0] != "list") throw new ArgumentException("Expected catalog explain RULE_OR_RELATION_ID or catalog list");

        var filters = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 1; i < args.Length; i += 2)
        {
            string option = args[i];
            if (option is not ("--cwe" or "--language" or "--capability"))
                throw new ArgumentException($"Unexpected argument {option}");
            if (i + 1 == args.Length || string.IsNullOrWhiteSpace(args[i + 1]) || args[i + 1].StartsWith('-'))
                throw new ArgumentException($"Missing value for {option}");
            if (!filters.TryAdd(option, args[i + 1])) throw new ArgumentException($"Repeated argument {option}");
        }
        Write(RuleCatalog.List(filters.GetValueOrDefault("--cwe"), filters.GetValueOrDefault("--language"),
            filters.GetValueOrDefault("--capability")), OutputContext.Default.JsonObject);
    }
}
