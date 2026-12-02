using System.Text.Json;

namespace Mehscan;

internal static partial class Program
{
    static int Main(string[] args)
    {
        try
        {
            args = SelectCatalog(args);
            if (args.Length == 0 || args[0] is "help" or "--help" or "-h")
                Console.WriteLine(Help);
            else if (args is ["version" or "--version" or "-V"])
                Console.WriteLine($"mehscan {Scanner.EngineVersion} (C# port)");
            else if (args[0] == "catalog") Catalog(args.AsSpan(1));
            else if (args[0] == "evaluate") Evaluate(args.AsSpan(1));
            else if (args[0] == "benchmark") Benchmark(args.AsSpan(1));
            else if (args[0] == "report" && !args.Skip(1).Any(a => a is "--help" or "-h")) Report(args.AsSpan(1));
            else if (args[0] == "report") Console.WriteLine(Help);
            else Run(args);
            return 0;
        }
        catch (Exception e) when (e is ArgumentException or IOException or InvalidDataException or UnauthorizedAccessException
            or JsonException or HttpRequestException or OperationCanceledException or InsufficientExecutionStackException or Microsoft.Data.Sqlite.SqliteException)
        {
            Console.Error.WriteLine($"error: {e.Message}");
            return 2;
        }
    }

    private static string[] SelectCatalog(string[] args)
    {
        string? path = Environment.GetEnvironmentVariable(CatalogPack.EnvironmentVariable);
        if (args is ["--catalog", ..])
        {
            if (args.Length < 3 || string.IsNullOrWhiteSpace(args[1]) || args[1].StartsWith("--", StringComparison.Ordinal))
                throw new ArgumentException("Expected mehscan --catalog PACK.zip COMMAND");
            path = args[1];
            args = args[2..];
        }
        if (!string.IsNullOrEmpty(path))
        {
            Environment.SetEnvironmentVariable(CatalogPack.EnvironmentVariable, Path.GetFullPath(path));
            _ = CatalogPack.Current.Revision;
        }
        return args;
    }

    private static void Run(string[] args)
    {
        bool scan = args[0] == "scan";
        bool namedCommand = args[0] is "project" or "memory" or "state";
        if ((args[0] == "investigate" || namedCommand) && (args.Length == 1 || args[1] is "--help" or "-h" or "help"))
        {
            Console.WriteLine(Help);
            return;
        }
        string command = args[0] switch
        {
            "scan" => "scan",
            "investigate" => args[1],
            "project" or "memory" or "state" => args[0] + "-" + args[1],
            _ => ""
        };
        bool sync = command == "memory-sync";
        if (sync)
        {
            if (args.Length == 2 || args[2] is "--help" or "-h" or "help") { Console.WriteLine(Help); return; }
            command += "-" + args[2];
        }
        string? root = null;
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        string[] allowed = AllowedOptions(command);
        bool supportsJournal = !scan && !namedCommand && command is not ("rust-advisories" or "funnel" or "source-review-plan" or "source-review-check" or "source-review-admit") &&
            !command.StartsWith("review-", StringComparison.Ordinal);
        for (int i = scan ? 1 : sync ? 3 : 2; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg is "--help" or "-h") { Console.WriteLine(Help); return; }
            if (!arg.StartsWith('-') && root == null) { root = arg; continue; }
            if (!allowed.Contains(arg) && !(supportsJournal && arg == "--journal")) throw new ArgumentException($"Unexpected argument {arg}");
            if (arg is "--include-tests" or "--merge-base" || scan && arg == "--timings") options.Add(arg, "true");
            else if (++i < args.Length) options.Add(arg, args[i]);
            else throw new ArgumentException($"Missing value for {arg}");
        }

        root ??= ".";
        QueryJournal? journal = options.Remove("--journal", out var journalPath) ? new(journalPath, command, root, options) : null;

        if (scan)
        {
            RunScan(root, options);
            return;
        }

        switch (command)
        {
            case var _ when sync:
                RunMemorySync(command, root, options);
                break;
            case var operation when operation.StartsWith("memory-", StringComparison.Ordinal) && !operation.StartsWith("memory-sync-", StringComparison.Ordinal):
                RunMemory(command, root, options);
                break;
            case var operation when operation.StartsWith("project-", StringComparison.Ordinal):
                RunProject(command, root, options);
                break;
            case var operation when operation.StartsWith("state-", StringComparison.Ordinal):
                RunState(command, root, options);
                break;
            case var operation when operation.StartsWith("review-", StringComparison.Ordinal) || operation.StartsWith("source-review-", StringComparison.Ordinal):
                RunReview(command, root, options);
                break;
            default:
                RunInvestigation(command, root, options, journal);
                break;
        }
    }
}
