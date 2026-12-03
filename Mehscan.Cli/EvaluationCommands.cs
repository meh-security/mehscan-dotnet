namespace Mehscan;

internal static partial class Program
{
    private static void Evaluate(ReadOnlySpan<string> args)
    {
        if (args.Contains("--help") || args.Contains("-h"))
        {
            Console.WriteLine("mehscan evaluate prepare|score|review-prepare|review-score|memory-prepare|memory-score [ROOT] [--manifest PATH] [--responses PATH]");
            return;
        }
        RequireEvaluation(!args.IsEmpty && args[0] is "prepare" or "score" or "review-prepare" or "review-score" or "memory-prepare" or "memory-score",
            "Expected an evaluation operation");
        bool score = args[0].EndsWith("score", StringComparison.Ordinal);
        bool review = args[0].StartsWith("review-", StringComparison.Ordinal);
        bool memory = args[0].StartsWith("memory-", StringComparison.Ordinal);
        string? root = null, manifest = null, responsePath = null;
        for (int i = 1; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg is "--manifest" or "--responses")
            {
                RequireEvaluation(++i < args.Length, $"Expected path after {arg}");
                if (arg == "--manifest") manifest = args[i];
                else responsePath = args[i];
            }
            else
            {
                RequireEvaluation(root == null && !arg.StartsWith('-'), $"Unexpected evaluation argument {arg}");
                root = arg;
            }
        }
        RequireEvaluation(score == (responsePath != null), "Scoring requires --responses PATH and preparation accepts only a manifest");
        if (memory)
        {
            RequireEvaluation(manifest != null, "Memory evaluation requires --manifest PATH");
            Write(Evaluation.RunMemory(root ?? ".", manifest!, responsePath), OutputContext.Default.JsonObject);
            return;
        }
        Write(Evaluation.Run(root ?? ".", manifest, responsePath, review), OutputContext.Default.JsonObject);
    }

    private static void RequireEvaluation(bool valid, string detail)
    {
        if (!valid) throw new InvalidDataException(detail);
    }

    private static void Benchmark(ReadOnlySpan<string> args)
    {
        if (args.Contains("--help") || args.Contains("-h"))
        {
            Console.WriteLine("mehscan benchmark [ROOT] [--manifest PATH] [--include-optional] [--format text|json]");
            return;
        }
        string? root = null, manifest = null;
        string format = "text";
        bool optional = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--include-optional": optional = true; break;
                case "--manifest":
                    if (++i == args.Length) throw new ArgumentException("Expected --manifest PATH");
                    manifest = args[i];
                    break;
                case "--format":
                    if (++i == args.Length) throw new ArgumentException("Expected --format text|json");
                    format = args[i];
                    if (format is not ("json" or "text")) throw new ArgumentException("Benchmark format must be text or json");
                    break;
                default:
                    if (args[i].StartsWith('-') || root != null) throw new ArgumentException("Unexpected benchmark argument");
                    root = args[i];
                    break;
            }
        }
        var report = ScanBenchmark.Run(root ?? ".", manifest, optional);
        bool passed = (bool)report["passed"]!;
        if (format == "json") Write(report, OutputContext.Default.JsonObject);
        else
        {
            Console.WriteLine("benchmark manifest: v1");
            Console.WriteLine($"passed: {passed.ToString().ToLowerInvariant()}");
            foreach (var row in report["cases"]!.AsArray().Concat(report["optional_corpora"]!.AsArray()))
            {
                Console.WriteLine($"{row!["id"]}: {((bool)row["passed"]! ? "passed" : "failed")} ({row["elapsed_milliseconds"]} ms)");
                foreach (var error in row["mismatches"]!.AsArray()) Console.WriteLine($"  mismatch: {error}");
                if (row["truth"] is {} truth) Console.WriteLine($"  truth: {truth["true_positives"]} TP, {truth["false_negatives"]} FN, {truth["false_positives"]} FP, {truth["true_negatives"]} TN ({truth["cases"]} cases; baseline {((bool)truth["baseline_matched"]! ? "matched" : "changed")})");
            }
            Console.WriteLine($"known unsupported cases: {report["known_unsupported"]!.AsArray().Count}");
        }
        if (!passed) throw new InvalidDataException("benchmark expectations did not match");
    }
}
