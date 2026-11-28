using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal sealed class ScanProfile
{
    private readonly ConcurrentDictionary<string, long> elapsed = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, long> counts = new(StringComparer.Ordinal);
    private static readonly string[] ScanPhases = ("rule_loading discovery rule_compilation source_loading_and_secret_scan source_read rust_module_configuration " +
        "loading_secret_scan project_symbols node_project_context object_input_context csharp_model_context csharp_rpc_context java_project_context " +
        "go_project_context drogon_project_context native_invalidation_context native_copy_context python_project_context finalization " +
        "grammar_initialization catalog_loading pattern_compilation report_materialization report_serialization").Split(' ');
    private static readonly string[] FilePhases = ["parse_context", "declarative_rules", "symbol_rules", "summaries", "security_paths", "postprocessing"];
    internal readonly struct Interval(ScanProfile profile, string phase) : IDisposable
    {
        private readonly long start = Stopwatch.GetTimestamp();
        public void Dispose() => profile.Add(phase, Stopwatch.GetTimestamp() - start);
    }

    internal Interval Measure(string phase) => new(this, phase);
    private void Add(string phase, long ticks) => elapsed.AddOrUpdate(phase, ticks, (_, prior) => prior + ticks);
    internal void Count(string field, int n) => counts.AddOrUpdate(field, n, (_, prior) => prior + n);
    private bool hasParsedInputs;
    internal void SelectWorkers(int jobs, SourceFile[] files)
    {
        int inputs = files.Count(f => f.Language.HasValue);
        Workers = Math.Min(jobs, Math.Max(1, inputs));
        hasParsedInputs = inputs != 0;
    }
    private static readonly string[] NativePasses = ("allocation api_context arithmetic buffer cpp_ownership defined_copy domain_bounds drogon exception_cleanup " +
        "heap_lifetime invalidation libarchive libxml2 lifetime loaded_extent multiplication ownership region_bounds remaining_input " +
        "serialized_blob signedness state toctou vector_borrows").Split(' ');
    private int Workers { get; set; }

    internal JsonObject Result()
    {
        long Micros(string phase) => Stopwatch.GetElapsedTime(0, elapsed.GetValueOrDefault(phase)).Ticks / TimeSpan.TicksPerMicrosecond;
        var scan = new JsonObject { ["total_microseconds"] = Micros("scan") };
        foreach (string phase in ScanPhases) scan[phase + "_microseconds"] = Micros(phase);
        scan["worker_count"] = Workers;
        var analysis = new JsonObject { ["files"] = counts.GetValueOrDefault("files"), ["total_microseconds"] = Micros("analysis") };
        foreach (string phase in FilePhases) analysis[phase + "_microseconds"] = Micros(phase);
        var native = new JsonObject();
        if (hasParsedInputs)
            foreach (string name in NativePasses) native[name] = Micros(name);
        analysis["native_pass_microseconds"] = native;
        foreach (string kind in new[] { "considered", "skipped", "executed" })
        {
            string name = "declarative_patterns_" + kind;
            analysis[name] = counts.GetValueOrDefault(name);
        }
        scan["file_analysis"] = analysis;
        return scan;
    }

    internal static void Write(JsonObject result)
    {
        using var stderr = Console.OpenStandardError();
        using var writer = new Utf8JsonWriter(stderr);
        result.WriteTo(writer);
        writer.Flush();
        stderr.WriteByte((byte)'\n');
    }
}
