using System.Diagnostics;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed class ReviewBuildProfile
    {
        private readonly Stopwatch timer = Stopwatch.StartNew();
        private long last;
        private readonly Dictionary<string, long> ticks = [];
        internal long ElapsedMilliseconds => timer.ElapsedMilliseconds;
        internal int Observations;

        internal void Finish(string phase)
        {
            long now = timer.Elapsed.Ticks;
            ticks[phase] = ticks.GetValueOrDefault(phase) + now - last;
            last = now;
        }

        internal JsonObject Result(long jobs, long bundles)
        {
            var phases = new JsonObject();
            foreach (string phase in new[] { "inventory_validation", "scan", "source_load", "context_admission", "path_reviews", "observation_index",
                "observation_pre_origin", "observation_origin", "observation_post_origin", "finalization" })
                phases[phase + "_milliseconds"] = ticks.GetValueOrDefault(phase) / TimeSpan.TicksPerMillisecond;
            long observationTicks = ticks.GetValueOrDefault("observation_pre_origin") + ticks.GetValueOrDefault("observation_origin") + ticks.GetValueOrDefault("observation_post_origin");
            phases["observation_reviews_milliseconds"] = observationTicks / TimeSpan.TicksPerMillisecond;
            phases["observation_review_count"] = Observations;
            long total = ElapsedMilliseconds;
            return new() { ["review_jobs_milliseconds"] = jobs, ["review_job_phases"] = phases, ["bundle_build_milliseconds"] = bundles,
                ["write_milliseconds"] = total - jobs - bundles, ["total_milliseconds"] = total };
        }
    }
}
