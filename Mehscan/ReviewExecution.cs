using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonObject ReviewExecution(string receiptPath, JsonObject package, JsonArray records, string run, string root)
    {
        receiptPath = Path.GetFullPath(receiptPath);
        ProjectReceipt.Outside(root, receiptPath);
        var input = Read(receiptPath);
        ContractFields(input, "schema_version", "package_id", "cases");
        Require(Text(input, "schema_version") == "1" && Text(input, "package_id") == Str(package["package_id"]), "Execution receipt belongs to different work");
        var policy = package["payload"]!["runtime"]!["orchestration"]!;
        var primary = package["payload"]!["runtime"]!["provider"]!;
        var requests = new Dictionary<string, BoundRequest>(StringComparer.Ordinal);
        foreach (var entry in Array(Read(Path.Combine(run, "manifest.json")), "bundles"))
        {
            string name = Text(entry, "filename");
            var request = BindRequest(Path.Combine(run, "requests", name), root);
            foreach (string id in request.Reviews.Keys) requests.TryAdd(id, request);
        }
        var sources = new Dictionary<string, (string Hash, JsonObject Response)>(StringComparer.Ordinal);
        var decisions = Objects(records).ToDictionary(r => Str(r["response"]!["review_id"])!, r => Str(r["response"]!["decision"])!);
        var cases = new JsonArray();
        foreach (var row in Array(input, "cases"))
        {
            ContractFields(row, "review_id", "assessments", "resolution", "quality_review", "revalidation", "blocker");
            string review = Text(row, "review_id");
            if (!decisions.Remove(review, out var decision) || !requests.TryGetValue(review, out var request)) throw new InvalidDataException("Execution case has no unique admitted review");
            var jobs = new HashSet<string>(StringComparer.Ordinal);
            JsonObject Assessment(JsonElement raw, string role, bool expertOnly)
            {
                ContractFields(raw, "job_id", "profile", "role", "provider", "decision", "response_sha256");
                string profile = Text(raw, "profile"), job = Text(raw, "job_id"), hash = Text(raw, "response_sha256"), verdict = Text(raw, "decision");
                var provider = ProviderContract(Typed(raw, "provider", JsonValueKind.Object));
                Require(profile is "expert" or "routine" && (!expertOnly || profile == "expert") && Text(raw, "role") == role &&
                    JsonNode.DeepEquals(provider, profile == "expert" ? policy["expert"] : primary) && IsDigest(job) && IsDigest(hash) && jobs.Add(job), "Execution assessment differs from bound provider policy");
                if (!sources.TryGetValue(job, out var source))
                {
                    string path = Path.Combine(Path.GetDirectoryName(receiptPath)!, "assessments", job + ".json");
                    ProjectReceipt.Outside(root, path);
                    using var file = File.OpenRead(path);
                    Require(file.Length <= 8 * 1024 * 1024, "Assessment exceeds 8 MiB");
                    byte[] bytes = new byte[file.Length];
                    file.ReadExactly(bytes);
                    using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 128 });
                    var response = FindingContract.ReadReview(doc.RootElement, "PathReviewBundleResponseSet");
                    CheckAnswers(request, response, root);
                    source = (Convert.ToHexStringLower(SHA256.HashData(bytes)), response);
                    sources.Add(job, source);
                }
                Require(source.Hash == hash && JsonNode.DeepEquals(source.Response["bundle_fingerprint"], request.Bundle["bundle_fingerprint"]) &&
                    Objects(source.Response["results"]).Any(r => Str(r["review_id"]) == review && Str(r["decision"]) == verdict), "Assessment differs from its source artifact");
                return new() { ["job_id"] = job, ["profile"] = profile, ["role"] = role, ["provider"] = provider, ["decision"] = verdict, ["response_sha256"] = hash };
            }
            var rawAssessments = Array(row, "assessments").ToArray();
            Require(rawAssessments.Length is >= 1 and <= 3, "Each case needs one to three assessments");
            string[] roles = ["investigator", "verification", "adjudication"];
            var assessments = rawAssessments.Select((a, i) => Assessment(a, roles[i], i == 2)).ToArray();
            Require(assessments.Length == 1 || !JsonNode.DeepEquals(assessments[0]["profile"], assessments[1]["profile"]), "Verification requires an independent profile");
            var item = new JsonObject { ["review_id"] = review, ["assessments"] = MapObjects(assessments) };
            string first = Str(assessments[0]["decision"])!, basis;
            string? second = assessments.Length >= 2 ? Str(assessments[1]["decision"]) : null;
            bool adjudicated = assessments.Length == 3, canAdjudicate = Flag(policy["quality"]?["adjudicate_disagreements"]);
            if (adjudicated)
            {
                Require(canAdjudicate, "Adjudication is disabled");
                var resolution = Typed(row, "resolution", JsonValueKind.Object);
                ContractFields(resolution, "disputed_claim", "reason");
                string claim = Text(resolution, "disputed_claim"), reason = Text(resolution, "reason");
                Require(!string.IsNullOrWhiteSpace(claim) && claim.EnumerateRunes().Count() <= 300 && !string.IsNullOrWhiteSpace(reason) &&
                    reason.EnumerateRunes().Count() <= 500, "Adjudication requires a bounded claim and reason");
                var response = sources[Str(assessments[2]["job_id"])!].Response;
                var trace = Objects(response["results"]).First(r => Str(r["review_id"]) == review)["investigation"];
                string normalized = string.Join(' ', reason.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
                Require(Objects(trace?["decisive_artifacts"]).Any() && Objects(trace?["reviewer_inferences"]).Any(i => Str(i["claim"]) == normalized), "Adjudication resolution lacks source support");
                item["resolution"] = new JsonObject { ["disputed_claim"] = claim, ["reason"] = reason };
                string verdict = Str(assessments[2]["decision"])!;
                basis = verdict == first || verdict == second ? verdict : "needs_review";
            }
            else
            {
                Require(!Present(row, "resolution", out _), "Resolution requires adjudication");
                basis = second == null || second == first ? first : first != "needs_review" && second != "needs_review" ? "needs_review" :
                    Str(assessments.First(a => Str(a["profile"]) == "expert")["decision"])!;
            }
            string? CheckQa(JsonElement parent, JsonObject target, string basisVerdict)
            {
                bool enabled = Flag(policy["quality"]?["final_qa"]);
                if (!Present(parent, "quality_review", out var raw))
                {
                    Require(!enabled || basisVerdict == "needs_review", "Quality policy requires final QA");
                    return null;
                }
                var qa = Assessment(raw, "final_qa", true);
                string verdict = Str(qa["decision"])!;
                Require(enabled && (verdict == "needs_review" || verdict == basisVerdict), "Invalid final QA verdict");
                target["quality_review"] = qa;
                return verdict;
            }
            string? finalQa = CheckQa(row, item, basis);
            bool blocked = Present(row, "blocker", out var blocker);
            if (Present(row, "revalidation", out var fresh))
            {
                ContractFields(fresh, "reason", "assessments", "quality_review");
                string reason = Text(fresh, "reason");
                bool proposed = adjudicated && basis == "needs_review" && Str(assessments[2]["decision"]) != "needs_review";
                bool reopened = basis != "needs_review" && finalQa == "needs_review";
                Require(!blocked && canAdjudicate && (reason == "new_source_verdict" && proposed || reason == "quality_reopening" && reopened), "Revalidation requires a new proposal or QA reopening");
                var pair = Array(fresh, "assessments").Select(a => Assessment(a, "verification", false)).ToArray();
                Require(pair.Length == 2 && !JsonNode.DeepEquals(pair[0]["profile"], pair[1]["profile"]), "Revalidation requires two independent assessments");
                var revalidation = new JsonObject { ["reason"] = reason, ["assessments"] = MapObjects(pair) };
                string? confirmed = Str(pair[0]["decision"]);
                basis = confirmed == Str(pair[1]["decision"]) && confirmed == (proposed ? Str(assessments[2]["decision"]) : basis) ? confirmed! : "needs_review";
                finalQa = CheckQa(fresh, revalidation, basis);
                item["revalidation"] = revalidation;
            }
            if (blocked)
            {
                string? value = blocker.ValueKind == JsonValueKind.String ? blocker.GetString() : null;
                Require(value is "external_required" or "human_required" or "budget_exhausted" && decision == "needs_review", "Blocked work must remain pending");
                item["blocker"] = value;
            }
            uint sample = BinaryPrimitives.ReadUInt32BigEndian(SHA256.HashData(Encoding.UTF8.GetBytes(Str(policy["audit_seed"]) + ":" + review))) % 100;
            Require((decision != "issue" || assessments.Length >= 2) && (decision == "needs_review" || decision == basis && (finalQa == null || finalQa == decision)) &&
                (decision != "not_issue" || sample >= Num(policy["audit_percent"]) || assessments.Length >= 2), "Decision lacks independent confirmation required by its policy");
            cases.Add((JsonNode)item);
        }
        Require(decisions.Count == 0, "Execution receipt omits admitted decisions");
        return new() { ["schema_version"] = "1", ["package_id"] = Copy(package["package_id"]), ["cases"] = cases };

        static bool IsDigest(string s) => s.Length == 64 && s.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');
        static bool Present(JsonElement obj, string name, out JsonElement member) => obj.TryGetProperty(name, out member) && member.ValueKind != JsonValueKind.Null;
    }
}
