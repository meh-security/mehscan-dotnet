using System.Text;
using System.Text.Json.Nodes;

namespace Mehscan.Reporting;

internal static partial class ClosedReport
{
    internal static string Markdown(JsonObject report)
    {
        var text = new StringBuilder("# Mehscan security report\n\n");
        var scan = report["scan"]!;
        var triage = report["triage"]!;
        var summary = report["summary"]!;
        var work = triage["work"]!;
        var model = report["modeled_review"];
        var modeledChecks = model == null ? [] : Items(model, "checks").ToArray();
        var pendingModel = modeledChecks.Where(ModelCheckPending).ToArray();
        var sourceChecks = IndependentSourceChecks(report).ToArray();
        var pendingSource = sourceChecks.Where(SourceCheckPending).ToArray();
        bool verified = Completion(report, sourceChecks).VerificationComplete;
        void Line(string value = "") => text.Append(value).Append('\n');

        Line($"- Scanner: {Escape(S(report["tool"]!, "name"))} {Escape(S(report["tool"]!, "version"))}");
        Line($"- Scan root: {Code(S(scan, "root"))}");
        Line($"- Review fingerprint: {Code(S(scan, "job_fingerprint"))}");
        if (triage["reviewer"] is {} reviewer) Line($"- Reviewer: {Code(reviewer.GetValue<string>())}");
        Line("\n## Summary\n");
        Line(verified
            ? "Verification work is complete for the recorded scope.\n"
            : "Verification work remains open. See **Review next** and the work counts below.\n");
        Line("| Outcome | Count | Meaning |\n| --- | ---: | --- |");
        Line($"| Confirmed finding instances | {summary["findings"]} | Supported by the supplied evidence; not a unique-vulnerability total |");
        Line($"| Review required | {summary["review_required"]} | A named missing fact can change the verdict |");
        Line($"| Not issues | {summary["dismissed"]} | Supplied evidence did not establish the reviewed weakness |");
        Line($"| Decisions reviewed | {summary["reviewed"]} | {summary["issue_decisions"]} issue, {summary["needs_review_decisions"]} needs review, {summary["not_issue_decisions"]} not issue |");
        if (model?["summary"] is {} modeled)
            Line($"| Modeled checks | {modeledChecks.Length} | {modeled["violated"]} violated, {modeled["satisfied"]} satisfied, {modeled["excluded"]} excluded, {pendingModel.Length} pending |");
        if (sourceChecks.Length > 0)
            Line($"| Named source checks | {sourceChecks.Length} | {sourceChecks.Count(c => S(c, "status") == "violated")} violated, {pendingSource.Length} pending |");
        int Count(string key) => work[key]!.AsArray().Count;
        if (N(work, "scheduled_review_count") != 0 || Count("missing_review_ids") != 0 || Count("invalid_review_ids") != 0)
            Line($"| Review work | {work["completed_review_count"]}/{work["scheduled_review_count"]} scheduled completed; {work["admitted_review_count"]} admitted | {work["accepted_investigation_count"]} accepted investigation traces; {Count("deferred_review_ids")} deferred, {Count("blocked_review_ids")} blocked, {Count("truncated_review_ids")} truncated, {Count("missing_review_ids")} missing, {Count("invalid_review_ids")} invalid |");

        if (triage["family_measurements"] != null)
        {
            Line("\n## Investigation measurements\n");
            Line("| Family | Scheduled | Completed | Resolved | Issue / Not issue / Needs review | Queries (empty / failed / truncated) | Returned bytes | Leads |");
            Line("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
            foreach (var m in Items(triage, "family_measurements"))
                Line($"| {Label(m, "capability")} | {m["scheduled_review_count"]} | {m["completed_review_count"]} | {m["resolved_review_count"]} | {m["issue_count"]} / {m["not_issue_count"]} / {m["needs_review_count"]} | {m["lookup_count"]} ({m["empty_lookup_count"]} / {m["failed_lookup_count"]} / {m["truncated_lookup_count"]}) | {m["returned_artifact_bytes"]} | {m["reviewer_origin_lead_count"]} |");
        }

        Line("\n## Scope and limitations\n\nStatic source conclusions do not establish deployed activation or external exploitation. Any isolated execution checks apply only to the controls identified in the scope label. Ignored and unsupported material is outside coverage. Severity defaults are not a validated impact ranking.\n");
        if (scan["coverage"] is {} coverage)
            Line($"Files: {coverage["discovered"]} discovered, {coverage["scanned"]} scanned, {coverage["ignored"]} ignored, {coverage["parse_failed"]} parse-failed, {coverage["unsupported"]} unsupported. Parse-failed files may retain partial evidence outside invalid syntax.\n");
        else Line("Coverage totals were not recorded in this legacy review run.\n");
        foreach (string scope in Strings(scan, "scope")) Line("- " + Escape(scope));

        Line("\n## Review next\n");
        var outstanding = Items(report, "review_required").ToArray();
        bool modelOpen = model != null && S(model, "state") != "finished";
        if (outstanding.Length == 0 && pendingModel.Length == 0 && pendingSource.Length == 0 && !modelOpen)
            Line(verified
                ? model == null && sourceChecks.Length == 0 ? "No findings require additional review." : "No checks require additional review."
                : "Check the outstanding work counts and scope above.");
        if (modelOpen) Line($"Complete the modeled review checkpoint ({Label(model!, "state")}).");
        if (outstanding.Length > 0)
        {
            Line("Resolve these evidence gaps first. Each check names the fact needed to reach a decisive verdict.\n");
            for (int i = 0; i < outstanding.Length; i++) Finding(text, i + 1, [outstanding[i]], true);
        }
        foreach (var check in pendingModel.Concat(pendingSource))
        {
            var fact = (string?)check["missing_fact"] ?? (string?)check["next_deciding_fact"];
            Line($"- **{Label(check, "status")}** {Description(S(check, "question"))} ({Code(S(check, "id"))})" +
                (fact == null ? "" : " — " + Description(fact)));
        }
        if (model != null)
        {
            Line($"\n## Modeled review\n\n{Code(S(model, "model_id"))} revision {Code(S(model, "revision"))}. Checkpoint {Label(model, "state")}.");
            if (model["deployment"] is {} deployment) Line($"\nDeployment {Code(deployment.GetValue<string>())}.");
            Line("\n" + Description(S(model, "scope")));
            foreach (string limit in Strings(model, "coverage_limits")) Line("- " + Description(limit));
            if (model["stop_reason"] is {} stop) Line("\n" + Description(stop.GetValue<string>()));
            foreach (var check in modeledChecks)
            {
                Line($"\n- **{Label(check, "status")}** {Description(S(check, "question"))} ({Code(S(check, "id"))})");
                if (check["answer"] is {} answer) Line("  - " + Description(answer.GetValue<string>()));
                foreach (var cite in Items(check, "evidence"))
                    Line($"  - {Code($"{cite["path"]}:{cite["first_line"]}-{cite["last_line"]}")} ({Label(cite, "artifact")})" +
                        ((bool?)cite["withdrawn"] == true ? " — withdrawn" : ""));
            }
        }
        SourceCases(text, report, modeledChecks.Select(CheckIdentity).ToHashSet());
        Line("\n## Confirmed issues\n");
        if (report["findings"]!.AsArray().Count == 0)
            Line(model == null && sourceChecks.Length == 0 ? "No confirmed issues were reported." : "No confirmed native findings were recorded.");
        int index = 0;
        foreach (var group in Items(report, "findings").GroupBy(f =>
            (S(f, "title"), S(f, "category"), (string?)f["remediation"]?["text"])))
            Finding(text, ++index, group.ToArray(), false);

        Line("\n## Not issues\n");
        if (N(summary, "dismissed") == 0) Line("No candidates were dismissed as not issues.");
        else if (report["dismissed"] == null)
            Line($"{summary["dismissed"]} candidates were dismissed. Re-run with `--include-dismissed true` to include their summaries.");
        else foreach (var row in Items(report, "dismissed"))
        {
            string at = row["primary_location"] is {} loc ? " at " + At(loc) : "";
            Line($"- {Code(S(row, "review_id"))}{at} ({Label(row, "confidence")} confidence): {Description(S(row, "description"))}");
        }
        if (report["reviewer_origin_leads"] != null)
        {
            Line("\n## Reviewer-origin leads\n\nThese source-supported questions were discovered during review. They are not validated findings or deterministic scanner coverage.\n");
            foreach (var lead in Items(report, "reviewer_origin_leads"))
                Line($"- {Description(S(lead, "question"))} at {At(lead["location"]!)} (from {Code(S(lead, "origin_review_id"))}): {Description(S(lead, "security_relevance"))} Evidence: {string.Join(", ", Strings(lead, "artifact_ids").Select(Code))}");
        }
        if (report["quality_warnings"] != null)
        {
            Line("\n## Quality warnings\n");
            foreach (string warning in Strings(report, "quality_warnings"))
                Line("- " + Escape(warning.StartsWith("review_kind_correlation:", StringComparison.Ordinal)
                    ? warning + "; this correlation applies only to this report's reviewed selection and does not establish a model-wide error" : warning));
        }
        return text.ToString();
    }

    private static void Finding(StringBuilder text, int index, JsonNode[] findings, bool open)
    {
        var first = findings[0];
        bool grouped = findings.Length > 1;
        void Line(string value = "") => text.Append(value).Append('\n');
        var cwes = Strings(first, "cwes");
        if (grouped) cwes = findings.SelectMany(f => Strings(f, "cwes")).Distinct().Order(ChangedSnapshot.PathOrder);
        Line($"### {index}. {Escape(S(first, "title"))}" + (grouped ? $" ({findings.Length} instances)\n" : "\n"));
        if (!grouped) Line("- Location: " + At(first["primary_location"]!));
        Line("- Category: " + Label(first, "category"));
        Line("- CWE: " + string.Join(", ", cwes.Select(Escape).DefaultIfEmpty("unspecified")));
        if (grouped && first["remediation"] is {} common) Line("\nRemediation: " + Escape(S(common, "text")));

        for (int i = 0; i < findings.Length; i++)
        {
            var row = findings[i];
            if (grouped) Line($"\n#### Instance {i + 1}\n\n- Location: {At(row["primary_location"]!)}");
            Line($"- Severity: {Label(row["severity"]!, "level")} ({Label(row["severity"]!, "source")})");
            Line($"- Confidence: {Label(row, "confidence")}\n\n{Description(S(row, "description"))}");
            foreach (string policy in Strings(row, "related_feature_policies"))
                Line($"\n- Related feature policy: {Escape(policy)} (association only; runtime gating is not established)");
            if (row["context"]?["availability"] is {} availability && S(availability, "state") != "always")
                Line("\n- Source availability: " + Label(availability, "state") + (availability["condition"] is {} condition ? " — " + Escape(condition.GetValue<string>()) : ""));
            foreach (var flow in Flows(row))
            {
                var endpoints = Items(flow, "steps").Where(s => S(s, "kind") is "source" or "sink").Select(s => At(s["location"]!)).ToArray();
                if (endpoints.Length > 1) Line("\nFlow: " + string.Join(" → ", endpoints));
            }
            if (row["related_locations"] != null)
            {
                Line(row["flow"] != null ? "\nRelated evidence locations:\n" : "\nRelated evidence locations (inventory/context; no native flow asserted):\n");
                foreach (var related in Items(row, "related_locations")) Line($"- {Label(related, "role")}: {At(related["location"]!)}");
            }
            var ids = Strings(row["provenance"]!, "review_ids").Select(Code).ToArray();
            if (ids.Length != 0) Line("\n- Review IDs: " + string.Join(", ", ids));
        }
        if (open)
        {
            Line("\nRequired checks:\n");
            foreach (string check in Strings(first, "checks")) Line("- " + Escape(check));
        }
        else if (!grouped && first["remediation"] is {} remediation) Line("\nRemediation: " + Escape(S(remediation, "text")));
        Line();
    }

    private static void SourceCases(StringBuilder text, JsonObject report, HashSet<(string Id, string Question)> modeled)
    {
        if (report["source_review_cases"] == null) return;
        void Line(string value = "") => text.Append(value).Append('\n');
        bool heading = false;
        foreach (var row in Items(report, "source_review_cases"))
        {
            var checks = Items(row, "checks").Where(c => !modeled.Contains(CheckIdentity(c))).ToArray();
            if (checks.Length == 0) continue;
            if (!heading)
            {
                Line("\n## Named source checks\n\nRecorded at source handoff, before native audit.");
                heading = true;
            }
            Line($"\n### {Code(S(row, "id"))} in {Code(S(row, "owner_path"))} ({Escape(S(row, "status"))})\n\n{Escape(S(row, "actor"))} — {Escape(S(row, "conditions"))}");
            var mentioned = new HashSet<string>(StringComparer.Ordinal);
            foreach (var check in checks)
            {
                text.Append($"\n- **{Label(check, "status")}** {Description(S(check, "question"))} ({Code(S(check, "id"))})");
                if (check["summary"] is {} summary) text.Append(" — ").Append(Description(summary.GetValue<string>()));
                foreach (var cite in Items(check, "evidence")) text.Append(' ').Append(Code($"{cite["path"]}:{cite["start_line"]}-{cite["end_line"]}"));
                Line();
                if (check["next_deciding_fact"] is {} fact)
                {
                    mentioned.Add(fact.GetValue<string>());
                    Line("  - Fact requested at handoff: " + Description(fact.GetValue<string>()));
                }
                foreach (string condition in Strings(check, "conditions")) Line("  - Applies when " + Description(condition));
                foreach (string limit in Strings(check, "limitations")) Line("  - Limitation: " + Description(limit));
            }
            foreach (string fact in Strings(row, "next_deciding_facts").Where(f => !mentioned.Contains(f))) Line("\nFact requested at handoff: " + Description(fact));
        }
    }

    private static string At(JsonNode loc) => Code($"{loc["path"]}:{loc["start"]!["line"]}:{loc["start"]!["column"]}");
    private static string Label(JsonNode node, string key) => S(node, key).Replace('_', ' ');
    private static string Escape(string s) => s.Replace("\\", "\\\\").Replace('\r', ' ').Replace('\n', ' ').Replace("*", "\\*")
        .Replace("_", "\\_").Replace("[", "\\[").Replace("]", "\\]").Replace("<", "&lt;").Replace(">", "&gt;");

    private static string Code(string s)
    {
        s = s.Replace("\r\n", " ").Replace('\r', ' ').Replace('\n', ' ');
        int run = 0, longest = 0;
        foreach (char c in s)
        {
            run = c == '`' ? run + 1 : 0;
            longest = Math.Max(longest, run);
        }
        string fence = new('`', longest + 1);
        bool pad = s.StartsWith('`') || s.EndsWith('`') || s.StartsWith(' ') && s.EndsWith(' ') && s.AsSpan().ContainsAnyExcept(' ');
        return pad ? fence + " " + s + " " + fence : fence + s + fence;
    }

    private static int TickRun(ReadOnlySpan<char> s)
    {
        int end = s.IndexOfAnyExcept('`');
        return end < 0 ? s.Length : end;
    }

    private static string Description(string value)
    {
        var result = new StringBuilder();
        int cursor = 0;
        int start;
        while ((start = value.IndexOf('`', cursor)) >= 0)
        {
            int content = start + TickRun(value.AsSpan(start));
            int end = content;
            while ((end = value.IndexOf('`', end)) >= 0)
            {
                int length = TickRun(value.AsSpan(end));
                if (length == content - start) break;
                end += length;
            }
            if (end < 0) break;
            result.Append(Escape(value[cursor..start]).Replace("`", "\\`"));
            string code = value[content..end].Replace("\r\n", " ").Replace('\n', ' ').Replace('\r', ' ');
            if (code.StartsWith(' ') && code.EndsWith(' ') && code.AsSpan().ContainsAnyExcept(' ')) code = code[1..^1];
            result.Append(Code(code));
            cursor = end + content - start;
        }
        return result.Append(Escape(value[cursor..]).Replace("`", "\\`")).ToString();
    }
}
