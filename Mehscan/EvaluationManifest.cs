using YamlDotNet.RepresentationModel;

namespace Mehscan;

internal static partial class Evaluation
{
    private static readonly string[] Modes = ["ai_only", "evidence_assisted", "candidate_assisted"];
    private sealed record Region(ulong Start, ulong End, string? Cwe = null, string? Disposition = null)
    {
        public bool Contains(ulong line) => line >= Start && line <= End;
        public bool Overlaps(Region other) => Start <= other.End && other.Start <= End;
    }
    private sealed record Case(string Id, string Root, string File, string Language)
    {
        public List<Region> Expected = [], Ignored = [], Safe = [];
    }

    private static List<Case> ReadCases(YamlNode manifest)
    {
        var cases = new List<Case>();
        foreach (var row in manifest.Seq("cases", true))
        {
            var c = new Case(Nonempty(row, "id"), Nonempty(row, "root"), Nonempty(row, "file"), Choice(row.Text("language"), Languages));
            HashSet<string> ids = [];
            foreach (var r in row.Seq("expected_findings", true))
            {
                Require(ids.Add(Nonempty(r, "id")), $"Duplicate expectation in {c.Id}");
                c.Expected.Add(new(r.Count("start_line"), r.Count("end_line"), Nonempty(r, "cwe"),
                    r.Has("disposition") ? Choice(r.Text("disposition"), "confirmed", "needs_verification") : "confirmed"));
            }
            foreach (string key in new[] { "ignored_regions", "safe_regions" })
                foreach (var r in row.Seq(key, true))
                {
                    Nonempty(r, "reason");
                    bool safe = key == "safe_regions";
                    (safe ? c.Safe : c.Ignored).Add(new(r.Count("start_line"), r.Count("end_line"), safe ? Nonempty(r, "cwe") : null));
                }
            cases.Add(c);
        }
        var families = new HashSet<string>();
        foreach (var row in manifest.Seq("families", true))
        {
            string id = Nonempty(row, "id"), dir = Nonempty(row, "root"), cwe = Nonempty(row, "cwe");
            Require(families.Add(id), $"Duplicate family {id}");
            Nonempty(row, "protected_reason");
            string disposition = Choice(row.Text("protected_disposition"), "safe", "vulnerable", "excluded");
            var variants = row.Map("variants");
            (string Language, string Suffix)[] required = [("csharp","cs"), ("java","java"), ("javascript","js"), ("typescript","ts"), ("tsx","tsx"), ("python","py"), ("go","go")];
            Require(variants.Children.Count == required.Length, $"Family {id} must cover all seven languages");
            foreach (var (language, suffix) in required)
            {
                var v = variants.Map(language);
                var c = new Case($"{id}-positive-{suffix}", dir, Nonempty(v, "positive_file"), language);
                void Expected(ulong line) => c.Expected.Add(new(line, line, cwe, "confirmed"));
                Expected(v.Count("direct_line")); Expected(v.Count("propagated_line"));
                if (OptionalText(v, "protected_line") != null)
                {
                    ulong line = v.Count("protected_line");
                    if (disposition == "vulnerable") Expected(line);
                    else (disposition == "safe" ? c.Safe : c.Ignored).Add(new(line, line, cwe));
                }
                foreach (string value in v.Strings("additional_vulnerable_lines", true))
                {
                    Require(ulong.TryParse(value, System.Globalization.NumberStyles.None, null, out ulong line), "Invalid additional vulnerable line");
                    Expected(line);
                }
                cases.Add(c);
                cases.Add(new($"{id}-negative-{suffix}", OptionalText(row, "negative_root") is null ? dir : Nonempty(row, "negative_root"), Nonempty(v, "negative_file"), language));
            }
        }
        Require(cases.Count > 0 && cases.DistinctBy(c => c.Id).Count() == cases.Count, "Expected one or more distinct evaluation cases");
        return cases;
    }

    private static string? OptionalText(YamlNode node, string key) => !node.Has(key) || YamlNull(((YamlMappingNode)node).Children[key]) ? null : node.Text(key);
    private static bool YamlNull(YamlNode node) => node is YamlScalarNode { Style: YamlDotNet.Core.ScalarStyle.Plain, Value: null or "" or "null" or "~" or "Null" or "NULL" };
}
