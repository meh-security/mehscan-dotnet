using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class CsharpReviewNames
    {
        private readonly ReviewJobInputs input;
        private readonly Dictionary<string, FileIndex> configurationFiles = [];

        private static bool IsConfig(string path)
        {
            string name = Path.GetFileName(path).ToLowerInvariant();
            return name == ".env" || name.StartsWith(".env.", StringComparison.Ordinal) || name.Contains("config") ||
                Path.GetExtension(name) is ".properties" or ".yml" or ".yaml" or ".toml" or ".ini" or ".conf";
        }

        private bool ConfigurationContext(List<JsonObject> facts, int secondStart, int limit)
        {
            var keys = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var (index, fact) in facts.Index())
            {
                if (index < secondStart && Str(fact["role"]) is not ("helper_definition_context" or "feature_gate_policy_context")) continue;
                string text = Str(fact["excerpt"])!;
                foreach (string key in QuotedValues(text))
                {
                    if (key.Length > 120 || !key.Contains('.') || SensitiveNames.Any(key.ToLowerInvariant().Contains)) continue;
                    if (key.Split('.').All(s => s.Any(char.IsAsciiLetter) && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-'))) keys.Add(key);
                }
            }
            if (keys.Count == 0 || limit <= 0) return false;
            int count = 0;
            foreach (var candidate in input.Files.Values.Where(Repository.IsReviewText).OrderBy(f => f.Relative, ChangedSnapshot.PathOrder))
            {
                if (IsReviewMaterial(candidate.Relative) || Repository.IsNonproduction(candidate.Relative) || candidate.Language == null && !IsConfig(candidate.Relative)) continue;
                if (!files.TryGetValue(candidate.Relative, out var file) && !configurationFiles.TryGetValue(candidate.Relative, out file))
                {
                    SourceText source;
                    try { source = new(candidate); }
                    catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException) { continue; }
                    string text = Encoding.UTF8.GetString(source.Bytes);
                    configurationFiles.Add(candidate.Relative, file = new(candidate.Relative, source, text, SourceLines(text)));
                }
                bool configDir = file.Path.Split('/').SkipLast(1).Any(s => s.Equals("config", StringComparison.OrdinalIgnoreCase) || s.Equals("configuration", StringComparison.OrdinalIgnoreCase));
                for (int i = 0; i < file.Lines.Length; i++)
                {
                    string line = file.Lines[i];
                    string? key = keys.FirstOrDefault(key => line.Contains(key, StringComparison.Ordinal) ||
                        configDir && line.TrimStart().StartsWith(key[(key.LastIndexOf('.') + 1)..] + ":", StringComparison.Ordinal));
                    if (key == null) continue;
                    if (count == limit) return true;
                    var match = file.Source.Slice(i + 1, i + 1, out _);
                    var location = JsonSerializer.SerializeToNode(match.Location, OutputContext.Default.Location)!;
                    string excerpt = file.Source.Preview(match.Location.Start.ByteOffset, match.Location.Start.ByteOffset + Encoding.UTF8.GetByteCount(line));
                    facts.Add(NeighborhoodFact("configuration_binding_context", key, location, excerpt, "textual", "bounded repository configuration binding; deployed value remains unproved 1"));
                    count++;
                }
            }
            return false;
        }

        internal bool PrivilegeAssignment(List<JsonObject> facts, JsonNode sink)
        {
            if (Str(sink["enclosing_symbol"]) is not { } symbol || !files.TryGetValue(EvidencePath(sink), out var file)) return false;
            int sinkLine = Math.Min(checked((int)Num(sink["location"]!["start"]!["line"])!.Value), file.Lines.Length);
            int method = -1, owner = -1;
            for (int i = sinkLine - 1; i >= 0 && (method < 0 || owner < 0); i--)
            {
                string line = file.Lines[i].TrimStart();
                if (method < 0 && Declaration(line) == symbol && Modifiers.Any(m => line.StartsWith(m, StringComparison.Ordinal)) && line.Contains('(')) method = i;
                if (owner < 0 && (line.StartsWith("class ", StringComparison.Ordinal) || line.Contains(" class ", StringComparison.Ordinal))) owner = i;
            }
            void Add(string role, string engine, SourceMatch slice, string? id = null) =>
                facts.Add(NeighborhoodFact(role, symbol, JsonSerializer.SerializeToNode(slice.Location, OutputContext.Default.Location)!, slice.Text, "textual", engine, id));
            if (method >= 0)
            {
                int start = method;
                while (start > 0 && method - start < 4 && file.Lines[start - 1].TrimStart().StartsWith('[')) start--;
                Add("privilege_assignment_operation_context", "exact C# identity role-assignment endpoint, bounded policy context 1",
                    file.Source.Slice(start + 1, DefinitionEnd(file.Lines, method, 96) + 1, out _), Str(sink["id"]));
            }
            if (owner >= 0)
                Add("caller_authorization_context", "exact controller authorization metadata around privilege assignment 1", file.Source.Slice(Math.Max(1, owner - 3), owner + 1, out _));
            string name = Path.GetFileNameWithoutExtension(file.Path);
            if (!name.EndsWith("Controller", StringComparison.Ordinal)) return false;
            int segment = file.Path.IndexOf("/Controllers/", StringComparison.Ordinal);
            string prefix = segment >= 0 ? file.Path[..(segment + 1)] : "";
            if (!input.Files.TryGetValue($"{prefix}Views/{name[..^10]}/{symbol}.cshtml", out var view)) return false;
            SourceText source;
            try { source = new(view); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { return false; }
            string content = Encoding.UTF8.GetString(source.Bytes);
            if (!content.Contains("<form") && !content.Contains("asp-action") && !content.Contains("Html.BeginForm")) return false;
            var match = source.Slice(1, 72, out var cut);
            Add("privilege_assignment_ui_context", "exact matching role-assignment UI trust-boundary context 1", match);
            return cut;
        }
    }
}
