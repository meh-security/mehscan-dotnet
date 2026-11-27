using AstGrep;
using System.Globalization;
using System.Text;

namespace Mehscan;

internal sealed record EvidenceCoverage(string Path, string Language, string Status, int EvidenceCount, string? Detail);
internal sealed record EvidenceReport(string SchemaVersion, string Root, string[] ImplementedRules, EvidenceCoverage[] Coverage,
    CallEvidence[] Evidence, ImpactScope? ImpactScope);
internal sealed record Callee(SourceMatch Observed, string Resolution, string? Canonical);
internal sealed record EvidenceProvenance(string Resolution, string Engine, int RuleVersion);
internal sealed record CallEvidence(string Id, string RuleId, string Kind, string Capability, string Confidence, string[] CweCandidates,
    Location Location, string? EnclosingSymbol, Callee Callee, Dictionary<string, SourceMatch> Captures, Availability Availability,
    Reachability Reachability, Dictionary<string, LiteralFact> Literals, EvidenceProvenance Provenance, string[] Tags, string[]? RelatedEvidence = null);

internal static class NativeEvidence
{
    public static readonly string[] RuleIds = [
        "c-native-buffer-write", "cpp-native-buffer-write", "c-native-external-input", "cpp-native-external-input",
        "c-format-string-output", "cpp-format-string-output", LocalBufferCapacity.CapacityRule, LocalBufferCapacity.TerminationRule
    ];
    public static bool SupportsCatalog(string name) => name.Replace('\\', '/') is
        "rules/cwe-120/native-buffer-write.yml" or "rules/cwe-134/format-string.yml" or "rules/cwe-20/native-external-input.yml";
    public static bool SupportsRule(string id) => Array.IndexOf(RuleIds, id) >= 0;

    public static void Collect(SourceFile file, SourceText source, SyntaxTree tree, IEnumerable<Scanner.Hit> hits, ChangedRange[]? lines, List<CallEvidence> output)
    {
        NativeCallIndex? index = null;
        ConditionalAvailability? conditional = null;
        LocalBufferCapacity? buffers = null;
        NativeLiterals? literals = null;
        NativeReachability? flow = null;
        foreach (var hit in hits)
        {
            index ??= new(tree);
            int function = index.Field(hit.Node, "function");
            if (function < 0) continue;
            var rule = hit.Rule.Definition;
            string? canonical = null;
            if (rule.Capability == "buffer_write")
            {
                canonical = index.CallName(hit.Node, function);
                string name = canonical ?? Encoding.UTF8.GetString(tree.Text(function)).Trim();
                int arity = NativeCallIndex.Arity(name);
                if (arity == 0 || arity != index.ArgumentCount(hit.Node)) continue;
            }
            literals ??= new(tree, index);
            flow ??= new(tree, index, literals);
            var captures = new Dictionary<string, SourceMatch>(StringComparer.Ordinal);
            var facts = new Dictionary<string, LiteralFact>(StringComparer.Ordinal);
            foreach (var (role, variable) in hit.Rule.Captures)
            {
                if (hit.Matcher.CaptureFirstNode(variable) is not int operand) continue;
                var span = tree[operand];
                captures.Add(role, source.Match(span.Start, span.End, false));
                facts.Add(role, literals.Evaluate(operand));
            }
            conditional ??= new(source.Bytes);
            var node = tree[hit.Node];
            var fn = tree[function];
            var callee = new Callee(source.Match(fn.Start, fn.End, false), canonical == null ? "spelling_only" : "file_local", canonical);
            var call = new CallEvidence(Id(file.Relative, rule.Id, node.Start, node.End), rule.Id, rule.Kind, rule.Capability,
                rule.Confidence, rule.Cwe, hit.Location, index.EnclosingSymbol(hit.Node), callee, captures,
                conditional.At(node.Start, node.End), flow.At(hit.Node), facts, new("ast", "mehscan AstGrep (.NET)", rule.Version), rule.Tags);
            if (canonical is "memcpy" or "memmove" or "strncpy" or "strncat" && call.Availability.State != "excluded" &&
                captures.TryGetValue("destination", out var destination) && NativeCallIndex.Identifier(destination.Text))
            {
                buffers ??= new(tree, index, conditional, source);
                buffers.Append(hit.Node, call, canonical, output);
            }
            else output.Add(call);
        }
        if (lines == null) return;
        // A changed terminator keeps its originating call, even when that call is outside the hunk.
        var keep = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in output)
        {
            if (!Scanner.Overlaps(lines, item.Location)) continue;
            keep.Add(item.Id);
            if (item.RelatedEvidence != null) keep.UnionWith(item.RelatedEvidence);
        }
        output.RemoveAll(item => !keep.Contains(item.Id));
    }

    private static string Id(string path, string rule, int start, int end)
    {
        var key = string.Create(CultureInfo.InvariantCulture, $"{path}\0{rule}\0{start}\0{end}");
        ulong hash = 0xcbf29ce484222325;
        foreach (byte b in Encoding.UTF8.GetBytes(key)) hash = unchecked((hash ^ b) * 0x100000001b3);
        return $"ev-{hash:x16}";
    }
}
