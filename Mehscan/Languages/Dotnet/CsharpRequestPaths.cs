namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private readonly List<(int Target, DotnetEvidence Sink)> requestTargets = [];
    private sealed record LocalWrite(int Node, string Name, int Value, bool Conditional);

    public void LinkRequestValues()
    {
        if (requestValues.Count != 0 && requestTargets.Count != 0)
        {
            var byScope = requestValues.OrderBy(v => tree[v.Node].Start).ThenBy(v => v.Item.RuleId, StringComparer.Ordinal)
                .ToLookup(v => FlowScope(v.Node));
            var assignments = new Dictionary<int, List<LocalWrite>>();
            foreach (var (target, sink) in requestTargets)
            {
                int scope = FlowScope(target);
                bool ldap = sink.Capability == "ldap_query";
                var pathProtections = sink.Capability == "redirect" ? RedirectProtections(target) : PathProtections(target, sink);
                foreach (var (node, input) in byScope[scope])
                {
                    var archive = input.Capability == "archive_entry_path" &&
                        RuleCatalog.ArchiveWrite.Value is { Strategy: "bounded_local_value" } relationship &&
                        relationship.Sink == sink.Capability && relationship.Sources.Contains(input.Capability, StringComparer.Ordinal)
                        ? relationship : null;
                    string? archiveRole = archive?.Inputs.FirstOrDefault(BindsRole);
                    string[]? cwes = input.Capability switch
                    {
                        "external_input" when sink.Capability is "database_query" or "process_execution" or "dynamic_code_execution" or
                            "deserialization" or "outbound_network_request" or "xpath_query" or "filesystem_read" or "filesystem_write" => sink.CweCandidates,
                        "http_request_data" => sink.Capability is "html_output" ? ["CWE-79"] : sink.CweCandidates,
                        "uploaded_file_content" when sink.Capability is "file_upload" or "deserialization" => sink.CweCandidates,
                        "archive_entry_path" when archiveRole != null => archive!.Cwes,
                        "uploaded_file_path" when sink.Capability == "filesystem_write" && BindsRole("path") => ["CWE-434", "CWE-22"],
                        _ => null
                    };
                    if (cwes == null || sink.Capability == "authentication") continue;
                    bool conditional = InControlFlow(node, scope) || InControlFlow(target, scope);
                    bool direct = tree[target].Start <= tree[node].Start && tree[node].End <= tree[target].End;
                    var protections = sink.Capability is "html_output" or "ldap_query" ? encoders
                        .Where(e => ProtectsOperand(sink, e.Evidence) && (ldap
                            ? ContainsInput(e.Value) && EncoderAttached(e.Site, target, requireLocalValue: true)
                            : conditional ? EncoderAttached(e.Site, target) : ContainsInput(e.Site)))
                        .Select(e => e.Evidence).ToArray() : [];
                    if (archiveRole != null)
                        protections = RuleCatalog.CsharpArchiveProtection(archive!) is {} binding && binding.SinkRole == archiveRole
                            ? PathProtections(target, sink, archiveRole, binding) : null;
                    else if (protections.Length == 0) protections = pathProtections;
                    if (!conditional && (direct || protections != null && sink.Capability is "html_output" or "ldap_query") || conditional && direct && (input.Capability == "archive_entry_path" || sink.Capability is "file_upload" or "process_execution"))
                    {
                        AddInputPath(input, sink, [], protections: protections, cwes: cwes);
                        continue;
                    }
                    bool lexical = input.Capability == "archive_entry_path" || sink.Capability is "redirect" or "outbound_network_request";
                    if (conditional && !lexical || tree[node].End > tree[target].Start) continue;
                    if (!assignments.TryGetValue(scope, out var writes)) assignments.Add(scope, writes = LocalWrites(scope));
                    if (RequestTransfers(node, target, writes, lexical && conditional) is {} steps) AddInputPath(input, sink, steps, conditional, protections, cwes: cwes);

                    bool ContainsInput(int operand) => tree[operand].Start <= tree[node].Start && tree[node].End <= tree[operand].End;
                }

                bool BindsRole(string role) => sink.Captures?.GetValueOrDefault(role)?.Location.Start.ByteOffset == tree[target].Start;
            }
        }
        // Multiple supported rules can observe the same request expression. Keep the
        // widest source for each sink, state and CWE family, as the reference does.
        if (Paths.Count < 2) return;
        var groups = new Dictionary<(string, string, string), List<int>>();
        var kept = new List<DirectPath>(Paths.Count);
        foreach (var path in Paths)
        {
            var key = (path.SinkEvidenceId, path.State, string.Join(',', path.CweCandidates));
            if (!groups.TryGetValue(key, out var indices)) groups.Add(key, indices = []);
            var span = path.Steps[0].Location;
            int index = indices.FindIndex(i => Nested(span, kept[i].Steps[0].Location));
            if (index < 0) { indices.Add(kept.Count); kept.Add(path); }
            else if (Width(span) > Width(kept[indices[index]].Steps[0].Location)) kept[indices[index]] = path;
        }
        Paths.Clear();
        Paths.AddRange(kept);

        static int Width(Location loc) => loc.End.ByteOffset - loc.Start.ByteOffset;
        static bool Nested(Location a, Location b) => a.Path == b.Path && (a.Start.ByteOffset <= b.Start.ByteOffset && b.End.ByteOffset <= a.End.ByteOffset ||
            b.Start.ByteOffset <= a.Start.ByteOffset && a.End.ByteOffset <= b.End.ByteOffset);
    }

    private List<LocalWrite> LocalWrites(int scope, bool queryAssignments = false)
    {
        List<LocalWrite> writes = [];
        for (int n = scope + 1; n < tree[scope].Next; n++)
        {
            bool declaration = Kind(n) == "variable_declarator";
            if (!declaration && Kind(n) != "assignment_expression") continue;
            if (!queryAssignments && FlowScope(n) != scope) continue;
            if (queryAssignments && !declaration && Text(tree.Field(n, "operator")) != "=") continue;
            int left = tree.Field(n, declaration ? "name" : "left");
            int right = declaration ? Initializer(n) : tree.Field(n, "right");
            string name = Text(left).Trim();
            if (right >= 0 && right != left && Identifier(name)) writes.Add(new(n, name, right, InControlFlow(n, scope)));
        }
        return writes;
    }

    private PathStep[]? RequestTransfers(int node, int target, List<LocalWrite> writes, bool lexical = false)
    {
        bool Applicable(LocalWrite w) => !w.Conditional || lexical && BranchContains(w.Node, target);
        var first = writes.Find(w => Applicable(w) && tree[w.Value].Start <= tree[node].Start && tree[node].End <= tree[w.Value].End &&
            tree[w.Node].End <= tree[target].Start);
        if (first == null) return null;
        var tracked = new Dictionary<string, PathStep[]>(StringComparer.Ordinal)
        {
            [first.Name] = [new("assignment", source.Locate(tree[first.Node].Start, tree[first.Node].End), null, first.Name)]
        };
        foreach (var w in writes)
        {
            if (tree[w.Node].Start < tree[first.Node].End || tree[w.Node].End > tree[target].Start) continue;
            if (lexical && !Applicable(w)) continue;
            var previous = tracked.GetValueOrDefault(Text(w.Value).Trim());
            tracked.Remove(w.Name);
            if (Applicable(w) && previous is { Length: <= 4 }) tracked[w.Name] = [.. previous, Alias(w.Node, w.Name)];
        }
        return IdentifierNodes(target).Select(Text).Distinct().Order(StringComparer.Ordinal)
            .Select(tracked.GetValueOrDefault).OfType<PathStep[]>().MinBy(p => p.Length);
    }

    private bool BranchContains(int from, int target)
    {
        var sourceFrames = Frames(from);
        var targetFrames = Frames(target);
        return sourceFrames != null && targetFrames != null && targetFrames.Take(sourceFrames.Count).SequenceEqual(sourceFrames);

        List<int>? Frames(int node)
        {
            List<int> frames = [];
            int scope = FlowScope(node), child = node;
            foreach (int ancestor in tree.Ancestors(node).TakeWhile(n => n != scope))
            {
                string kind = Kind(ancestor);
                if (kind.Contains("if_") || kind is "try_statement" or "catch_clause") frames.Add(child);
                else if (kind.Contains("for_") || kind.Contains("while_") || kind is "conditional_expression" or "do_statement" or "switch_statement" or "switch_expression") return null;
                child = ancestor;
            }
            frames.Reverse();
            return frames;
        }
    }
}
