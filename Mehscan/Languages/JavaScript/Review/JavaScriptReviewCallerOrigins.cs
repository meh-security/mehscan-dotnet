using AstGrep;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class ReviewNameIndex
    {
        private sealed record LexicalFunction(string Name, string[] Parameters, SourceMatch Source);
        private sealed record LexicalCaller(LexicalFunction Owner, string[] Arguments);
        private readonly Dictionary<Language, (ILookup<string, LexicalFunction> Functions, ILookup<string, LexicalCaller> Callers)> callerOrigins = [];

        private static string[]? CallArguments(string text, int open)
        {
            var args = new List<string>();
            int depth = 0, start = open + 1;
            char quote = '\0';
            for (int i = start; i < text.Length; i++)
            {
                char c = text[i];
                if (quote != '\0')
                {
                    if (c == '\\') i++;
                    else if (c == quote) quote = '\0';
                    continue;
                }
                if (c is '\'' or '"' or '`') { quote = c; continue; }
                if (c is '(' or '[' or '{') { depth++; continue; }
                if (c is ')' or ']' or '}')
                {
                    if (depth == 0)
                    {
                        if (c != ')') return null;
                        if (i > start || args.Count > 0) args.Add(text[start..i].Trim());
                        return [.. args];
                    }
                    depth--;
                }
                if (depth == 0 && c == ',') { args.Add(text[start..i].Trim()); start = i + 1; }
            }
            return null;
        }

        private (ILookup<string, LexicalFunction>, ILookup<string, LexicalCaller>) BuildCallerOrigins(Language language)
        {
            var functions = new List<LexicalFunction>();
            foreach (var file in files.Values.Where(f => input.Files[f.Path].Language == language))
            {
                for (int i = 0; i < file.Lines.Length; i++)
                {
                    string line = file.Lines[i];
                    if (Declaration(line) is not {} name) continue;
                    int open = line.IndexOf('(');
                    var parameters = open < 0 ? [] : (CallArguments(line, open) ?? []).Select(p =>
                    {
                        string value = p.Split('=', 2)[0].Trim();
                        return language == Language.Javascript ? Names().Matches(value).LastOrDefault()?.Value : value.Split(':', 2)[0].Trim().TrimEnd('?');
                    }).OfType<string>().Select(p => p.TrimStart('$')).Where(JobRenderer.JsIdentifier).ToArray();
                    int last = DefinitionEnd(file.Lines, i, 96);
                    functions.Add(new(name, parameters, file.Source.Slice(i + 1, last + 1, out _)));
                }
            }
            var lookup = functions.ToLookup(f => f.Name, StringComparer.Ordinal);
            var callers = new List<(string Name, LexicalCaller Caller)>();
            foreach (var group in lookup)
            {
                if (group.ToArray() is not [var owner]) continue;
                string text = owner.Source.Text;
                var seen = new HashSet<(string Name, string Args)>();
                for (int open = text.IndexOf('('); open >= 0; open = text.IndexOf('(', open + 1))
                {
                    int end = open;
                    while (end > 0 && char.IsWhiteSpace(text[end - 1])) end--;
                    int start = end;
                    while (start > 0 && (char.IsAsciiLetterOrDigit(text[start - 1]) || text[start - 1] is '_' or '$')) start--;
                    string name = text[start..end];
                    if (name == owner.Name || !Helpful(name) || lookup[name].Take(2).Count() != 1 || CallArguments(text, open) is not {} args ||
                        !seen.Add((name, string.Join("\0", args)))) continue;
                    callers.Add((name, new(owner, args)));
                }
            }
            return (lookup, callers.OrderBy(c => c.Caller.Owner.Source.Location.Path, ChangedSnapshot.PathOrder)
                .ThenBy(c => c.Caller.Owner.Source.Location.Start.ByteOffset).ToLookup(c => c.Name, c => c.Caller, StringComparer.Ordinal));
        }

        internal bool ExactCallerOrigins(List<JsonObject> facts, string path, string symbol, int anchor, string operand)
        {
            if (input.Files[path].Language is not {} language) return false;
            if (!callerOrigins.TryGetValue(language, out var index)) callerOrigins[language] = index = BuildCallerOrigins(language);
            string root = new(operand.Trim().TrimStart('&', '*', '$').TakeWhile(c => char.IsAsciiLetterOrDigit(c) || c == '_').ToArray());
            if (root.Length == 0) return false;
            string? target = !symbol.StartsWith("line-", StringComparison.Ordinal) ? Names().Matches(symbol).LastOrDefault()?.Value : null;
            if (target == null || !Helpful(target))
                target = index.Functions.Where(g => g.Count() == 1).Select(g => g.First()).Where(f => f.Source.Location.Path == path &&
                    f.Source.Location.Start.ByteOffset <= anchor && anchor <= f.Source.Location.End.ByteOffset && f.Parameters.Contains(root))
                    .OrderBy(f => f.Source.Location.End.ByteOffset - f.Source.Location.Start.ByteOffset).FirstOrDefault()?.Name;
            if (target == null || index.Functions[target].ToArray() is not [var def] || def.Source.Location.Path != path) return false;
            int slot = System.Array.IndexOf(def.Parameters, root);
            if (slot < 0) return false;
            var seen = new HashSet<string>(StringComparer.Ordinal) { target };
            List<(string Name, int[] Slots)> frontier = [(target, [slot])];
            int count = 0;
            for (int depth = 0; depth < 2; depth++)
            {
                var next = new List<(string, int[])>();
                foreach (var (name, slots) in frontier)
                    foreach (var caller in index.Callers[name])
                    {
                        var args = slots.Where(s => s < caller.Arguments.Length).Select(s => caller.Arguments[s].Trim()).ToArray();
                        static bool Member(string text, string head) => text == head || text.StartsWith(head + ".", StringComparison.Ordinal) ||
                            text.StartsWith(head + "[", StringComparison.Ordinal) || text.StartsWith(head + "?.", StringComparison.Ordinal);
                        bool request = args.Any(a => new[] { "req.query", "req.body", "req.params", "request.query", "request.body" }.Any(p => Member(string.Concat(a.Where(c => !char.IsWhiteSpace(c))), p)));
                        var forwarded = Enumerable.Range(0, caller.Owner.Parameters.Length).Where(i => args.Any(a => !a.Contains('(') && !a.Contains('+') &&
                            !a.Contains('%') && !a.Contains("||") && !a.Contains("&&") && Member(a.TrimStart('&', '*', '$'), caller.Owner.Parameters[i]))).ToArray();
                        if (!request && forwarded.Length == 0) continue;
                        if (++count > 4) return true;
                        var loc = JsonSerializer.SerializeToNode(caller.Owner.Source.Location, OutputContext.Default.Location)!;
                        facts.Add(NeighborhoodFact(depth == 0 ? "exact_caller_context" : "upstream_caller_context", caller.Owner.Name, loc,
                            caller.Owner.Source.Text, "textual", request ? "bounded exact request-source argument to one unique callee definition; lexical non-flow 1" :
                                depth == 0 ? "bounded exact parameter forwarding to one unique repository definition; lexical non-flow 1" : "bounded upstream parameter forwarding to one unique service definition; lexical non-flow 1"));
                        if (seen.Add(caller.Owner.Name)) next.Add((caller.Owner.Name, forwarded));
                    }
                frontier = next;
            }
            return false;
        }
    }
}
