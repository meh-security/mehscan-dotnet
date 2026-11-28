using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static readonly string[] MutationMethods = ["post", "put", "patch", "delete"];
    private static readonly string[] ServerReceivers = ["fastify", "router", "app", "server"];

    private static List<JsonObject> JavaScriptMutationMarkers(SourceFile file, SourceText source, IEnumerable<JsonObject> known)
    {
        string text = Encoding.UTF8.GetString(source.Bytes);
        if (!MutationMethods.Any(m => text.Contains(m, StringComparison.OrdinalIgnoreCase)) &&
            !text.Contains("Mutation", StringComparison.Ordinal) && !text.Contains("use server", StringComparison.Ordinal)) return [];

        var tree = new SyntaxTree(file.Language!.Value, source.Bytes);
        string Kind(int n) => n < 0 ? "" : tree.KindName(n);
        string Text(int n) => n < 0 ? "" : Encoding.UTF8.GetString(tree.Text(n));
        int Line(int offset) => source.Locate(offset, offset).Start.Line - 1;
        var starts = new List<int> { 0 };
        for (int i = 0; i + 1 < source.Bytes.Length; i++) if (source.Bytes[i] == '\n') starts.Add(i + 1);
        int End(int i) => i + 1 < starts.Count ? starts[i + 1] : source.Bytes.Length;
        string Range(int i, int j) => Encoding.UTF8.GetString(source.Bytes, starts[i], End(j) - starts[i]);
        var lines = Enumerable.Range(0, starts.Count).Select(i => Range(i, i)).ToArray();
        var found = new SortedDictionary<int, JsonObject>();
        var comments = new List<(int Start, int End)>();
        bool serverActions = text.Contains("'use server'", StringComparison.Ordinal) || text.Contains("\"use server\"", StringComparison.Ordinal);

        for (int n = 1; n < tree.Count; n++)
        {
            switch (Kind(n))
            {
                case "comment":
                    comments.Add((tree[n].Start, tree[n].End));
                    break;
                case "call_expression":
                    Route(n);
                    break;
                case "method_definition":
                    Decorated(n);
                    break;
                case "pair":
                    int parent = tree[n].Parent, owner = tree[parent].Parent;
                    if (Kind(owner) == "pair" && tree.Field(owner, "value") == parent &&
                        Text(tree.Field(owner, "key")).Trim('\'', '"') == "Mutation" &&
                        Kind(tree.Field(n, "value")) is "arrow_function" or "function_expression")
                    {
                        int line = Line(tree[n].Start);
                        if (lines[line].Contains(": async", StringComparison.Ordinal))
                            Inline(line, line, Text(tree.Field(n, "key")).Trim('\'', '"'), [], null);
                    }
                    break;
            }
        }
        if (serverActions)
        {
            int comment = 0;
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].TrimStart();
                if (!(line.Contains("validatedActionWithUser(") || line.Contains("withTeam(") ||
                    line.StartsWith("export async function ", StringComparison.Ordinal) && MutationEffect(line) != null)) continue;
                int offset = starts[i] + Encoding.UTF8.GetByteCount(lines[i].AsSpan(0, lines[i].Length - line.Length));
                while (comment < comments.Count && comments[comment].End <= offset) comment++;
                if (comment < comments.Count && comments[comment].Start <= offset) continue;
                var declaration = ServerDeclaration().Match(line);
                Inline(i, i, declaration.Success ? declaration.Groups[1].Value : "server-action", [], null);
            }
        }
        return [.. found.Values];

        void Route(int call)
        {
            int fn = tree.Field(call, "function"), property = tree.Field(fn, "property"), receiver = tree.Field(fn, "object");
            string verb = Text(property).ToLowerInvariant();
            if (!MutationMethods.Contains(verb)) return;
            int route = tree.Field(tree.Field(receiver, "function"), "property");
            bool chained = Kind(receiver) == "call_expression" && Text(route) == "route";
            if (!chained && !ServerReceivers.Any(r => Text(receiver).EndsWith(r, StringComparison.OrdinalIgnoreCase))) return;
            int first = Line(tree[chained ? route : property].Start);
            string compact = string.Concat(lines[first].Where(c => !char.IsWhiteSpace(c))).ToLowerInvariant();
            if (!(chained ? compact.Contains(".route(") : ServerReceivers.Any(r => compact.Contains(r + "." + verb + "(")))) return;
            var args = tree.Children(tree.Field(call, "arguments")).Where(a => tree[a].Named && Kind(a) != "comment").ToArray();
            if (!chained && args.Length == 1 && Kind(args[0]) == "object" && !tree.Children(args[0]).Any(p =>
                Text(tree.Field(p, "key")).Trim('\'', '"') is "handler" or "handlers" || Text(p) is "handler" or "handlers")) return;
            var handlers = new List<string>();
            foreach (int arg in args.Skip(chained ? 0 : 1))
            {
                if (Line(tree[arg].End) > first + 11) break;
                string value = Text(arg);
                if (value.Contains("=>") || value.TrimStart().StartsWith("function", StringComparison.Ordinal)) continue;
                string? name = value.Split('(').Select(part => MarkerToken().Match(part.TrimEnd()).Value)
                    .LastOrDefault(token => token.Length is >= 3 and <= 96 && token.ToLowerInvariant() is not
                        ("async" or "function" or "asynchandler" or "request" or "reply" or "response"));
                if (name != null && handlers.Count < 6) handlers.Add(name);
            }
            string? label = MutationMethods.FirstOrDefault(m => compact.Contains("." + m + "("))?.ToUpperInvariant();
            if (label != null) label += " route";
            Inline(first, Math.Min(first + 119, Line(tree[call].End)), handlers.LastOrDefault() ?? label ?? "HTTP mutation route", handlers, label);
        }

        void Decorated(int method)
        {
            int body = tree.Field(method, "body");
            if (body < 0) return;
            string symbol = Text(tree.Field(method, "name"));
            if (Bootstrap(symbol)) return;
            foreach (int decorator in tree.Children(tree[method].Parent).TakeWhile(n => n < method).Where(n => tree[n].Named).Reverse().TakeWhile(n => Kind(n) == "decorator"))
            {
                int fn = tree.Children(decorator).FirstOrDefault(n => Kind(n) == "call_expression", -1);
                string name = Text(tree.Field(fn, "function"));
                if (name is not ("Post" or "Put" or "Patch" or "Delete" or "Mutation")) continue;
                int first = Line(tree[decorator].Start), last = Math.Min(lines.Length - 1, Line(tree[method].End));
                if (!lines[first].TrimStart().StartsWith("@" + name + "(", StringComparison.Ordinal)) continue;
                Store(first, last, symbol, MutationHandlers(Text(body), symbol), null);
            }
        }

        void Inline(int first, int last, string symbol, List<string> routeHandlers, string? label)
        {
            last = Math.Min(lines.Length - 1, Math.Max(last, DefinitionEnd(lines, first, 120)));
            string excerpt = Range(first, last);
            var handlers = MutationHandlers(excerpt, "").ToList();
            foreach (string handler in routeHandlers.AsEnumerable().Reverse()) if (!handlers.Contains(handler)) handlers.Insert(0, handler);
            string compact = string.Concat(excerpt.Where(c => !char.IsWhiteSpace(c))).ToLowerInvariant();
            if (Bootstrap(symbol) || handlers.Any(Bootstrap) || new[] { "'/login'", "\"/login\"", "'/signin'", "\"/signin\"", "'/signup'", "\"/signup\"", "registeruser(", "loginuser(", "login:async" }.Any(compact.Contains)) return;
            string prefix = Range(first, Math.Min(last, first + 11));
            Store(first, last, symbol, [.. handlers], prefix.Contains("=>") || prefix.Contains("function") ? label : null);
        }

        void Store(int first, int last, string symbol, string[] handlers, string? display)
        {
            string excerpt = Range(first, last);
            if (MutationEffect(excerpt) is not {} effect || MutationEvidence(file, source, known, starts[first], End(last), excerpt, symbol, effect, handlers) is not {} marker) return;
            if (display != null)
            {
                marker["enclosing_symbol"] = display;
                marker["captures"]!["operation"]!["text"] = display;
            }
            found.TryAdd(first, marker);
        }
    }

    [GeneratedRegex(@"\b(?:const|let|var|function)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)")]
    private static partial Regex ServerDeclaration();
}
