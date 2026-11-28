namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private sealed record QueryExpression(int Site, string Style, string[] References);
    private readonly Dictionary<int, List<LocalWrite>> queryWrites = [];

    private QueryExpression? QueryComposition(int node, int depth = 0)
    {
        if (depth >= 4) return null;
        var value = Literal(node);
        if (value.State == "partial" && value.References is { Length: > 0 } refs)
            return new(node, Kind(node) == "interpolated_string_expression" || Text(node).TrimStart().StartsWith('$') ? "interpolation" : "concatenation", refs);
        if (Kind(node) == "invocation_expression" && Compact(Text(tree.Field(node, "function"))) is "string.Format" or "String.Format" or "string.Concat" or "String.Concat")
        {
            var args = Named(tree.Field(node, "arguments")).Select(n => Named(n).LastOrDefault(n)).ToArray();
            if (args.Length >= 2 && Literal(args[0]).State == "known")
            {
                var references = new SortedSet<string>(StringComparer.Ordinal);
                foreach (int arg in args.Skip(1))
                {
                    var literal = Literal(arg);
                    if (literal.State != "known") references.UnionWith(literal.References is { Length: > 0 } names ? names : [Text(arg).Trim()]);
                }
                if (references.Count > 0) return new(node, "format", [.. references]);
            }
        }
        int prior = QueryValue(node);
        return prior < 0 ? null : QueryComposition(prior, depth + 1);
    }

    private int QueryValue(int node)
    {
        string name = Text(node).Trim();
        if (!Identifier(name)) return -1;
        int scope = FlowScope(node);
        if (!queryWrites.TryGetValue(scope, out var writes)) queryWrites.Add(scope, writes = LocalWrites(scope, queryAssignments: true));
        return writes.FindLast(w => w.Name == name && tree[w.Node].Start < tree[node].Start)?.Value ?? -1;
    }

    private void AddSqlQuery(int call, int operand, string rule, List<string> tags, bool ef = false,
        Dictionary<string, SourceMatch>? captures = null, OperandFact[]? facts = null, int sqlText = -1)
    {
        var extra = captures ?? new Dictionary<string, SourceMatch>(StringComparer.Ordinal);
        if (sqlText >= 0)
        {
            tags.Add("query-envelope:dapper-command-definition");
            extra.Add("query_envelope", Capture(operand));
            operand = sqlText;
            if (extra.ContainsKey("query_values")) tags.Add("query-bindings:separate");
        }
        int expression = SqlExpression(operand);
        if (expression < 0) expression = operand;
        int producer = SqlStableLocalInitializer(expression);
        string query = Text(expression).Trim();
        bool includeLiteral = !ef && rule is not (CommandText or DapperQuery);
        int creation = tree.Ancestors(expression).FirstOrDefault(n => Kind(n) is "object_creation_expression" or "implicit_object_creation_expression", -1);
        bool stored = tags.Contains(StoredProcedure) || creation >= 0 && IsStoredInitializer(creation) || rule == DapperQuery &&
            (Compact(Text(call)).Contains("commandType:CommandType.StoredProcedure", StringComparison.OrdinalIgnoreCase) ||
             extra.TryGetValue("query_command_type", out var mode) && Compact(mode.Text).EndsWith("CommandType.StoredProcedure", StringComparison.Ordinal));
        string role = stored ? StoredProcedure : "query-role:sql-text";
        if (!tags.Contains(role)) tags.Add(role);
        bool fixedText = !stored && !tags.Contains("command-text-append") && FixedSqlText(expression);
        if (fixedText)
        {
            var capture = Capture(operand);
            facts = [.. facts ?? [], new("query", "query_structure", capture.Location, capture.Text, [FixedSqlTextProof])];
        }
        var comp = fixedText ? null : QueryComposition(expression);
        if (comp != null)
        {
            tags.AddRange(["dynamic-query-composition", "review-origin:decision-critical", "query-composition:" + comp.Style]);
            var parameters = Parameters(EnclosingMethod(call)).ToArray();
            List<(string Ref, string Type)> bound = [];
            foreach (var r in comp.References)
            {
                int p = Array.Find(parameters, n => r == Name(n) || r.StartsWith(Name(n) + ".", StringComparison.Ordinal));
                if (p > 0) bound.Add((r, Text(tree.Field(p, "type")).Trim()));
            }
            tags.Add(bound.Count > 0 ? "dynamic-origin:method-parameter" : "dynamic-origin:local-expression");
            if (bound.Count == comp.References.Length && bound.All(p => Terminal(p.Type.TrimEnd('?')) is "sbyte" or "byte" or
                "short" or "ushort" or "int" or "uint" or "long" or "ulong" or "nint" or "nuint" or "bool" or "Guid"))
                tags.Add("dynamic-origin:constrained-scalar");
            var capture = Capture(comp.Site);
            extra.Add("query_composition", capture);
            extra.Add("dynamic_operands", capture with { Text = string.Join(", ", comp.References) });
            string first = bound.Count != 0 ? bound[0].Ref : comp.References[0];
            int selected = comp.Site;
            for (int n = comp.Site; n < tree[comp.Site].Next; n++)
                if (tree[n].Named && Text(n).Trim() == first) { selected = n; break; }
            var dynamic = Capture(selected) with { Text = first };
            extra.Add("dynamic_operand", dynamic);
            if (bound.Count == 1) extra.Add("dynamic_operand_type", dynamic with { Text = bound[0].Type });
        }
        if (!fixedText && comp == null)
        {
            var literal = Literal(expression);
            if (stored && DynamicOperand(query, includeLiteral ? literal : UnknownValue)) tags.Add("review-origin:decision-critical");
            AddSharedQueryTags(call, expression, query, includeLiteral ? literal : UnknownValue, tags, extra);
        }
        if (!fixedText && !stored)
        {
            tags.Add(SqlOperandResearchTag);
            if (!extra.ContainsKey("dynamic_operand"))
            {
                extra.Add("dynamic_operand", Capture(expression));
                tags.AddRange(["dynamic-query-operand", "review-origin:decision-critical", "query-operand:nonliteral", "dynamic-origin:unknown"]);
            }
            int owner = FlowScope(call);
            if (Callable(Kind(owner)))
            {
                List<OperandFact> context = [.. facts ?? [], new("resource_operation", "query_structure", Capture(owner).Location,
                    "local_callable_context", ["query_api_and_execution"])];
                if (producer >= 0)
                    context.Add(new("query", "semantic_definition", Capture(producer).Location, "local_query_initializer", ["query_producer_and_per_site_execution"]));
                facts = [.. context];
            }
        }
        bool legacyFlow = !fixedText && rule == EfFrom && producer >= 0;
        var item = AddObservation(call, operand, rule, "sink", "database_query", "query", ["CWE-89"], [.. tags.Distinct(StringComparer.Ordinal)],
            rule switch { DatabaseQuery => "ast-grep 0.45.1", CommandText => "mehscan csharp-command-summary 1", DapperQuery => "mehscan csharp-call-summary 1", _ => ef ? EfEngine : StandaloneEngine },
            ef || rule == DapperQuery ? "medium" : "high",
            version: rule is EfFrom or EfQuery ? 2 : 1, includeLiteral: includeLiteral, facts: facts, linkInput: !fixedText && !legacyFlow);
        foreach (var pair in extra) item.Captures!.Add(pair.Key, pair.Value);
        if (legacyFlow && Usable(item)) LinkInputParameters(producer, item);
    }

    private void AddSharedQueryTags(int call, int expression, string query, LiteralFact literal, List<string> tags, Dictionary<string, SourceMatch> extra)
    {
        var capture = Capture(expression);
        string? style = literal.State == "partial" ? "partial-literal" : Composed(query) ? "inline-expression" : null;
        string[] refs = style == "partial-literal" ? literal.References ?? [] : style != null ? QueryTokens(query) : [];
        string name = query.TrimStart('&').TrimStart('$');
        if (style == null && PlainIdentifier(name))
        {
            var local = LocalQueryOrigin(call, name);
            if (local.Fixed) return;
            (style, refs) = (local.Style, local.References);
        }
        if (style != null)
        {
            if (refs.Length == 0) refs = [query.TrimStart('&')];
            tags.AddRange(["dynamic-query-composition", "review-origin:decision-critical", "query-composition:" + style, "dynamic-origin:local-expression"]);
            extra.Add("query_composition", capture);
            extra.Add("dynamic_operands", capture with { Text = string.Join(", ", refs) });
            extra.Add("dynamic_operand", capture with { Text = refs[0] });
        }
        else if (ReviewLanguageOperand(query, literal))
        {
            tags.AddRange(["dynamic-query-operand", "review-origin:decision-critical", "query-operand:nonliteral", "dynamic-origin:unknown"]);
            extra.Add("dynamic_operand", capture);
        }
    }

    private static bool Composed(string text) => text.Contains('+') || text.Contains("Format(", StringComparison.Ordinal) || text.Contains("format(", StringComparison.Ordinal);
    private static bool Quoted(string text) => text.Length >= 2 && text[0] is '"' or '\'' or '`' && text[^1] == text[0];
    private static bool PlainIdentifier(string text) => text.Length != 0 && !char.IsAsciiDigit(text[0]) && text.All(c => c == '_' || char.IsAsciiLetterOrDigit(c));

    private readonly Dictionary<int, List<int>> statementStarts = [];

    private (string? Style, string[] References, bool Fixed) LocalQueryOrigin(int call, string name)
    {
        int scope = tree.Ancestors(call).FirstOrDefault(n => Kind(n) is "method_declaration" or "constructor_declaration", -1);
        int root = Math.Max(scope, 0);
        if (!statementStarts.TryGetValue(root, out var starts))
        {
            starts = [tree[root].Start];
            byte quote = 0;
            for (int i = tree[root].Start; i < tree[root].End; i++)
            {
                byte c = source.Bytes[i];
                if (quote != 0)
                {
                    if (c == (byte)'\\') i++;
                    else if (c == quote) quote = 0;
                }
                else if (c is (byte)'"' or (byte)'\'' or (byte)'`') quote = c;
                else if (c == (byte)';') starts.Add(i + 1);
            }
            statementStarts.Add(root, starts);
        }

        int end = tree[call].Start;
        int last = starts.BinarySearch(end);
        if (last < 0) last = ~last - 1;
        bool mutated = false;
        for (int i = last, count = 0; i >= 0 && count < 96; i--)
        {
            string statement = source.Preview(starts[i], i == last ? end : starts[i + 1] - 1, false).Trim();
            if (statement.Length == 0) continue;
            count++;
            if (statement.StartsWith(name + " +=", StringComparison.Ordinal) || statement.StartsWith(name + " .=", StringComparison.Ordinal))
            {
                mutated = true;
                string value = statement[(name.Length + 3)..].Trim();
                if (Composed(value) || (!Quoted(value) && !Int128.TryParse(value, out _) && value is not ("true" or "false" or "null" or "nil")))
                {
                    var refs = QueryTokens(value);
                    if (refs.Length > 0) return ("bounded-local-builder", refs, false);
                }
                continue;
            }
            string[] words = statement.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            for (int w = 0; w + 1 < words.Length; w++)
            {
                if (words[w] != name || !words[w + 1].StartsWith('=')) continue;
                string value = statement[(statement.IndexOf('=') + 1)..].Trim();
                if (Composed(value)) return ("bounded-local-alias", QueryTokens(value), false);
                return (null, [], scope >= 0 && !mutated && Quoted(value));
            }
        }
        return (null, [], false);
    }

    private static string[] QueryTokens(string text)
    {
        var refs = new List<string>();
        if (text.Contains("$\"", StringComparison.Ordinal) || text.Contains("$@\"", StringComparison.Ordinal) || text.Contains("@$\"", StringComparison.Ordinal))
        {
            for (int start = text.IndexOf('{'); start >= 0; )
            {
                int end = text.IndexOf('}', start + 1);
                if (end < 0) break;
                var inside = text.AsSpan(start + 1, end - start - 1);
                int format = inside.IndexOfAny(':', ',');
                string operand = (format < 0 ? inside : inside[..format]).Trim().ToString();
                if (operand.Split('.').All(PlainIdentifier) && !refs.Contains(operand)) refs.Add(operand);
                start = text.IndexOf('{', end + 1);
            }
            if (refs.Count > 0) return [.. refs];
        }
        char quote = '\0';
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (quote != '\0') { if (c == '\\') i++; else if (c == quote) quote = '\0'; continue; }
            if (c is '"' or '\'' or '`') { quote = c; continue; }
            if (!char.IsAsciiLetterOrDigit(c) && c != '_') continue;
            int start = i;
            while (i + 1 < text.Length && (char.IsAsciiLetterOrDigit(text[i + 1]) || text[i + 1] == '_')) i++;
            if (start == i || char.IsAsciiDigit(text[start])) continue;
            string token = text[start..(i + 1)];
            if (token is not ("SELECT" or "INSERT" or "UPDATE" or "DELETE" or "FROM" or "WHERE" or "VALUES" or "format"
                or "sprintf" or "Sprintf" or "String" or "fmt" or "let" or "var" or "const") && !refs.Contains(token)) refs.Add(token);
        }
        return [.. refs];
    }
}
