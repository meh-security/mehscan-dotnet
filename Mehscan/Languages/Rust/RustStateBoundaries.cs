namespace Mehscan;

internal sealed partial class RustDocument
{
    internal const string SharedStateRule = "rust-shared-state-limit-review-marker";
    private readonly record struct RowWrite(RustSite Site, bool IsMacro, string? Table = null);

    private IEnumerable<int> Within(int node, string kind)
    {
        int end = node < 0 ? 0 : tree[node].Next;
        for (int n = node + 1; n < end; n++)
            if (Kind(n) == kind && Admitted(n)) yield return n;
    }

    private IEnumerable<Call> CallsIn(int function)
    {
        foreach (int n in Within(Field(function, "body"), "call_expression"))
            if (Function(n) == function && Reachable(n).State != "unreachable")
                yield return Site(n);
    }

    private void CollectSharedState(Call persist, int function)
    {
        if (Kind(persist.Receiver) != "identifier" || persist.Arguments.Length == 0 ||
            Lookup(persist.Receiver, Text(persist.Receiver)) is not { Value: >= 0 } row ||
            !Stable(row, persist.Receiver)) return;
        if (Available(row.Site).State != "always" || Scope(persist.Node) != Scope(row.Site)) return;

        int load = PeelValueWrappers(row.Value);
        var loadCall = Site(load);
        if (loadCall.Function < 0 || loadCall.Receiver >= 0) return;
        var mutation = writes.LastOrDefault(n => n > row.Site && n < persist.Node &&
            Function(n) == function && Scope(n) == Scope(persist.Node) &&
            SameRowMember(Field(n, "left"), row) && Increasing(n), -1);
        if (mutation < 0) return;
        string field = Named(Field(mutation, "left"), "field");
        int check = FindLimitCheck(function, row, field, mutation);
        if (check < 0 || OwnerOf(persist.Receiver) is not {} owner ||
            CallDefinition(loadCall) is not {} loadDefinition || CallDefinition(persist) is not {} saveDefinition) return;
        if (loadDefinition.Document.ResultModel(loadDefinition.Node) != owner ||
            saveDefinition.Document.FindRowWrite(saveDefinition.Node) is not {} write ||
            !loadDefinition.Document.ReadsRow(loadDefinition.Node, 0, write)) return;

        var support = new Dictionary<string, SourceMatch>(StringComparer.Ordinal)
        {
            ["state_model_definition"] = owner.Document.Match(owner.Node),
            ["state_load_definition"] = loadDefinition.Document.Match(loadDefinition.Node),
            ["persistence_definition"] = saveDefinition.Document.Match(saveDefinition.Node)
        };
        string[] tags = ["review-admission-marker", "review-invariant:shared-state-limit-enforcement", "source-owned-state-effect",
            "database-atomicity-unresolved", "caller-applicability-unresolved"];
        if (write.IsMacro)
        {
            var (doc, invocation) = write.Site;
            support["persistence_invocation"] = doc.Match(invocation);
            if (doc.LocalDeclaration(invocation, doc.Named(invocation, "macro"), "macro_definition") is >= 0 and var macro &&
                macro < invocation)
                support["rust_context_persistence_macro_definition"] = doc.Match(macro);
            AddIdentityGuardContext(function, row.Site, support);
            tags = [.. tags, "macro-persistence-semantics-unresolved", "rust-source-context:not-dispatch-proof"];
        }
        AddEvidence(persist.Node, SharedStateRule, "sensitive_operation", "resource_access",
            Operands(("operation", persist.Function), ("shared_state_effect", persist.Node), ("current_value", row.Site),
                ("limit_check", check), ("derived_value", mutation)), ["CWE-362"],
            tags, "medium", "mehscan Rust shared-state relationship 1", 1, null, support);
    }

    private void AddIdentityGuardContext(int function, int load, Dictionary<string, SourceMatch> support)
    {
        foreach (int check in Within(Field(function, "body"), "if_expression"))
        {
            if (check >= load) break;
            if (Function(check) != function || Scope(check) != Scope(load) || tree[check].Next > load ||
                Available(check).State != "always" || Reachable(check).State == "unreachable") continue;
            int condition = Unwrap(Field(check, "condition"));
            if (Kind(condition) != "unary_expression" || Kind(tree.Children(condition).FirstOrDefault(-1)) != "!" ||
                !Children(Field(check, "consequence")).Any(n => IsEarlyExit(UnwrapStatement(n)))) continue;
            var guard = Site(Unwrap(Children(condition).FirstOrDefault(-1)));
            if (Kind(guard.Receiver) != "identifier" ||
                Lookup(guard.Receiver, Text(guard.Receiver)) is not {} argument || Kind(argument.Site) != "parameter" ||
                !Stable(argument, guard.Receiver) ||
                OwnerOf(guard.Receiver) is not {} type || CallDefinition(guard) is not {} method) continue;
            support["rust_context_identity_type_definition"] = type.Document.Match(type.Node);
            support["rust_context_identity_guard_definition"] = method.Document.Match(method.Node);
            break;
        }
    }

    private RustSite? ResultModel(int definition) => ModelFromType(Field(definition, "return_type"), 0);

    private bool SameRowMember(int selection, Binding row)
    {
        if (Kind(selection) != "field_expression") return false;
        int receiver = Unwrap(Field(selection, "value"));
        return Kind(receiver) == "identifier" && Lookup(receiver, Text(receiver)) == row;
    }

    private bool Increasing(int update)
    {
        if (Kind(update) == "compound_assignment_expr")
            return tree.Children(update).Any(child => Kind(child) == "+=");
        var value = Field(update, "right");
        return Kind(value) == "binary_expression" && Named(value, "operator") == "+" &&
            SameValue(Field(update, "left"), Field(value, "left"));
    }

    private int FindLimitCheck(int function, Binding row, string member, int mutation)
    {
        foreach (int check in Within(Field(function, "body"), "if_expression"))
        {
            if (check <= row.Site || tree[check].Next > mutation || Scope(check) != Scope(mutation) ||
                Function(check) != function) continue;
            int condition = Field(check, "condition"), branch = Field(check, "consequence");
            int left = Unwrap(Field(condition, "left")), right = Unwrap(Field(condition, "right"));
            if (Kind(condition) != "binary_expression" || !SameRowMember(left, row) || Named(left, "field") != member ||
                Named(condition, "operator") is not (">" or ">=" or "==") ||
                !(SameRowMember(right, row) && Named(right, "field") != member || Literal(right).Value is NumberLiteral)) continue;
            if (Children(branch).Any(n => IsEarlyExit(UnwrapStatement(n)))) return check;
        }
        return -1;
    }

    private int UnwrapStatement(int node) => Unwrap(Kind(node) == "expression_statement" ? Children(node).FirstOrDefault(-1) : node);

    private bool IsEarlyExit(int node) => Kind(node) is "return_expression" or "break_expression" or "continue_expression";

    private bool ReadsRow(int definition, int depth, RowWrite? write = null)
    {
        if (depth >= 3) return false;
        if (RowMacros(definition).Any(macro => macro.Tokens.Contains("::table", StringComparison.Ordinal) &&
            macro.Tokens.Contains(".filter(", StringComparison.Ordinal) &&
            (macro.Tokens.Contains(".first::<", StringComparison.Ordinal) || macro.Tokens.Contains(".get_result::<", StringComparison.Ordinal)))) return true;
        foreach (var call in CallsIn(definition))
        {
            if (call.Method is "first" or "get_result" && call.TypeArguments >= 0 &&
                Children(call.TypeArguments).FirstOrDefault(-1) is >= 0 and var type &&
                ModelFromType(type, 0) == ResultModel(definition) && CallPath(call).Length > 0 &&
                (HasDieselImport(call.Node) || write is {} persistence && SameWriteTable(call, persistence))) return true;
            if (call.Receiver < 0 && CallDefinition(call) is {} helper && helper.Document.ResultModel(helper.Node) == ResultModel(definition) &&
                helper.Document.ReadsRow(helper.Node, depth + 1, write)) return true;
        }
        return false;
    }

    private bool SameWriteTable(Call read, RowWrite write)
    {
        int receiver = Unwrap(read.Receiver);
        return write.IsMacro && write.Table != null && write.Site.Document == this &&
            ModuleScope(read.Node) == ModuleScope(write.Site.Node) && Kind(receiver) == "scoped_identifier" &&
            Canonical(read.Node, Text(receiver)) == write.Table;
    }

    private RowWrite? FindRowWrite(int definition)
    {
        foreach (var write in CallsIn(definition))
        {
            if (write.Method != "execute" || Site(Unwrap(write.Receiver)) is not { Method: "set" } set ||
                Kind(Unwrap(set.Arg(0))) != "self" || !CallPath(Site(Unwrap(set.Receiver))).Equals("diesel::update", StringComparison.Ordinal)) continue;
            return new(new(this, write.Node), false);
        }
        foreach (var (macro, tokens) in RowMacros(definition))
            if (MacroRowWrite(macro, tokens) is {} write) return write;
        return null;
    }

    private bool HasDieselImport(int site) =>
        imports.Values.Any(items => items.Any(import => import.Path.StartsWith("diesel::", StringComparison.Ordinal) && Inside(site, import.Scope)));

    private IEnumerable<(int Node, string Tokens)> RowMacros(int definition)
    {
        foreach (int node in Within(Field(definition, "body"), "macro_invocation"))
            if (Function(node) == definition && Reachable(node).State != "unreachable")
                yield return (node, TokenShape(Children(node).LastOrDefault(-1)));
    }

    private RowWrite? MacroRowWrite(int macro, string tokens)
    {
        // Anchor one exact persistence expression in the invocation's tokens.
        // The macro can still discard, transform or conditionally run the write.
        const string update = "diesel::update(";
        const string execute = ").set(self).execute(";
        var remaining = tokens.AsSpan();
        while (remaining.IndexOf(update, StringComparison.Ordinal) is >= 0 and var start)
        {
            bool absolute = start >= 2 && remaining[(start - 2)..start].SequenceEqual("::");
            int pathStart = absolute ? start - 2 : start;
            bool standalone = pathStart == 0 || remaining[pathStart - 1] is '(' or '{' or '[' or ';' or ',' or '=';
            remaining = remaining[(start + update.Length)..];
            if (!standalone || !absolute && Canonical(macro, "diesel::update") != "diesel::update") continue;
            int end = ClosingArgument(remaining);
            if (end < 0 || !remaining[end..].StartsWith(execute, StringComparison.Ordinal)) continue;
            string table = Canonical(macro, remaining[..end].ToString());
            return new(new(this, macro), true, table.EndsWith("::table", StringComparison.Ordinal) ? table : null);
        }
        return null;
    }

    private static int ClosingArgument(ReadOnlySpan<char> text)
    {
        int depth = 0;
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] == '(') depth++;
            else if (text[i] == ')' && depth-- == 0) return i;
        }
        return -1;
    }

    private string TokenShape(int root)
    {
        if (root < 0 || tree[root].End - tree[root].Start > 8192) return "";
        var text = new System.Text.StringBuilder();
        for (int n = root + 1; n < tree[root].Next;)
        {
            if (tree[n].Extra) { n = tree[n].Next; continue; }
            if (Kind(n) is "string_literal" or "raw_string_literal" or "char_literal")
            {
                text.Append('#');
                n = tree[n].Next;
                continue;
            }
            if (tree[n].Next == n + 1) text.Append(Text(n));
            n++;
        }
        return text.ToString();
    }

}
