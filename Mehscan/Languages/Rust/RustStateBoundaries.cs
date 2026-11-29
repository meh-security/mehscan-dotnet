namespace Mehscan;

internal sealed partial class RustDocument
{
    private const string SharedStateRule = "rust-shared-state-limit-review-marker";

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
            !loadDefinition.Document.ReadsRow(loadDefinition.Node, 0) ||
            !saveDefinition.Document.WritesRow(saveDefinition.Node)) return;

        var support = new Dictionary<string, SourceMatch>(StringComparer.Ordinal)
        {
            ["state_model_definition"] = owner.Document.Match(owner.Node),
            ["state_load_definition"] = loadDefinition.Document.Match(loadDefinition.Node),
            ["persistence_definition"] = saveDefinition.Document.Match(saveDefinition.Node)
        };
        AddEvidence(persist.Node, SharedStateRule, "sensitive_operation", "resource_access",
            Operands(("operation", persist.Function), ("shared_state_effect", persist.Node), ("current_value", row.Site),
                ("limit_check", check), ("derived_value", mutation)), ["CWE-362"],
            ["review-admission-marker", "review-invariant:shared-state-limit-enforcement", "source-owned-state-effect"],
            "medium", "mehscan Rust shared-state relationship 1", 1, null, support);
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

    private bool ReadsRow(int definition, int depth)
    {
        if (depth >= 3) return false;
        if (HasRowMacro(definition, write: false)) return true;
        foreach (var call in CallsIn(definition))
        {
            if (call.Method is "first" or "get_result" && call.TypeArguments >= 0 &&
                Children(call.TypeArguments).FirstOrDefault(-1) is >= 0 and var type &&
                ModelFromType(type, 0) == ResultModel(definition) && CallPath(call).Length > 0 &&
                HasDieselImport(call.Node)) return true;
            if (call.Receiver < 0 && CallDefinition(call) is {} helper && helper.Document.ResultModel(helper.Node) == ResultModel(definition) &&
                helper.Document.ReadsRow(helper.Node, depth + 1)) return true;
        }
        return false;
    }

    private bool WritesRow(int definition)
    {
        if (HasRowMacro(definition, write: true)) return true;
        foreach (var write in CallsIn(definition))
        {
            if (write.Method != "execute" || Site(Unwrap(write.Receiver)) is not { Method: "set" } set ||
                Kind(Unwrap(set.Arg(0))) != "self" || !CallPath(Site(Unwrap(set.Receiver))).Equals("diesel::update", StringComparison.Ordinal)) continue;
            return true;
        }
        return false;
    }

    private bool HasDieselImport(int site) =>
        imports.Values.Any(items => items.Any(import => import.Path.StartsWith("diesel::", StringComparison.Ordinal) && Inside(site, import.Scope)));

    private bool HasRowMacro(int definition, bool write)
    {
        // An opaque macro can witness the source relationship. Execution and
        // transaction semantics are left to the review packet.
        foreach (int node in Within(Field(definition, "body"), "macro_invocation"))
        {
            string text = TokenShape(Children(node).LastOrDefault(-1));
            if (write)
            {
                if (text.Contains("diesel::update(", StringComparison.Ordinal) && text.Contains(".set(self)", StringComparison.Ordinal) &&
                    text.Contains(".execute(", StringComparison.Ordinal)) return true;
            }
            else if (text.Contains("::table", StringComparison.Ordinal) && text.Contains(".filter(", StringComparison.Ordinal) &&
                (text.Contains(".first::<", StringComparison.Ordinal) || text.Contains(".get_result::<", StringComparison.Ordinal))) return true;
        }
        return false;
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
