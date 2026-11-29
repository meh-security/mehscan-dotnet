namespace Mehscan;

internal sealed partial class NativeDocument
{
    private bool CursorWithinTotal(FunctionSites sites, int body, int cursor, int total, int before, int depth = 0)
    {
        if (depth >= 4) return false;
        foreach (int branch in Within(body, "if_statement"))
        {
            if (branch >= before) break;
            if (!RejectGuard(branch, before) || !StableDuring(sites, cursor, branch, before) ||
                !StableDuring(sites, total, branch, before)) continue;
            int condition = Unwrap(Field(branch, "condition"));
            if (SameLocal(CompareLimit(condition, cursor), total)) return true;

            int initial = LocalInitializer(sites, cursor, requireStable: false);
            if (initial < 0 || !Covers(initial, branch) || !Dominates(initial, branch) ||
                !StableDuring(sites, cursor, initial, branch) || MatchingUnsignedType(cursor, total) == null ||
                !Unsigned(Unwrap(Field(initial, "value")), out ulong value) || value > ushort.MaxValue) continue;
            if (LiteralCursorCheck(condition, total, value)) return true;
        }

        string? type = MatchingUnsignedType(cursor, total);
        if (type == null) return false;
        for (int i = sites.Changes.Count - 1; i >= 0; i--)
        {
            int update = sites.Changes[i];
            if (update >= before || !Applicable(update)) continue;
            if (!SameLocal(Field(update, Kind(update) == "update_expression" ? "argument" : "left"), cursor)) continue;
            int addend = Unwrap(Field(update, "right"));
            if (!Is(Field(update, "operator"), "+="u8) || UnsignedCursorType(addend) != type ||
                !Covers(update, before) || !Dominates(update, before) || !StableDuring(sites, cursor, update, before) ||
                !StableDuring(sites, total, update, before)) return false;
            foreach (int branch in Within(body, "if_statement"))
            {
                if (branch >= update) break;
                int remaining = Unwrap(CompareLimit(Unwrap(Field(branch, "condition")), addend));
                if (!Is(Field(remaining, "operator"), "-"u8) || !SameLocal(Field(remaining, "left"), total) ||
                    !SameLocal(Field(remaining, "right"), cursor) || !RejectGuard(branch, update) ||
                    !StableDuring(sites, cursor, branch, update) || !StableDuring(sites, total, branch, update) ||
                    !StableDuring(sites, addend, branch, update)) continue;
                if (CursorWithinTotal(sites, body, cursor, total, branch, depth + 1)) return true;
            }
            return false;
        }
        return false;
    }

    private bool LiteralCursorCheck(int condition, int total, ulong value)
    {
        int lhs = Unwrap(Field(condition, "left")), rhs = Unwrap(Field(condition, "right"));
        int op = Field(condition, "operator");
        return SameLocal(lhs, total) && Is(op, "<"u8) && Unsigned(rhs, out ulong right) && right == value ||
            SameLocal(rhs, total) && Is(op, ">"u8) && Unsigned(lhs, out ulong left) && left == value;
    }

    private string? MatchingUnsignedType(int cursor, int total) =>
        UnsignedCursorType(cursor) is {} type && UnsignedCursorType(total) == type ? type : null;

    private string? UnsignedCursorType(int node)
    {
        if (!IntegerType(node, out int type, out int declaration) || Flag(declaration, "volatile"u8)) return null;
        return Text(type) switch
        {
            "unsigned" or "unsigned int" => "unsigned int",
            "unsigned long" or "unsigned long int" => "unsigned long",
            "unsigned long long" or "unsigned long long int" => "unsigned long long",
            _ => null
        };
    }

    private bool StableDuring(FunctionSites sites, int node, int from, int until) =>
        Unchanged(sites, node, from, until) && NoCallCanChange(sites, node, from, until);
}
