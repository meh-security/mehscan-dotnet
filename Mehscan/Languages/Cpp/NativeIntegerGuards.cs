namespace Mehscan;

internal sealed partial class NativeDocument
{
    private bool Unsigned(int node, out ulong result) => IntegerLiteral(node, out result, out _);

    private bool IntegerLiteral(int node, out ulong value, out bool definitelySigned)
    {
        value = 0;
        definitelySigned = false;
        if (node < 0) return false;
        return ParseIntegerLiteral(tree.Text(node), out value, out definitelySigned);
    }

    private static bool ParseIntegerLiteral(ReadOnlySpan<byte> token, out ulong value, out bool definitelySigned)
    {
        value = 0;
        definitelySigned = false;
        token = token.Trim(" \t\r\n"u8);
        int end = token.Length;
        while (end > 0 && token[end - 1] is (byte)'u' or (byte)'U' or (byte)'l' or (byte)'L') end--;
        if (end == 0 || token.Length - end > 3) return false;
        Span<byte> suffix = stackalloc byte[token.Length - end];
        for (int i = 0; i < suffix.Length; i++) suffix[i] = (byte)(token[end + i] | 0x20);
        if (!suffix.IsEmpty && !suffix.SequenceEqual("u"u8) && !suffix.SequenceEqual("l"u8) &&
            !suffix.SequenceEqual("ll"u8) && !suffix.SequenceEqual("ul"u8) && !suffix.SequenceEqual("lu"u8) &&
            !suffix.SequenceEqual("ull"u8) && !suffix.SequenceEqual("llu"u8)) return false;
        var digits = token[..end];
        int radix = 10;
        if (digits.Length > 1 && digits[0] == '0')
        {
            radix = (digits[1] | 0x20) switch { 'x' => 16, 'b' => 2, _ => 8 };
            if (radix != 8) digits = digits[2..];
        }
        if (digits.IsEmpty) return false;
        bool afterDigit = false;
        foreach (byte c in digits)
        {
            if (c == '\'' && afterDigit) { afterDigit = false; continue; }
            int digit = c is >= (byte)'0' and <= (byte)'9' ? c - '0' : (c | 0x20) - 'a' + 10;
            if (digit < 0 || digit >= radix || c is not (>= (byte)'0' and <= (byte)'9' or >= (byte)'a' and <= (byte)'f' or >= (byte)'A' and <= (byte)'F') ||
                value > (ulong.MaxValue - (uint)digit) / (uint)radix) return false;
            value = value * (uint)radix + (uint)digit;
            afterDigit = true;
        }
        // Decimal tokens without a U suffix choose signed types. For other bases,
        // require a value which fits the minimum guaranteed signed width.
        ulong signedMax = radix == 10 || suffix.SequenceEqual("ll"u8) ? (ulong)long.MaxValue :
            suffix.SequenceEqual("l"u8) ? (ulong)int.MaxValue : (ulong)short.MaxValue;
        definitelySigned = !suffix.Contains((byte)'u') && value <= signedMax;
        return afterDigit;
    }

    private int FindCopyGuard(FunctionSites sites, int body, int input, int declaration, int use, ulong amount, bool signed)
    {
        if (Flow.At(use).State != "reachable") return -1;
        foreach (int branch in Within(body, "if_statement"))
        {
            if (branch >= use) break;
            if (branch <= declaration || Function(branch) != Function(use) || !Applicable(branch) ||
                !CopyGuardStable(sites, input, branch, use)) continue;
            int condition = Field(branch, "condition");
            if (Inside(use, Field(branch, "consequence")) &&
                MinimumTest(condition, input, amount, signed, positive: true)) return condition;
            if (RejectGuard(branch, use) && MinimumTest(condition, input, amount, signed, positive: false))
                return condition;
        }
        return -1;
    }

    private bool CopyGuardStable(FunctionSites sites, int input, int check, int use)
    {
        if (!Covers(check, use) || !StableDuring(sites, input, check, use)) return false;
        for (int loop = Loop(use); loop >= 0 && !Inside(check, loop); loop = Loop(loop))
        {
            if (!StableDuring(sites, input, use, tree[loop].Next)) return false;
            int update = Field(loop, "update");
            if (update >= 0 && !StableDuring(sites, input, update - 1, tree[update].Next)) return false;
        }
        return true;
    }

    private bool MinimumTest(int node, int input, ulong amount, bool signed, bool positive, int depth = 0)
    {
        if (depth >= 8) return false;
        node = Unwrap(node);
        if (!signed && amount == 1)
        {
            if (positive && SameLocal(node, input)) return true;
            if (!positive && Kind(node) == "unary_expression" && Is(Field(node, "operator"), "!"u8) &&
                SameLocal(Field(node, "argument"), input)) return true;
        }
        if (Kind(node) != "binary_expression") return false;
        int left = Unwrap(Field(node, "left")), right = Unwrap(Field(node, "right")), op = Field(node, "operator");
        if (Is(op, positive ? "&&"u8 : "||"u8))
            return MinimumTest(left, input, amount, signed, positive, depth + 1) || MinimumTest(right, input, amount, signed, positive, depth + 1);
        bool swapped = !SameLocal(left, input) && SameLocal(right, input);
        if (swapped) (left, right) = (right, left);
        if (!SameLocal(left, input) || !IntegerLiteral(right, out ulong bound, out bool literalSigned) || signed && !literalSigned) return false;
        if (!signed && amount == 1 && bound == 0 && Is(op, positive ? "!="u8 : "=="u8)) return true;
        return Is(op, (positive, swapped) switch { (true, false) => ">="u8, (true, true) => "<="u8,
            (false, false) => "<"u8, _ => ">"u8 }) && bound >= amount ||
            Is(op, (positive, swapped) switch { (true, false) => ">"u8, (true, true) => "<"u8,
            (false, false) => "<="u8, _ => ">="u8 }) && bound >= amount - 1;
    }
}
