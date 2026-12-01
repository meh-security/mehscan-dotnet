namespace Mehscan;

internal sealed partial class PhpDocument
{
    private OperandFact? OutputOrigin(int operand)
    {
        int budget = 48;
        var (node, kind) = FindOutputOrigin(operand, operand, 7, ref budget);
        return node < 0 ? null : new("content", "local_operand_origin", Locate(node), kind!,
            ["reaching_write_and_transform_chain", "writer_actor_and_controls"]);
    }

    private (int Node, string? Kind) FindOutputOrigin(int node, int at, int depth, ref int budget)
    {
        node = Unwrap(node);
        if (node < 0 || depth == 0 || --budget < 0) return (-1, null);
        string syntax = Kind(node);
        if (inputs.ContainsKey(node)) return (node, "request_producer");
        if (NativeStoredReader(node)) return (node, "stored_data_read");
        foreach (int input in OperandInputs(node, at))
        {
            var origin = FindOutputOrigin(input, input, depth - 1, ref budget);
            if (origin.Node >= 0) return origin;
        }
        if (syntax == "variable_name")
        {
            var (site, found) = LastWrite(node, at);
            if (!found)
                return FunctionArgumentOrigin(node, at, depth, ref budget);
            string variable = Text(node);
            if (tree[site].End > tree[at].Start || IncludesBetween(site, at).Any() || PassedBetween(variable, site, at) ||
                Kind(Field(site, "left")) != "variable_name") return (-1, null);
            if (StableAppend(node, site, at))
            {
                var appended = FindOutputOrigin(Field(site, "right"), Field(site, "right"), depth - 1, ref budget);
                return appended.Node >= 0 ? appended : FindOutputOrigin(node, site, depth - 1, ref budget);
            }
            // A short conditional write can leave an earlier producer live. Stop at
            // loops, references and other uncertain writes rather than skipping them.
            if (Kind(site) == "assignment_expression" && tree.Ancestors(site).TakeWhile(parent => parent != Scope(at))
                .Any(parent => Kind(parent) is "if_statement" or "else_clause" or "else_if_clause"))
            {
                var arm = FindOutputOrigin(Field(site, "right"), Field(site, "right"), depth - 1, ref budget);
                return arm.Node >= 0 ? arm : FindOutputOrigin(node, site, depth - 1, ref budget);
            }
        }
        if (syntax == "member_access_expression")
            return FindOutputOrigin(Field(node, "object"), Field(node, "object"), depth - 1, ref budget);
        if (syntax == "function_call_expression" && Resolve(Field(node, "function"), true, allowOwned: true) is {} name &&
            project.Declaration(name, true) is {} helper && helper.Document == this && Valid(helper.Node) &&
            Arguments(node) != null && Field(helper.Node, "body") is >= 0 and var body &&
            Children(body).LastOrDefault(-1) is >= 0 and var statement && Kind(statement) == "return_statement")
        {
            int returned = First(statement);
            return FindOutputOrigin(returned, returned, depth - 1, ref budget);
        }
        return (-1, null);
    }

    private (int Node, string? Kind) FunctionArgumentOrigin(int node, int at, int depth, ref int budget)
    {
        int owner = Scope(at);
        if (Kind(owner) != "function_definition" || FieldText(owner, "name") is not { Length: > 0 } shortName ||
            Parameter(owner, Text(node), out int position) < 0 || PassedBetween(Text(node), owner, at)) return (-1, null);
        string name = Qualified(namespaces[owner].Name, shortName);
        if (project.Declaration(name, true) != new Reference(this, owner)) return (-1, null);
        foreach (int call in calls)
        {
            if (Kind(call) != "function_call_expression" || Scope(call) == owner ||
                !FieldText(call, "function").Equals(shortName, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Resolve(Field(call, "function"), true, allowOwned: true), name, StringComparison.OrdinalIgnoreCase) ||
                Arguments(call) is not {} args || args.Length <= position) continue;
            var origin = FindOutputOrigin(args[position], args[position], depth - 1, ref budget);
            if (origin.Node >= 0) return origin;
            if (budget < 0) break;
        }
        return (-1, null);
    }

    private bool NativeStoredReader(int node)
    {
        if (Kind(node) == "function_call_expression")
            return ExactBuiltin(node) is "file_get_contents" or "mysqli_fetch_assoc" or "mysqli_fetch_array" or "mysqli_fetch_row" or
                "mysqli_fetch_object" or "mysqli_fetch_column" or "pg_fetch_assoc" or "pg_fetch_array" or "pg_fetch_result";
        if (Kind(node) != "member_call_expression") return false;
        string method = FieldText(node, "name").ToLowerInvariant();
        if (method is not ("fetch" or "fetchall" or "fetchcolumn" or "fetchobject" or "fetcharray")) return false;
        string? receiver = BoundType(Field(node, "object"), node);
        return receiver is "pdostatement" or "sqlite3result" && !project.IsClass(receiver);
    }
}
