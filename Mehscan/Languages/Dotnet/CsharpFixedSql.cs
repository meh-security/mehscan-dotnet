namespace Mehscan;

internal sealed partial class CsharpDocument
{
    internal const string FixedSqlTextProof = "fixed_csharp_sql_text";
    internal const string SqlOperandResearchTag = "csharp-query:unresolved-operand-origin";
    private HashSet<int>? fixedSqlHelpers;

    private int SqlExpression(int node)
    {
        while (Kind(node) is "argument" or "parenthesized_expression")
        {
            int name = tree.Field(node, "name");
            node = SingleOrDefaultWhenOne(Named(node), n => n != name && Kind(n) != "comment");
        }
        return node;
    }

    private bool FixedSqlText(int expression)
    {
        int budget = 512;
        return FixedSqlText(expression, 48, ref budget);
    }

    private bool FixedSqlText(int expression, int depth, ref int budget)
    {
        int n = SqlExpression(expression);
        if (n < 0 || tree[n].HasError || tree[n].Missing || depth == 0 || --budget < 0) return false;
        depth--;
        switch (Kind(n))
        {
            case "string_literal" or "verbatim_string_literal" or "raw_string_literal" or "character_literal":
                return true;
            case "binary_expression" when Text(tree.Field(n, "operator")) == "+":
                return FixedSqlText(tree.Field(n, "left"), depth, ref budget) && FixedSqlText(tree.Field(n, "right"), depth, ref budget);
            case "conditional_expression":
                return FixedSqlText(tree.Field(n, "consequence"), depth, ref budget) && FixedSqlText(tree.Field(n, "alternative"), depth, ref budget);
            case "switch_expression":
                bool arm = false;
                foreach (int child in Children(n, "switch_expression_arm"))
                {
                    if (!FixedSqlText(Named(child).LastOrDefault(c => Kind(c) != "comment", -1), depth, ref budget)) return false;
                    arm = true;
                }
                return arm;
            case "interpolated_string_expression":
                foreach (int hole in Children(n, "interpolation"))
                {
                    // Only string and character values with no formatting are evaluated.
                    int part = SingleOrDefaultWhenOne(Named(hole), c => Kind(c) is not ("interpolation_brace" or "comment"));
                    if (!FixedSqlText(part, depth, ref budget)) return false;
                }
                return true;
            case "identifier" or "member_access_expression":
                return FixedSqlText(SqlValueInitializer(n), depth, ref budget);
            case "invocation_expression":
                int function = tree.Field(n, "function");
                if (ArgumentValues(n).Any()) return false;
                if (Name(function) == "ToString" && FixedSqlBuilder(tree.Field(function, "expression"), depth, ref budget)) return true;
                return FixedSqlHelper(SqlHelperTarget(n, function), depth, ref budget);
            default:
                return false;
        }
    }

    private int SqlValueInitializer(int use)
    {
        if (Kind(use) == "identifier" && SqlLocalDeclaration(use) is int local && local >= 0)
            return (SqlBuiltInText(tree.Field(tree[local].Parent, "type")) || Text(tree.Field(tree[local].Parent, "type")) == "var") &&
                SqlBindingUnchanged(local, FlowScope(local)) ? Initializer(local) : -1;

        int owner = DbOwner(use);
        if (owner < 0) return -1;
        string name = Kind(use) == "identifier" ? Text(use) : Name(use);
        if (!Identifier(name)) return -1;
        bool qualified = Kind(use) == "member_access_expression";
        int qualifier = tree.Field(use, "expression");
        if (qualified && Text(qualifier) != "this" && !SqlOwnTypeQualifier(owner, qualifier)) return -1;
        foreach (int decl in ReceiverDeclarations(name))
        {
            if (DbOwner(decl) != owner || Kind(decl) != "variable_declarator" || Kind(tree[tree[decl].Parent].Parent) != "field_declaration") continue;
            int field = tree[tree[decl].Parent].Parent;
            if (!SqlBuiltInText(tree.Field(tree[decl].Parent, "type")) || SqlConditionalDeclaration(decl) ||
                !qualified && SqlMayBeShadowed(owner, name, decl)) return -1;
            if (Modifier(field, "const") || Modifier(field, "readonly") && !Modifier(owner, "partial") && SqlBindingUnchanged(decl, owner))
                return Initializer(decl);
            return -1;
        }
        return -1;
    }

    private int SqlStableLocalInitializer(int use)
    {
        if (Kind(use) != "identifier" || SqlLocalDeclaration(use) is not (>= 0 and var local) || !SqlBindingUnchanged(local, FlowScope(local))) return -1;
        int initializer = Initializer(local);
        return initializer == tree.Field(local, "name") ? -1 : initializer;
    }

    private int SqlLocalDeclaration(int use)
    {
        string name = Text(use);
        int scope = FlowScope(use);
        if (!Identifier(name) || !DatabaseIndex().Events.TryGetValue((scope, name), out var declarations)) return -1;
        int selected = -1;
        foreach (int n in declarations)
        {
            if (Kind(n) != "variable_declarator" || tree[n].End > tree[use].Start ||
                !DatabaseLocalVisible(n, use) || SqlConditionalDeclaration(n)) continue;
            if (selected >= 0 || Kind(tree.Field(tree[n].Parent, "type")) == "ref_type") return -1;
            selected = n;
        }
        return selected;
    }

    private bool SqlBindingUnchanged(int declaration, int scope)
    {
        int name = tree.Field(declaration, "name");
        if (!DatabaseIndex().Identifiers.TryGetValue(Text(name), out var uses)) return true;
        foreach (int use in uses)
        {
            if (use == name || use < scope || use >= tree[scope].Next) continue;
            foreach (int n in tree.Ancestors(use))
            {
                string kind = Kind(n);
                if (kind == "assignment_expression" && SqlContains(tree.Field(n, "left"), use) || kind is "ref_expression" or "fixed_statement") return false;
                if (kind == "argument" && tree.Children(n).Any(c => Kind(c) is "ref" or "out" or "in")) return false;
                if (n == scope || kind is "expression_statement" or "local_declaration_statement" or "return_statement") break;
            }
        }
        return true;
    }

    private bool SqlMayBeShadowed(int owner, string name, int except = -1) =>
        ReceiverDeclarations(name).Any(n => n != except && DbOwner(n) == owner) ||
        DatabaseIndex().Identifiers.TryGetValue(name, out var uses) && uses.Any(n => DbOwner(n) == owner &&
            Kind(tree[n].Parent) is "declaration_pattern" or "var_pattern" or "single_variable_designation" or "declaration_expression" or "foreach_statement") ||
        DatabaseIndex().ImplicitParameters.Contains(name);

    private bool SqlOwnTypeQualifier(int owner, int use) => Kind(use) == "identifier" && Text(use) == Name(owner) &&
        !Bases(owner).Any() && !Modifier(owner, "partial") && !SqlMayBeShadowed(owner, Text(use));

    private bool SqlConditionalDeclaration(int node) => tree.Ancestors(node).Any(n => Kind(n).StartsWith("preproc_", StringComparison.Ordinal));

    private bool SqlBuiltInText(int type) => Text(type) is "string" or "string?" or "char" or "global::System.String" or "global::System.Char";

    private bool SqlContains(int container, int node) => container >= 0 && container <= node && node < tree[container].Next;

    private static int SingleOrDefaultWhenOne(IEnumerable<int> nodes, Func<int, bool> match)
    {
        int selected = -1;
        foreach (int node in nodes)
        {
            if (!match(node)) continue;
            if (selected >= 0) return -1;
            selected = node;
        }
        return selected;
    }

    private int SqlHelperTarget(int call, int fn)
    {
        int owner = DbOwner(call);
        if (owner < 0 || Modifier(owner, "partial")) return -1;
        string name;
        bool staticOnly = false;
        if (Kind(fn) == "identifier")
        {
            name = Text(fn);
            if (SqlMayBeShadowed(owner, name) || tree.Ancestors(call).Any(a => Kind(a) == "block" &&
                Children(a, "local_function_statement").Any(f => Name(f) == name))) return -1;
        }
        else if (Kind(fn) == "member_access_expression" && Kind(tree.Field(fn, "name")) == "identifier")
        {
            name = Name(fn);
            int receiver = tree.Field(fn, "expression");
            if (Text(receiver) != "this" && !(staticOnly = SqlOwnTypeQualifier(owner, receiver))) return -1;
        }
        else return -1;

        if (!DatabaseIndex().Members.TryGetValue((owner, name), out var members)) return -1;
        int method = SingleOrDefaultWhenOne(members, n => Kind(n) == "method_declaration" && !Parameters(n).Any() &&
            !Children(n, "type_parameter_list").Any());
        if (method < 0 || tree[method].HasError || SqlConditionalDeclaration(method) ||
            !SqlBuiltInText(tree.Field(method, "returns")) ||
            Modifier(method, "virtual") || Modifier(method, "override") || Modifier(method, "abstract") ||
            staticOnly && !Modifier(method, "static")) return -1;
        return method;
    }

    private bool FixedSqlHelper(int method, int depth, ref int budget)
    {
        if (method < 0) return false;
        if (fixedSqlHelpers?.Contains(method) == true) return true;
        int body = tree.Field(method, "body");
        if (body < 0) body = Children(method, "arrow_expression_clause").FirstOrDefault(-1);
        bool fixedReturn = false;
        if (Kind(body) == "arrow_expression_clause") fixedReturn = FixedSqlText(Named(body).FirstOrDefault(-1), depth, ref budget);
        else if (Kind(body) == "block")
            for (int n = body + 1; n < tree[body].Next; n++)
            {
                if (Callable(Kind(n)) || Kind(n) == "anonymous_method_expression") { n = tree[n].Next - 1; continue; }
                if (Kind(n) != "return_statement") continue;
                if (!FixedSqlText(Named(n).FirstOrDefault(-1), depth, ref budget)) return false;
                fixedReturn = true;
            }
        if (fixedReturn) (fixedSqlHelpers ??= []).Add(method);
        return fixedReturn;
    }

    private bool FixedSqlBuilder(int receiver, int depth, ref int budget)
    {
        receiver = SqlExpression(receiver);
        if (depth == 0 || --budget < 0) return false;
        if (Kind(receiver) == "object_creation_expression") return FixedSqlBuilderCreation(receiver, depth, ref budget);
        if (Kind(receiver) == "invocation_expression" && SqlAppend(receiver, depth, ref budget, out int root))
            return FixedSqlBuilder(root, depth - 1, ref budget);
        if (Kind(receiver) != "identifier" || SqlLocalDeclaration(receiver) is not (>= 0 and var local) ||
            !FixedSqlBuilderCreation(Initializer(local), depth, ref budget)) return false;
        string type = Text(tree.Field(tree[local].Parent, "type"));
        if (type != "var" && !TypeIs(type, "System.Text.StringBuilder")) return false;

        int scope = FlowScope(local), name = tree.Field(local, "name");
        var uses = DatabaseIndex().Identifiers[Text(name)];
        foreach (int use in uses)
        {
            if (use <= name || use >= tree[scope].Next) continue;
            if (FlowScope(use) != scope || !DatabaseLocalVisible(local, use) || InSqlBuilderLoop(use, local)) return false;
            int member = tree[use].Parent, call = tree[member].Parent;
            if (Kind(member) != "member_access_expression" || tree.Field(member, "expression") != use ||
                Kind(call) != "invocation_expression" || tree.Field(call, "function") != member) return false;
            // Each append result is discarded or stays in the same chain through ToString.
            while (SqlAppend(call, depth, ref budget, out _))
            {
                int parent = tree[call].Parent;
                if (Kind(parent) == "expression_statement") { call = parent; break; }
                if (Kind(parent) != "member_access_expression" || tree.Field(parent, "expression") != call) return false;
                call = tree[parent].Parent;
            }
            if (Kind(call) != "expression_statement" && (Kind(call) != "invocation_expression" ||
                Name(tree.Field(call, "function")) != "ToString" || ArgumentValues(call).Any())) return false;
        }
        return true;
    }

    private bool SqlAppend(int call, int depth, ref int budget, out int receiver)
    {
        int fn = tree.Field(call, "function");
        receiver = tree.Field(fn, "expression");
        return receiver >= 0 && Name(fn) == "Append" && ArgumentValues(call).ToArray() is [int argument] &&
            FixedSqlText(argument, depth, ref budget);
    }

    private bool InSqlBuilderLoop(int use, int declaration) => tree.Ancestors(use).TakeWhile(n => !SqlContains(n, declaration)).Any(n =>
        Kind(n) is "for_statement" or "foreach_statement" or "while_statement" or "do_statement");

    private bool FixedSqlBuilderCreation(int creation, int depth, ref int budget)
    {
        if (Kind(creation) != "object_creation_expression" ||
            !TypeIs(Text(tree.Field(creation, "type")), "System.Text.StringBuilder") || tree.Field(creation, "initializer") >= 0) return false;
        return ArgumentValues(creation).ToArray() switch
        {
            [] => true,
            [int value] => FixedSqlText(value, depth, ref budget),
            _ => false
        };
    }
}
