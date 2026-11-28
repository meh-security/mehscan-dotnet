namespace Mehscan;

internal sealed partial class JavaDocument
{
    internal const string FixedSqlTextProof = "fixed_java_sql_text";
    private readonly HashSet<int> fixedSqlHelpers = [];
    private HashSet<(int Method, string Name)>? sqlShadowNames;

    private void RecordSqlShadow(int declaration, int name)
    {
        if (Kind(name) == "identifier") (sqlShadowNames ??= []).Add((Method(declaration), Text(name)));
    }

    private bool SqlNameCanBeShadowed(int use) => Kind(use) == "identifier" &&
        sqlShadowNames?.Contains((Method(use), Text(use))) == true;

    private bool FixedSqlText(int expression)
    {
        int budget = 768;
        return FixedSqlText(expression, 64, ref budget);
    }

    private bool FixedSqlText(int expression, int depth, ref int budget)
    {
        if (--budget < 0 || depth == 0 || !Valid(expression)) return false;
        int n = Unwrap(expression);
        depth--;
        switch (Kind(n))
        {
            case "string_literal":
                return !Named(n).Any(child => Kind(child) == "string_interpolation");
            case "character_literal" or "decimal_integer_literal" or "hex_integer_literal" or "binary_integer_literal" or
                "octal_integer_literal" or "decimal_floating_point_literal" or "hex_floating_point_literal" or "true" or "false":
                return true;
            case "binary_expression" when FieldText(n, "operator") == "+":
                return FixedSqlText(Field(n, "left"), depth, ref budget) && FixedSqlText(Field(n, "right"), depth, ref budget);
            case "ternary_expression":
                return FixedSqlText(Field(n, "consequence"), depth, ref budget) && FixedSqlText(Field(n, "alternative"), depth, ref budget);
            case "identifier" or "field_access":
                return SqlBinding(n) is {} binding && FixedSqlText(SqlInitializer(binding), depth, ref budget);
            case "method_invocation" when Args(n).Length == 0:
                return Operation(n) == "toString" && FixedSqlBuilder(Receiver(n), depth, ref budget) ||
                    FixedSqlHelper(SqlHelperTarget(n), depth, ref budget);
            default:
                return false;
        }
    }

    private Binding? SqlBinding(int use)
    {
        int owner = SqlOwner(use);
        if (owner < 0 || SqlNameCanBeShadowed(use) || Lookup(use) is not {} binding || owner != SqlOwner(binding.Name) || !Valid(tree[binding.Name].Parent))
            return null;
        if (!binding.IsField) return Method(use) == Method(binding.Name) && !writes.ContainsKey(binding.Name) ? binding : null;
        return Contains(binding.Scope, use) && SqlModifier(tree[tree[binding.Name].Parent].Parent, "final") ? binding : null;
    }

    private int SqlInitializer(Binding binding)
    {
        if (!writes.TryGetValue(binding.Name, out var assignments)) return binding.Value;
        if (!binding.IsField || binding.Value >= 0 || assignments is not [int assignment] || FieldText(assignment, "operator") != "=") return -1;
        // A blank final field can be proved when its sole write is in its own constructor.
        int owner = SqlOwner(binding.Name), constructor = Method(assignment);
        return Kind(constructor) == "constructor_declaration" && SqlOwner(constructor) == owner &&
            Kind(tree[assignment].Parent) == "expression_statement" && tree[tree[assignment].Parent].Parent == Field(constructor, "body")
            ? Field(assignment, "right") : -1;
    }

    private int SqlOwner(int n) => Ancestor(n, kind => kind is "class_body" or "interface_body" or "enum_body") is int body && body >= 0 &&
        TypeDeclaration(Kind(tree[body].Parent)) ? tree[body].Parent : -1;

    private bool SqlModifier(int declaration, string modifier)
    {
        int modifiers = Named(declaration).FirstOrDefault(n => Kind(n) == "modifiers", -1);
        return tree.Children(modifiers).Any(n => Kind(n) == modifier);
    }

    private int SqlLexicalType(string name, int use)
    {
        if (name.Length == 0 || name.Contains('.') || localTypeNames.Contains(name) || SqlOwner(use) < 0) return -1;
        for (int owner = SqlOwner(use); owner >= 0; owner = SqlOwner(owner))
        {
            if (FieldText(owner, "name") == name) return owner;
            int member = Named(Field(owner, "body")).FirstOrDefault(n => TypeDeclaration(Kind(n)) && FieldText(n, "name") == name, -1);
            if (member >= 0) return member;
            // An inherited member type can hide a name from the surrounding declaration.
            if (SqlInheritedNames(owner)) return -1;
        }
        return Named(0).FirstOrDefault(n => TypeDeclaration(Kind(n)) && FieldText(n, "name") == name, -1);
    }

    private bool SqlInheritedNames(int owner)
    {
        foreach (int clause in Named(owner).Where(n => Kind(n) is "superclass" or "super_interfaces" or "extends_interfaces"))
        foreach (int type in Named(clause).SelectMany(n => Kind(n) == "type_list" ? Named(n) : [n]))
            if (!TypeAny(Text(type), ["java.lang.Object", "org.springframework.jdbc.core.RowMapper"], type)) return true;
        return false;
    }

    private int SqlHelperTarget(int call)
    {
        int receiver = Receiver(call), owner;
        bool exactInstance = false, typeQualifier = false;
        if (receiver < 0 || Kind(receiver) == "this") owner = SqlOwner(call);
        else if (SqlBinding(receiver) is {} binding)
        {
            string declared = Text(binding.Type);
            owner = SqlLexicalType(declared, binding.Type);
            int initializer = SqlInitializer(binding);
            if (Kind(initializer) == "object_creation_expression" && !Named(initializer).Any(n => Kind(n) == "class_body"))
            {
                int allocated = SqlLexicalType(FieldText(initializer, "type"), initializer);
                if (declared == "var") owner = allocated;
                exactInstance = owner >= 0 && allocated == owner;
            }
        }
        else if (Kind(receiver) == "identifier" && !SqlNameCanBeShadowed(receiver) && Lookup(receiver) == null)
        {
            for (int context = SqlOwner(call); context >= 0; context = SqlOwner(context))
                if (SqlInheritedNames(context)) return -1;
            owner = SqlLexicalType(Text(receiver), receiver);
            typeQualifier = true;
        }
        else return -1;

        if (owner < 0 || !Valid(owner) || Kind(owner) != "class_declaration") return -1;
        string name = Operation(call);
        int resolved = -1;
        foreach (int method in Named(Field(owner, "body")))
        {
            if (Kind(method) != "method_declaration" || FieldText(method, "name") != name || Parameters(method).Any()) continue;
            if (resolved >= 0) return -1;
            resolved = method;
        }
        if (!Valid(resolved) || !TypeMatches(FieldText(resolved, "type"), "java.lang.String", resolved)) return -1;
        if (SqlModifier(resolved, "static"))
            return typeQualifier || receiver < 0 || Kind(receiver) == "this" ? resolved : -1;
        if (typeQualifier) return -1;
        return exactInstance || SqlModifier(owner, "final") || SqlModifier(resolved, "final") || SqlModifier(resolved, "private") ? resolved : -1;
    }

    private bool FixedSqlHelper(int method, int depth, ref int budget)
    {
        if (method < 0 || depth == 0 || budget < 0) return false;
        if (fixedSqlHelpers.Contains(method)) return true;
        int body = Field(method, "body");
        if (!Valid(body)) return false;
        bool sawReturn = false;
        for (int n = body + 1; n < tree[body].Next; n++)
        {
            if (Kind(n) is "lambda_expression" or "class_body" || TypeDeclaration(Kind(n)))
            {
                n = tree[n].Next - 1;
                continue;
            }
            if (Kind(n) != "return_statement") continue;
            if (!FixedSqlText(Named(n).FirstOrDefault(-1), depth, ref budget)) return false;
            sawReturn = true;
        }
        if (sawReturn) fixedSqlHelpers.Add(method);
        return sawReturn;
    }

    private bool FixedSqlBuilder(int receiver, int depth, ref int budget)
    {
        receiver = Unwrap(receiver);
        if (Kind(receiver) == "object_creation_expression") return FixedBuilderCreation(receiver, depth, ref budget);
        if (Operation(receiver) == "append" && Args(receiver) is [int value] && depth > 0)
            return FixedSqlText(value, depth - 1, ref budget) && FixedSqlBuilder(Receiver(receiver), depth - 1, ref budget);
        if (Kind(receiver) != "identifier" || SqlBinding(receiver) is not { IsField: false } binding ||
            !FixedBuilderCreation(binding.Value, depth, ref budget)) return false;

        string name = Text(binding.Name);
        for (int n = tree[binding.Name].Next; n < tree[binding.Scope].Next; n++)
        {
            if (Kind(n) != "identifier" || Text(n) != name || Lookup(n) != binding) continue;
            int call = tree[n].Parent;
            if (Receiver(call) != n || Method(call) != Method(receiver) || RepeatedSqlBuilderUse(call, binding.Scope)) return false;
            while (Operation(call) == "append" && Args(call) is [int appended] && FixedSqlText(appended, depth, ref budget))
            {
                int parent = tree[call].Parent;
                if (Kind(parent) == "expression_statement") { call = parent; break; }
                if (Receiver(parent) != call) return false;
                call = parent;
            }
            if (Kind(call) != "expression_statement" && (Operation(call) != "toString" || Args(call).Length != 0)) return false;
        }
        return true;
    }

    private bool RepeatedSqlBuilderUse(int call, int scope) => tree.Ancestors(call).TakeWhile(parent => parent != scope).Any(parent =>
        Kind(parent) is "lambda_expression" or "class_body" or "for_statement" or "enhanced_for_statement" or "while_statement" or "do_statement");

    private bool FixedBuilderCreation(int creation, int depth, ref int budget)
    {
        if (Kind(creation) != "object_creation_expression") return false;
        string type = FieldText(creation, "type");
        if (!TypeAny(type, ["java.lang.StringBuilder", "java.lang.StringBuffer"], creation))
            return false;
        if (!type.Contains('.'))
            for (int owner = SqlOwner(creation); owner >= 0; owner = SqlOwner(owner))
                if (SqlInheritedNames(owner)) return false;
        return Args(creation) switch
        {
            [] => true,
            [int initial] => FixedSqlText(initial, depth, ref budget),
            _ => false
        };
    }
}
