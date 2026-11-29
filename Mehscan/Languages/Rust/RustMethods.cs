namespace Mehscan;

internal readonly record struct RustSite(RustDocument Document, int Node);

internal sealed partial class RustProject
{
    private readonly Dictionary<(RustSite Owner, string Name), RustSite?> inherentMethods = [];

    private void IndexMethods(RustDocument[] documents)
    {
        foreach (var document in documents)
        foreach (var (implementation, method, name) in document.MethodDeclarations())
        {
            if (document.Model(implementation, document.ImplType(implementation), this) is not {} owner) continue;
            var key = (owner, name);
            if (!inherentMethods.TryAdd(key, new(document, method))) inherentMethods[key] = null;
        }
    }

    internal bool SameTarget(RustDocument first, RustDocument second) =>
        physical.TryGetValue(first, out var from) && physical.TryGetValue(second, out var to) &&
        from.Count == 1 && to.Count == 1 && from[0].Target == to[0].Target;

    internal RustSite? Method(RustSite owner, string method) => inherentMethods.GetValueOrDefault((owner, method));
}

internal sealed partial class RustDocument
{
    internal IEnumerable<(int Implementation, int Method, string Name)> MethodDeclarations()
    {
        foreach (int function in functions)
        {
            int body = Parent(function), implementation = Parent(body);
            if (Kind(body) != "declaration_list" || Kind(implementation) != "impl_item" || Field(implementation, "trait") >= 0 ||
                Available(function).State != "always" || !WellFormed(function)) continue;
            string name = Named(function, "name");
            if (name.Length > 0) yield return (implementation, function, name);
        }
    }

    internal string ImplType(int implementation) => TypeSpelling(Field(implementation, "type"));

    private string TypeSpelling(int node)
    {
        if (Kind(node) == "generic_type") node = Field(node, "type");
        return Text(node);
    }

    internal RustSite? Model(int use, string path, RustProject index)
    {
        if (path.Length == 0) return null;
        if (path == "Self")
        {
            int implementation = Ancestor(use, "impl_item");
            if (implementation < 0) return null;
            use = implementation;
            path = ImplType(implementation);
            if (path == "Self") return null;
        }
        string canonical = Canonical(use, path, localValue: false);
        if (canonical.Length == 0 && !path.Contains("::", StringComparison.Ordinal)) canonical = path;
        foreach (string kind in new[] { "struct_item", "enum_item" })
        {
            if (LocalDeclaration(use, canonical, kind) is int local && local >= 0) return new(this, local);
            if (index.Resolve(this, use, canonical, kind) is {} resolved) return new(resolved.Document, resolved.Node);
        }
        return null;
    }

    private int LocalDeclaration(int use, string name, string kind, bool conditional = false)
    {
        if (!declarations.TryGetValue(name, out var items)) return -1;
        int target = -1, bestScope = -1, module = ModuleScope(use);
        foreach (int item in items)
        {
            if (Kind(item) != kind) continue;
            string state = Available(item).State;
            if (state != "always" && (!conditional || state != "conditional")) continue;
            int scope = Scope(item);
            if (scope < module || scope < bestScope || !Inside(use, scope)) continue;
            if (scope == bestScope) { target = -1; continue; }
            target = item;
            bestScope = scope;
        }
        return target;
    }

    private RustSite? CallDefinition(Call call, int depth = 0)
    {
        if (depth >= BindingDepth || call.Function < 0) return null;
        if (call.Receiver >= 0)
            return OwnerOf(call.Receiver, depth + 1) is {} owner ? AccessibleMethod(owner, call.Method) : null;
        int local = FindFunction(call);
        if (local >= 0) return new(this, local);
        string spelling = FunctionPath(call.Function, 0);
        string canonical = CallPath(call);
        if (project.Resolve(this, call.Node, canonical, "function_item") is {} definition)
            return new(definition.Document, definition.Node);
        int separator = spelling.LastIndexOf("::", StringComparison.Ordinal);
        return separator >= 0 && Model(call.Node, spelling[..separator], project) is {} type ?
            AccessibleMethod(type, call.Method) : null;
    }

    private RustSite? AccessibleMethod(RustSite owner, string name)
    {
        // Across source files a member must at least have an explicit visibility declaration.
        var method = project.Method(owner, name);
        if (method is not {} site || site.Document == this || site.Document.IsExported(site.Node) ||
            project.SameTarget(this, site.Document) && site.Document.Visibility(site.Node).Length != 0) return method;
        return null;
    }

    private string Visibility(int node) => Text(Children(node).FirstOrDefault(child => Kind(child) == "visibility_modifier", -1));

    private RustSite? OwnerOf(int expression, int depth = 0)
    {
        if (depth >= BindingDepth) return null;
        int n = Unwrap(expression);
        if (Kind(n) == "self") return Model(n, "Self", project);
        if (Kind(n) == "unary_expression" && tree.Text(n).StartsWith("*"u8))
            return OwnerOf(Children(n).FirstOrDefault(-1), depth + 1);
        if (Kind(n) == "identifier" && Lookup(n, Text(n)) is {} binding && Stable(binding, n))
            return binding.Type >= 0 ? ModelFromType(binding.Type, depth + 1) : OwnerOf(binding.Value, depth + 1);
        if (Kind(n) == "struct_expression") return Model(n, Named(n, "name"), project);
        if (Kind(n) == "field_expression" && ReceiverMember(n, depth + 1) is {} member)
            return member.Document.ModelFromType(member.Document.Field(member.Node, "type"), depth + 1);
        if (Kind(n) != "call_expression") return null;
        var call = Site(n);
        if (call.Receiver >= 0 && call.Method is "unwrap" or "expect" or "as_ref" or "as_mut" or "clone" or "map_err" or "ok_or_else")
            return OwnerOf(call.Receiver, depth + 1);
        if (call.Method == "app_data" && call.TypeArguments >= 0 &&
            Type(call.Receiver, depth + 1) is "actix_web::HttpRequest" or "actix_web::dev::ServiceRequest")
            return ModelFromType(Children(call.TypeArguments).FirstOrDefault(-1), depth + 1);
        if (CallDefinition(call, depth + 1) is not {} definition) return null;
        return definition.Document.ModelFromType(definition.Document.Field(definition.Node, "return_type"), depth + 1);
    }

    private RustSite? ModelFromType(int type, int depth)
    {
        if (depth >= BindingDepth || type < 0) return null;
        if (Kind(type) is "reference_type" or "pointer_type") return ModelFromType(Field(type, "type"), depth + 1);
        if (Kind(type) == "generic_type")
        {
            string name = Canonical(type, TypeSpelling(type), localValue: false);
            if (name is "Option" or "Result" or "std::option::Option" or "core::option::Option" or "std::result::Result" or
                "core::result::Result" or "alloc::sync::Arc" or "std::sync::Arc" or "actix_web::web::Data")
                return ModelFromType(FirstTypeArgument(type), depth + 1);
        }
        return Model(type, TypeSpelling(type), project);
    }

    private RustSite? ReceiverMember(int selection, int depth)
    {
        if (depth >= BindingDepth) return null;
        if (OwnerOf(Field(selection, "value"), depth) is not {} owner) return null;
        int member = owner.Document.Member(owner.Node, Named(selection, "field"));
        return member >= 0 ? new(owner.Document, member) : null;
    }

    private int Member(int owner, string field) =>
        Children(Field(owner, "body")).FirstOrDefault(member => Named(member, "name") == field && Available(member).State == "always", -1);
}
