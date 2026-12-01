using System.Collections.Frozen;

namespace Mehscan;

internal sealed class JavaProject
{
    private const string HandoffEngine = "mehscan java-controller-service-summary 1";
    internal static readonly JavaProject Empty = new([]);
    private readonly ILookup<string, JavaDocument.ProjectType> types;
    private readonly FrozenSet<(string Package, string Name)> names;
    private readonly FrozenSet<string> servletRequests;

    internal JavaProject(IEnumerable<JavaDocument> documents)
    {
        var all = documents.ToArray();
        names = all.SelectMany(document => document.DeclaredTypes.Select(name => (document.Package, name))).ToFrozenSet();
        types = all.SelectMany(document => document.ProjectTypes(names)).ToLookup(t => t.QualifiedName, StringComparer.Ordinal);
        servletRequests = ResolveServletRequests();
    }

    internal bool ContainsType(string package, string name) => names.Contains((package, name));
    internal JavaDocument.ProjectType? Find(string canonical) => types[canonical].SingleOrDefaultWhenUnique();
    internal bool IsServletRequest(string canonical) => servletRequests.Contains(canonical);

    internal Location[]? InheritsMethod(string leaf, string target, string method, bool requireFinal)
    {
        var current = Find(leaf);
        if (current == null || requireFinal && !current.Document.FinalClass(current.Node)) return null;
        var declarations = new List<Location>();
        for (int depth = 0; depth < 8 && current is { Interface: false, Bases: [var parent] }; depth++)
        {
            if (!current.Document.InheritanceOf(current.Node, method, out var declaration)) return null;
            declarations.Add(declaration);
            if (parent == target && !types.Contains(parent)) return [.. declarations];
            current = Find(parent);
        }
        return null;
    }

    private FrozenSet<string> ResolveServletRequests()
    {
        var declared = types.Select(group => group.SingleOrDefaultWhenUnique()).OfType<JavaDocument.ProjectType>().ToArray();
        var roots = declared.Where(type => type.ServletRequestBase).Select(type => type.QualifiedName).ToArray();
        if (roots.Length == 0) return FrozenSet<string>.Empty;
        var descendants = declared.SelectMany(type => type.Bases.Select(parent => (Parent: parent, Child: type.QualifiedName)))
            .ToLookup(type => type.Parent, type => type.Child, StringComparer.Ordinal);
        var requests = roots.ToHashSet(StringComparer.Ordinal);
        var pending = new Queue<string>(roots);
        while (pending.TryDequeue(out string? parent))
            foreach (string child in descendants[parent])
                if (requests.Add(child)) pending.Enqueue(child);
        return requests.ToFrozenSet(StringComparer.Ordinal);
    }

    internal void LinkControllerParameters(IEnumerable<JavaDocument> documents)
    {
        var targets = types.SelectMany(group => group).Where(t => !t.Interface)
            .SelectMany(t => t.Bases.Append(t.QualifiedName).Distinct(StringComparer.Ordinal).Select(owner => (Owner: owner, Type: t)))
            .ToLookup(t => t.Owner, t => t.Type, StringComparer.Ordinal);
        var incoming = new Dictionary<(JavaDocument, int), List<JavaDocument.ForwardedInput>>();
        foreach (var document in documents)
        foreach (var call in document.ControllerCalls())
        {
            var choices = targets[call.ReceiverType].SelectMany(owner => owner.Document.Implementations(owner.Node, call.Method, call.Arity)
                .Select(method => (owner.Document, Method: method))).Take(2).ToArray();
            if (choices.Length != 1) continue;
            var (target, method) = choices[0];
            int parameter = target.ParameterName(method, call.Slot);
            if (parameter < 0) continue;
            if (!incoming.TryGetValue((target, parameter), out var origins)) incoming.Add((target, parameter), origins = []);
            origins.Add(call);
        }
        foreach (var ((target, parameter), origins) in incoming)
            if (origins.Select(o => o.Input.Id).Distinct(StringComparer.Ordinal).Take(2).Count() == 1)
                target.AddForwarded(parameter, origins[0], HandoffEngine);
    }
}

internal sealed partial class JavaDocument
{
    internal sealed record ProjectType(JavaDocument Document, int Node, string QualifiedName, bool Interface, string[] Bases, string? RepositoryEntity,
        bool SpringRepository, bool ServletRequestBase);
    internal sealed record ForwardedInput(string ReceiverType, string Method, int Arity, int Slot, JavaEvidence Input, SourceMatch Call, string Controller);
    private const string RepositoryEngine = "mehscan java-spring-data-resource-summary 1";
    private const string JpaRepository = "org.springframework.data.jpa.repository.JpaRepository";
    private const string CrudRepository = "org.springframework.data.repository.CrudRepository";
    private const string PagingRepository = "org.springframework.data.repository.PagingAndSortingRepository";
    private const string MongoRepository = "org.springframework.data.mongodb.repository.MongoRepository";

    internal IEnumerable<ProjectType> ProjectTypes(FrozenSet<(string Package, string Name)> names)
    {
        foreach (int n in Named(0).Where(n => TypeDeclaration(Kind(n)) && Valid(n)))
        {
            string name = FieldText(n, "name");
            if (name.Length == 0) continue;
            var clauses = Named(n).Where(c => Kind(c) is "superclass" or "super_interfaces" or "extends_interfaces");
            var baseNodes = clauses.SelectMany(c => Named(c).SelectMany(c => Kind(c) == "type_list" ? Named(c) : [c])).ToArray();
            var baseTypes = baseNodes.Select(b => TypeReference(Text(b))).Where(b => b.Length != 0).ToArray();
            string? entity = null;
            foreach (int baseNode in baseNodes)
            {
                if (!TypeAny(Text(baseNode), [JpaRepository, CrudRepository, PagingRepository, MongoRepository])) continue;
                int args = Named(baseNode).FirstOrDefault(c => Kind(c) == "type_arguments", -1);
                int first = Named(args).FirstOrDefault(-1);
                if (first >= 0) { entity = Text(first); break; }
            }
            bool springRepository = entity != null;
            bool isInterface = Kind(n) == "interface_declaration";
            if (entity == null && isInterface && name.EndsWith("Repository", StringComparison.Ordinal))
            {
                var store = Named(Field(n, "body")).Where(method => Kind(method) == "method_declaration" && FieldText(method, "name") == "save")
                    .Select(method => Parameters(method).Select(parameter => FieldText(parameter, "type")).ToArray())
                    .Where(parameters => parameters is [string])
                    .Select(parameters => parameters[0]).Distinct(StringComparer.Ordinal).Take(2).ToArray();
                if (store is [string model] && model.Length > 0) entity = model;
            }
            yield return new(this, n, Qualify(name), isInterface, baseTypes, entity, springRepository,
                baseNodes.Any(b => TypeAny(Text(b), ServletRequestSdkTypes, b, names)));
        }
    }

    private string Qualify(string name) => Package.Length == 0 ? name : Package + "." + name;
    private string TypeReference(string name)
    {
        int generic = name.IndexOf('<');
        if (generic >= 0) name = name[..generic].TrimEnd();
        if (name.Length == 0 || name.Contains('.', StringComparison.Ordinal)) return name;
        return imports.FirstOrDefault(import => ShortName(import) == name) ?? Qualify(name);
    }

    internal IEnumerable<int> Implementations(int owner, string name, int arity) =>
        methods.Where(m => Kind(m) == "method_declaration" && Ancestor(m, TypeDeclaration) == owner &&
            Field(m, "body") >= 0 && FieldText(m, "name") == name && Parameters(m).Count() == arity);
    internal int ParameterName(int method, int slot) => Field(Parameters(method).Skip(slot).FirstOrDefault(-1), "name");

    private bool DeclaresMethod(int owner, string name) => Named(Field(owner, "body"))
        .Any(n => Kind(n) == "method_declaration" && FieldText(n, "name") == name);

    internal bool FinalClass(int owner) => Kind(owner) == "class_declaration" &&
        tree.Children(Named(owner).FirstOrDefault(n => Kind(n) == "modifiers", -1)).Any(n => Text(n) == "final");

    internal bool InheritanceOf(int owner, string method, out Location location)
    {
        int declaration = Named(owner).FirstOrDefault(n => Kind(n) == "superclass", -1);
        location = declaration < 0 ? null! : Location(declaration);
        return Kind(owner) == "class_declaration" && declaration >= 0 && !DeclaresMethod(owner, method);
    }

    internal IEnumerable<ForwardedInput> ControllerCalls()
    {
        if (parameterSources.Count == 0) yield break;
        foreach (int call in operations)
        {
            if (Kind(call) != "method_invocation" || !Valid(call) || Lookup(Receiver(call)) is not {} receiver || !IsSpringEndpoint(Method(call))) continue;
            string type = TypeReference(Text(receiver.Type));
            if (type.Length == 0) continue;
            int[] args = Args(call);
            for (int slot = 0; slot < args.Length; slot++)
            {
                int arg = Unwrap(args[slot]);
                if (Lookup(arg) is not {} parameter || !parameterSources.TryGetValue(parameter.Name, out var input) ||
                    writes.GetValueOrDefault(parameter.Name, []).Any(write => write < call)) continue;
                yield return new(type, Operation(call), args.Length, slot, input.Evidence, Capture(Field(call, "name")), Enclosing(call) ?? "");
            }
        }
    }

    internal void AddForwarded(int parameter, ForwardedInput origin, string engine)
    {
        bool multipart = origin.Input.Capability == "uploaded_file_content";
        var item = Add(parameter, multipart ? "java-spring-controller-service-multipart-source" : "java-spring-controller-service-parameter-source",
            "source", origin.Input.Capability, new() { ["parameter"] = parameter }, [multipart ? "CWE-434" : "CWE-20"],
            ["http", "spring-mvc", "controller-service-handoff", "single-hop", "unique-syntactic-target", multipart ? "multipart-content" : "request-data", "controller:" + origin.Controller],
            "medium", engine, evaluate: false, related: [origin.Input.Id]);
        if (item == null) return;
        item.Captures!["controller_call"] = origin.Call;
        item.Captures["controller_source"] = origin.Input.Captures!["parameter"];
        parameterSources.TryAdd(parameter, new(item,
            [new("alias", origin.Call.Location, null, "controller call into " + Text(parameter)),
             new("assignment", Location(parameter), null, "unique callee parameter " + Text(parameter))]));
    }

    private void CollectRepositoryAccess(int n, int receiver, string operation)
    {
        if (!operation.StartsWith("findBy", StringComparison.Ordinal) && !operation.StartsWith("deleteBy", StringComparison.Ordinal) &&
            !operation.StartsWith("existsBy", StringComparison.Ordinal) && operation is not ("delete" or "getById" or "getReferenceById")) return;
        if (Lookup(receiver) is not {} binding || project.Find(TypeReference(Text(binding.Type))) is not { RepositoryEntity: {} entity, SpringRepository: true } repo ||
            Args(n) is not [int selector, ..] args || operation is "delete" or "getById" && args.Length != 1) return;
        bool ownerScoped = args.Length == 1 && OwnerScopedSelector(operation, selector) && !repo.Document.OverridesDerivedQuery(repo.Node, operation);
        string[] tags = ["spring-data", "resource-access", "repository:" + ShortName(repo.QualifiedName), "entity:" + entity, "operation:" + operation,
            ownerScoped ? "authenticated-owner-scoped" : "verify-owner-or-tenant-policy"];
        var access = Add(n, ownerScoped ? "java-spring-data-owner-scoped-resource-control" : "java-spring-data-resource-access", ownerScoped ? "validation" : "sink",
            "resource_access", new() { ["filter"] = selector }, ["CWE-639"], tags, "medium", RepositoryEngine,
            policy: ownerScoped ? new("owner_scoped", "spring_security_principal_selector") : null);
        if (access == null) return;
        access.Captures!["repository_definition"] = repo.Document.Capture(repo.Document.Field(repo.Node, "name"));
        if (ModelAccessor(ValueOrigin(selector)) is { Declaration: >= 0 } accessor)
            access.Captures["selector_definition"] = accessor.Type.Document.Capture(accessor.Declaration);
    }

    private bool OverridesDerivedQuery(int owner, string name) => Named(Field(owner, "body")).Any(method =>
        FieldText(method, "name") == name && (Field(method, "body") >= 0 || Annotations(method).Any()));

    private bool OwnerScopedSelector(string operation, int selector)
    {
        int separator = operation.IndexOf("By", StringComparison.Ordinal);
        if (separator < 0 || operation[(separator + 2)..] is not ("Owner" or "OwnerId" or "Owner_id" or "OwnerName" or "Owner_Name" or
            "User" or "UserId" or "User_id" or "Username" or "UserName" or "User_Name")) return false;
        selector = ValueOrigin(selector);
        int principal = Receiver(selector);
        if (Operation(selector) is not ("getName" or "getId" or "getUsername") || Args(selector).Length != 0) return false;
        if (Lookup(principal) is {} binding && Kind(tree[binding.Name].Parent) == "formal_parameter" &&
            IsSpringEndpoint(Method(selector)) && SameUnchangedParameter(principal, binding.Name))
        {
            int declaration = tree[binding.Name].Parent;
            if (Annotations(declaration).Any(a => AnnotationIs(a, "org.springframework.security.core.annotation.AuthenticationPrincipal"))) return true;
            if (!Annotations(declaration).Any() && Operation(selector) == "getName" &&
                (Instance(principal, "java.security.Principal") || Instance(principal, "org.springframework.security.core.Authentication"))) return true;
        }
        principal = ValueOrigin(principal);
        int authentication = Operation(principal) == "getPrincipal" && Args(principal).Length == 0 ? ValueOrigin(Receiver(principal)) : principal;
        int context = Receiver(authentication);
        return Operation(authentication) == "getAuthentication" && Args(authentication).Length == 0 && Operation(context) == "getContext" &&
            Args(context).Length == 0 && StaticCall(context, "org.springframework.security.core.context.SecurityContextHolder");
    }
}

internal static class JavaProjectLookup
{
    internal static T? SingleOrDefaultWhenUnique<T>(this IEnumerable<T> values) where T : class
    {
        using var found = values.GetEnumerator();
        if (!found.MoveNext()) return null;
        var candidate = found.Current;
        return found.MoveNext() ? null : candidate;
    }
}
