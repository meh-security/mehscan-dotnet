namespace Mehscan;

internal sealed partial class PythonDocument
{
    private bool ModuleFunction(int node)
    {
        int parent = tree[node].Parent;
        return parent == 0 || Kind(parent) == "decorated_definition" && tree[parent].Parent == 0;
    }

    internal (PythonDocument Document, int Function)? FunctionExport(string name, PythonProject project, int depth)
    {
        if (moduleFunctions.TryGetValue(name, out int function) && WildcardsLeave(0, name, function)) return (this, function);
        return names.GetValueOrDefault((0, name)) is {} imported && WildcardsLeave(0, name, imported.Location)
            ? project.ExportedFunction(this, imported.Canonical, depth) : null;
    }

    private sealed record DjangoCallback(Callable Target, string Framework, string[] Methods, string Access, string[] Guards, OperandFact[] Facts);
    private readonly HashSet<int> boundDjangoViewClasses = [];

    private DjangoCallback[] DjangoCallbacks(int handler, PythonProject project)
    {
        if (Kind(handler) != "call")
        {
            if (CallableTarget(handler, project, Resolve(handler, project.LocalModules, allowProject: true)) is not {} target) return [];
            return [target.Document.DjangoCallbackFor(target, project.LocalModules, null, -1)];
        }
        int function = Field(handler, "function");
        if (Kind(function) != "attribute" || MemberWritten(function) || Name(function, "attribute") != "as_view") return [];
        int reference = Field(function, "object");
        if (OwnedClass(reference, project) is not {} owned) return [];
        var arguments = new PythonArguments(this, Field(handler, "arguments"));
        if (!arguments.FixedPositionalCount || arguments.OpaqueKeywords || arguments.KeywordNames.Any()) return [];
        var document = owned.Document;
        if (document.DrfViewSet(owned.Class, project, 8))
        {
            if (arguments.PositionalCount != 1 || DictionaryItems(arguments.Operand(0, null)) is not {} actions) return [];
            var result = new List<DjangoCallback>();
            foreach (var (method, target) in actions)
                if (HttpMethods.Contains(method) && String(target) is {} name &&
                    document.classMethods.TryGetValue((owned.Class, name), out int action) && action >= 0)
                    result.Add(document.DjangoCallbackFor(new(document, action), project.LocalModules, method.ToUpperInvariant(), owned.Class, "drf-class"));
            return [.. result];
        }
        if (arguments.PositionalCount != 0 || document.DjangoClassKind(owned.Class, project, 8) is not {} framework ||
            !document.AllowsDjangoDispatch(owned.Class, project, [], 8)) return [];
        document.boundDjangoViewClasses.Add(owned.Class);
        string[]? methodNames = document.ClassHttpMethods(owned.Class);
        return [.. document.classMethods.Where(row => row.Key.Class == owned.Class && row.Value >= 0 && HttpMethods.Contains(row.Key.Name) &&
                (methodNames == null || methodNames.Contains(row.Key.Name.ToUpperInvariant())) &&
                !document.Decorators(row.Value).Any(decorator => document.QualifiedName(document.Children(decorator).FirstOrDefault(-1)) is "staticmethod" or "builtins.staticmethod"))
            .Select(row => document.DjangoCallbackFor(new(document, row.Value), project.LocalModules, row.Key.Name.ToUpperInvariant(), owned.Class, framework))];
    }

    private string? DjangoClassKind(int owner, PythonProject project, int depth)
    {
        if (depth == 0) return null;
        foreach (int basis in Children(Field(owner, "superclasses")))
        {
            string? framework = DjangoFramework(Resolve(basis, project.LocalModules)?.Canonical);
            if (framework != null) return framework;
            if (OwnedClass(basis, project) is {} parent && parent.Document.DjangoClassKind(parent.Class, project, depth - 1) is {} inherited)
                return inherited;
        }
        return null;
    }

    private static string? DjangoFramework(string? canonical) => canonical switch
    {
        "django.views.View" or "django.views.generic.View" or "django.views.generic.base.View" or
        "django.views.generic.TemplateView" or "django.views.generic.base.TemplateView" or
        "django.views.generic.RedirectView" or "django.views.generic.base.RedirectView" or
        "django.views.generic.DetailView" or "django.views.generic.detail.DetailView" or
        "django.views.generic.ListView" or "django.views.generic.list.ListView" or
        "django.views.generic.FormView" or "django.views.generic.edit.FormView" or
        "django.views.generic.CreateView" or "django.views.generic.edit.CreateView" or
        "django.views.generic.UpdateView" or "django.views.generic.edit.UpdateView" or
        "django.views.generic.DeleteView" or "django.views.generic.edit.DeleteView" => "django-class",
        "rest_framework.views.APIView" or "rest_framework.generics.GenericAPIView" => "drf-class",
        _ => null
    };

    private bool AllowsDjangoDispatch(int owner, PythonProject project, HashSet<Callable> checkedClasses, int depth)
    {
        if (depth == 0 || checkedClasses.Count >= 24 || HasDynamicInstanceAccess(owner) || names.ContainsKey((owner, "as_view")) ||
            names.ContainsKey((owner, "initialize_request"))) return false;
        if (!checkedClasses.Add(new(this, owner))) return true;
        if (names.ContainsKey((owner, "dispatch")) &&
            (!classMethods.TryGetValue((owner, "dispatch"), out int method) || !DelegatesDjangoDispatch(method))) return false;
        foreach (int basis in Children(Field(owner, "superclasses")))
        {
            string? canonical = Resolve(basis, project.LocalModules)?.Canonical;
            if (DjangoFramework(canonical) != null || canonical is "django.contrib.auth.mixins.AccessMixin" or
                "django.contrib.auth.mixins.LoginRequiredMixin" or "django.contrib.auth.mixins.PermissionRequiredMixin" or
                "django.contrib.auth.mixins.UserPassesTestMixin") continue;
            if (OwnedClass(basis, project) is not {} parent ||
                !parent.Document.AllowsDjangoDispatch(parent.Class, project, checkedClasses, depth - 1)) return false;
        }
        return true;
    }

    private bool DelegatesDjangoDispatch(int method)
    {
        if (method < 0 || !OwnedMethod(method) || Children(Field(method, "parameters")).ToArray() is not
            [_, var request, var args, var kwargs] || Kind(request) != "identifier" ||
            Kind(args) != "list_splat_pattern" || Kind(kwargs) != "dictionary_splat_pattern" ||
            flowParameters.GetValueOrDefault((method, Text(request)), -1) != request) return false;
        var body = Children(Field(method, "body")).Take(33).ToArray();
        if (body.Length is 0 or > 32 || Kind(body[^1]) != "return_statement" ||
            body.Take(body.Length - 1).Any(statement => Kind(statement) is "return_statement" or "raise_statement")) return false;
        int call = UnwrapSql(Children(body[^1]).FirstOrDefault(-1));
        int function = Field(call, "function");
        if (Kind(call) != "call" || Kind(function) != "attribute" || Name(function, "attribute") != "dispatch") return false;
        int super = Field(function, "object"), superName = Field(super, "function");
        if (Kind(super) != "call" || Kind(superName) != "identifier" || Text(superName) != "super" ||
            Children(Field(super, "arguments")).Any() || LookupScopes(superName).Any(scope => names.ContainsKey((scope, "super")) ||
                !WildcardsLeave(scope, "super", -1))) return false;
        return Children(Field(call, "arguments")).ToArray() is [var requestValue, var argsValue, var kwargsValue] &&
            Kind(requestValue) == "identifier" && Text(requestValue) == Text(request) &&
            Kind(argsValue) == "list_splat" && Text(argsValue) == Text(args) &&
            Kind(kwargsValue) == "dictionary_splat" && Text(kwargsValue) == Text(kwargs);
    }

    private string[]? ClassHttpMethods(int owner)
    {
        var key = (owner, "http_method_names");
        if (!names.ContainsKey(key)) return null;
        return initializers.TryGetValue(key, out var assignment) && DirectClassAssignment(owner, assignment.Site)
            ? ExplicitMethods(assignment.Value) : [];
    }

    private DjangoCallback DjangoCallbackFor(Callable target, IReadOnlySet<string> localModules, string? method, int owner, string framework = "django")
    {
        var (access, guards, facts) = DjangoDecorators(target.Node, localModules);
        var methods = method == null ? DjangoMethods(target.Node, localModules, ref framework) : [method];
        if (access == "unknown" && owner >= 0 && framework == "drf-class" && !classMethods.ContainsKey((owner, "get_permissions")) &&
            initializers.TryGetValue((owner, "permission_classes"), out var setting) && DirectClassAssignment(owner, setting.Site))
        {
            var policy = PermissionClasses(setting.Value, localModules);
            if (policy.Access != "unknown")
            {
                access = policy.Access;
                guards = policy.Guards;
                facts = [.. facts, new("route_guard", "semantic_definition", Locate(setting.Site), "DRF class permission policy", ["runtime_policy"])];
            }
        }
        return new(target, framework, methods, access, guards, facts);
    }

    private string[] DjangoMethods(int function, IReadOnlySet<string> localModules, ref string framework)
    {
        string[] methods = ["ANY"];
        foreach (int decorator in Decorators(function))
        {
            var (canonical, value) = DecoratorIdentity(decorator, localModules);
            if (canonical == "rest_framework.decorators.api_view")
            {
                framework = "drf";
                methods = Kind(value) == "call" ? ExplicitMethods(new PythonArguments(this, Field(value, "arguments")).Operand(0, "http_method_names")) : [];
                if (methods.Length == 0) methods = ["ANY"];
            }
            else if (canonical == "django.views.decorators.http.require_POST") methods = ["POST"];
            else if (canonical == "django.views.decorators.http.require_GET") methods = ["GET"];
            else if (canonical == "django.views.decorators.http.require_safe") methods = ["GET", "HEAD"];
            else if (canonical == "django.views.decorators.http.require_http_methods" && Kind(value) == "call")
            {
                var explicitMethods = ExplicitMethods(new PythonArguments(this, Field(value, "arguments")).Operand(0, "request_method_list"));
                if (explicitMethods.Length != 0) methods = explicitMethods;
            }
        }
        return methods;
    }

    private IEnumerable<int> Decorators(int function) => HasDecorator(function)
        ? Children(tree[function].Parent).Where(child => Kind(child) == "decorator") : [];

    private (string? Canonical, int Value) DecoratorIdentity(int decorator, IReadOnlySet<string> localModules)
    {
        int value = Children(decorator).FirstOrDefault(-1);
        return (Resolve(Kind(value) == "call" ? Field(value, "function") : value, localModules)?.Canonical, value);
    }

    private (string Access, string[] Guards, OperandFact[] Facts) DjangoDecorators(int function, IReadOnlySet<string> localModules)
    {
        List<string> guards = [];
        List<OperandFact> facts = [];
        string access = "unknown";
        foreach (int decorator in Decorators(function))
        {
            var (canonical, value) = DecoratorIdentity(decorator, localModules);
            if (canonical is "django.contrib.auth.decorators.login_required" or "flask_login.login_required" or "flask_login.utils.login_required")
            {
                if (access == "unknown") access = "authenticated";
                guards.Add("login_required");
            }
            else if (canonical == "django.contrib.auth.decorators.permission_required" && Kind(value) == "call" &&
                String(new PythonArguments(this, Field(value, "arguments")).Operand(0, "perm")) is { Length: > 0 } permission)
            {
                access = "role_restricted";
                guards.Add("permission_required:" + permission);
            }
            else if (canonical == "rest_framework.decorators.permission_classes" && Kind(value) == "call")
            {
                var policy = PermissionClasses(new PythonArguments(this, Field(value, "arguments")).Operand(0, "permission_classes"), localModules);
                if (policy.Access == "unknown") continue;
                if (access == "unknown" || policy.Access == "role_restricted") access = policy.Access;
                guards.AddRange(policy.Guards);
            }
            else continue;
            facts.Add(new("route_guard", "semantic_definition", Locate(decorator), canonical!, ["runtime_wrapper", "authorization_policy"]));
        }
        return (access, [.. guards], [.. facts]);
    }

    private (string Access, string[] Guards) PermissionClasses(int node, IReadOnlySet<string> localModules)
    {
        if (Kind(node) is not ("list" or "tuple")) return ("unknown", []);
        var classes = Children(node).Select(item => Resolve(item, localModules)?.Canonical).ToArray();
        if (classes.Length == 0) return ("explicitly_public", []);
        if (classes.Contains("rest_framework.permissions.IsAdminUser")) return ("role_restricted", ["IsAdminUser"]);
        if (classes.Contains("rest_framework.permissions.IsAuthenticated")) return ("authenticated", ["IsAuthenticated"]);
        if (classes.All(item => item == "rest_framework.permissions.AllowAny")) return ("explicitly_public", ["AllowAny"]);
        return ("unknown", []);
    }

    private OperandFact[] FastApiDependencies(int handler, PythonArguments args, IReadOnlySet<string> localModules)
    {
        List<OperandFact> facts = [];
        int options = args.Keyword("dependencies");
        if (Kind(options) is "list" or "tuple")
            foreach (int value in Children(options)) Add(value);
        foreach (int parameter in Children(Field(handler, "parameters")))
            Add(Field(parameter, "value"));
        return [.. facts];

        void Add(int application)
        {
            if (facts.Count >= 12 || Kind(application) != "call") return;
            var canonical = Resolve(Field(application, "function"), localModules)?.Canonical;
            if (canonical is not ("fastapi.Depends" or "fastapi.Security" or "fastapi.params.Depends" or "fastapi.params.Security")) return;
            var dependent = new PythonArguments(this, Field(application, "arguments")).Operand(0, "dependency");
            if (QualifiedName(dependent) is not {} name) return;
            facts.Add(new("route_dependency", "semantic_definition", Locate(application), canonical + ": " + name,
                ["dependency_target", "runtime_execution", "authorization_policy"]));
        }
    }
}
