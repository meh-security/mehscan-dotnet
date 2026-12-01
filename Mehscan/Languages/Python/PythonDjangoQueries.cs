namespace Mehscan;

internal sealed partial class PythonDocument
{
    internal const string DjangoResource = "python-django-orm-resource-access";
    private const string DjangoRawSql = "python-extended-django-query";
    private static readonly RuleDefinition DjangoAccess = new(DjangoResource, "sink", "resource_access", "medium", 1,
        ["CWE-639"], ["django", "orm", "verify-owner-or-tenant-policy"], []);
    private static readonly RuleDefinition DjangoOwner = DjangoAccess with
    {
        Id = "python-django-orm-owner-scoped-control", Kind = "validation", Tags = ["django", "orm", "owner-scoped-control"]
    };

    private enum DjangoClassType { Unknown, Model, Manager, QuerySet }
    private readonly record struct DjangoSelector(string Field, int Value, int Site);
    private sealed record DjangoQuery(Callable Model, int Reference, List<DjangoSelector> Selectors, int ViewDeclaration = -1);
    private Dictionary<int, int>? djangoLookupSelectors;

    internal static bool SupportsDjangoQuery(string id) => id == DjangoRawSql;

    private void AddDjangoQueries(PythonProject project, IReadOnlyDictionary<string, RuleDefinition> definitions,
        List<PythonEvidence> evidence, Dictionary<int, PythonEvidence> ingress, List<DirectPath> paths)
    {
        var shortcuts = names.Where(row => row.Value?.Canonical is "django.shortcuts.get_object_or_404" or "django.shortcuts.aget_object_or_404")
            .Select(row => row.Key.Name).ToHashSet(StringComparer.Ordinal);
        if (shortcuts.Count == 0 && source.Bytes.AsSpan().IndexOf("objects"u8) < 0 &&
            source.Bytes.AsSpan().IndexOf("_default_manager"u8) < 0 && source.Bytes.AsSpan().IndexOf("get_object_or_404"u8) < 0) return;
        Dictionary<Callable, DjangoClassType> types = [];
        foreach (int call in calls)
        {
            int function = Field(call, "function");
            bool member = Kind(function) == "attribute";
            if (!member && Kind(function) != "identifier") continue;
            string operation = member ? Name(function, "attribute") : Text(function);
            bool terminal = member && operation is ("get" or "aget" or "first" or "afirst" or "last" or "alast" or "update" or "aupdate" or
                "delete" or "adelete" or "create" or "acreate" or "raw");
            if (!terminal && operation is not ("get_object_or_404" or "aget_object_or_404") && !shortcuts.Contains(operation)) continue;
            var shortcut = terminal ? null : Resolve(function, project.LocalModules)?.Canonical;
            if (!terminal && shortcut is not ("django.shortcuts.get_object_or_404" or "django.shortcuts.aget_object_or_404")) continue;
            if (shortcut != null)
            {
                int model = Args(call).Operand(0, "klass");
                if (model < 0 || shortcut == "django.shortcuts.aget_object_or_404" && !Awaited(call)) continue;
                if (ModelAt(model, project, types) is {} directModel && ManagerAvailable(directModel, project, types, 8))
                    ObserveQuery(call, "lookup", new(directModel, model, []));
                else if (QueryAt(model, project, types, 8) is {} existing)
                    ObserveQuery(call, "lookup", existing);
                continue;
            }
            if (MemberWritten(function) || operation is ("aget" or "afirst" or "alast" or "aupdate" or "adelete" or "acreate") && !Awaited(call))
                continue;
            if (QueryAt(Field(function, "object"), project, types, 8) is {} query)
                ObserveQuery(call, operation, query);
        }

        void ObserveQuery(int call, string operation, DjangoQuery query)
        {
            if (!Valid(call)) return;
            var args = Args(call);
            if (operation == "raw")
            {
                int sql = args.Operand(0, "raw_query");
                if (sql < 0) return;
                int budget = 48;
                bool fixedSql = FixedSqlText(sql, ref budget);
                var operands = new Dictionary<string, int> { ["query"] = sql, ["database"] = Field(Field(call, "function"), "object") };
                if (args.Operand(1, "params") is >= 0 and var parameters) operands.Add("parameters", parameters);
                var definition = definitions[DjangoRawSql];
                OperandFact[] rawFacts = [ModelFact(query.Model)];
                if (fixedSql) rawFacts = [.. rawFacts, new("query", "query_structure", Locate(sql), Capture(sql).Text, [FixedSqlProof])];
                var raw = Observe(definition, call, Locate(call), operands, [.. definition.Tags, "query-role:sql-text"], rawFacts, null);
                evidence.Add(raw);
                if (!fixedSql)
                {
                    if (ingress.Count != 0) LinkDirectInputs(raw, operands, ingress, paths, composition: true);
                    AddForwardedSink(call, raw, operands, followComposition: true);
                }
                return;
            }

            if (operation is "update" or "aupdate" or "delete" or "adelete" or "create" or "acreate" &&
                mutations != null && Kind(scopes[call]) == "function_definition" && MutationBodyCall(call))
                mutations.Effects[call] = "Django QuerySet." + operation;
            if (operation is "create" or "acreate") return;
            if (operation is "get" or "aget" or "lookup")
                AddDjangoSelectors(call, args, query.Selectors);
            if (query.Selectors.Count == 0) return;

            var owner = query.Selectors.FirstOrDefault(selector => OwnerSelector(selector));
            bool ownerBound = owner.Value > 0;
            var selector = PrimarySelector(query.Selectors, ownerBound, ingress);
            if (selector.Value <= 0) return;
            if (operation is "get" or "aget" or "lookup" or "first" or "afirst" or "last" or "alast")
                (djangoLookupSelectors ??= [])[call] = selector.Value;
            var definitionAccess = ownerBound ? DjangoOwner : DjangoAccess;
            var captures = new Dictionary<string, int> { ["filter"] = selector.Value, ["model"] = query.Reference, ["operation"] = Field(call, "function") };
            var facts = new List<OperandFact> { ModelFact(query.Model) };
            if (query.ViewDeclaration >= 0)
                facts.Add(new("queryset_producer", "semantic_definition", Locate(query.ViewDeclaration), "declared view queryset",
                    ["effective_queryset", "caller_policy"]));
            foreach (int site in query.Selectors.Select(item => item.Site).Where(site => site != call).Distinct().Take(4))
                facts.Add(new("queryset_producer", "semantic_definition", Locate(site), "bound Django queryset filter", ["per_site_scope"]));
            if (ownerBound)
            {
                captures.Add("owner", owner.Value);
                facts.Add(new("queryset_producer", "semantic_definition", Locate(owner.Site), "same-query owner predicate", ["principal_and_policy"]));
            }
            var observed = Observe(definitionAccess, call, Locate(call), captures, [.. definitionAccess.Tags, "operation:" + operation], [.. facts], null);
            var item = observed with
            {
                Context = observed.Context with
                {
                    ResourcePolicy = ownerBound
                        ? new("owner_scoped", "same query compares the owner or tenant field to the bound request principal")
                        : new("unknown", "verify framework permissions, queryset constraints, and any post-load resource check")
                }
            };
            evidence.Add(item);
            if (!ownerBound)
            {
                if (ingress.Count != 0) LinkDirectInputs(item, captures, ingress, paths, composition: true);
                AddForwardedSink(call, item, captures, followComposition: true);
            }
        }
    }

    private static OperandFact ModelFact(Callable owner) => new("orm_model", "semantic_definition",
        owner.Document.Locate(owner.Document.Field(owner.Node, "name")), "bound Django model declaration", ["runtime_manager"]);

    private void AddDjangoSelectors(int call, PythonArguments args, List<DjangoSelector> selectors)
    {
        if (args.OpaqueKeywords || !args.FixedPositionalCount) return;
        foreach (string name in args.KeywordNames.Take(16 - selectors.Count))
            if (args.Keyword(name) is >= 0 and var value) selectors.Add(new(name, value, call));
    }

    private DjangoSelector PrimarySelector(List<DjangoSelector> selectors, bool ownerBound, Dictionary<int, PythonEvidence> ingress)
    {
        DjangoSelector best = default;
        int score = 0;
        foreach (var selector in selectors)
        {
            if (ownerBound && OwnerSelector(selector) || selector.Field is "password" or "password_hash" or "defaults" or "create_defaults") continue;
            int budget = 32;
            bool input = ingress.Count > 0 && LocalOrigins(selector.Value, ingress, true, 6, ref budget).Count > 0;
            int preference = (input ? 4 : 0) + (selector.Field is "id" or "pk" or "uuid" or "slug" ? 2 : 1);
            if (preference <= score) continue;
            best = selector;
            score = preference;
        }
        return best;
    }

    private bool OwnerSelector(DjangoSelector selector)
    {
        if (selector.Field is not ("owner" or "owner_id" or "user" or "user_id" or "tenant" or "tenant_id")) return false;
        int value = StableValue(selector.Value);
        if (Kind(value) != "attribute" || MemberWritten(value)) return false;
        string attribute = Name(value, "attribute");
        if (selector.Field is "owner_id" or "user_id")
        {
            if (attribute is not ("pk" or "id")) return false;
            value = Field(value, "object");
        }
        else if (selector.Field is "tenant" or "tenant_id")
        {
            if (attribute != selector.Field) return false;
            value = Field(value, "object");
        }
        value = StableValue(value);
        return Kind(value) == "attribute" && Name(value, "attribute") == "user" &&
            RequestOwner(Field(value, "object"), bindingModules) is "django.http.HttpRequest" or "django.http.request.HttpRequest" or "rest_framework.request.Request";
    }

    private DjangoQuery? QueryAt(int node, PythonProject project, Dictionary<Callable, DjangoClassType> types, int depth)
    {
        if (depth == 0) return null;
        node = StableValue(node);
        if (Kind(node) == "attribute" && Name(node, "attribute") is "objects" or "_default_manager" && !MemberWritten(node))
        {
            int reference = Field(node, "object");
            if (ModelAt(reference, project, types) is {} model && ManagerAvailable(model, project, types, 8))
                return new(model, reference, []);
        }
        if (Kind(node) == "attribute" && InstanceMember(node, scopes[node]) is { Name: "queryset" } key &&
            boundDjangoViewClasses.Contains(key.Class) && !fieldValues.ContainsKey(key) &&
            !memberWrites.Contains(Name(key.Class, "name") + ".queryset") &&
            initializers.TryGetValue(key, out var declaration) && DirectClassAssignment(key.Class, declaration.Site) &&
            QueryAt(declaration.Value, project, types, depth - 1) is {} declared)
            return declared with { Reference = node, Selectors = [], ViewDeclaration = declaration.Site };
        if (Kind(node) != "call") return null;
        int method = Field(node, "function");
        if (Kind(method) != "attribute" || MemberWritten(method)) return null;
        string name = Name(method, "attribute");
        if (name is not ("filter" or "exclude" or "all" or "using" or "order_by" or "select_related" or "prefetch_related" or
            "distinct" or "select_for_update" or "values" or "values_list" or "only" or "defer")) return null;
        if (QueryAt(Field(method, "object"), project, types, depth - 1) is not {} query) return null;
        if (name == "filter") AddDjangoSelectors(node, Args(node), query.Selectors);
        return query;
    }

    private Callable? ModelAt(int reference, PythonProject project, Dictionary<Callable, DjangoClassType> types) =>
        OwnedClass(reference, project) is {} owner && DjangoType(new(owner.Document, owner.Class), project, types, 8) == DjangoClassType.Model
            ? new(owner.Document, owner.Class) : null;

    private static DjangoClassType DjangoType(Callable owner, PythonProject project, Dictionary<Callable, DjangoClassType> types, int depth)
    {
        if (depth == 0) return DjangoClassType.Unknown;
        if (types.TryGetValue(owner, out var known)) return known;
        var (doc, node) = owner;
        if (doc.HasDecorator(node)) return DjangoClassType.Unknown;
        foreach (int basis in doc.Children(doc.Field(node, "superclasses")))
        {
            var type = DjangoType(doc.Resolve(basis, project.LocalModules)?.Canonical);
            if (type == DjangoClassType.Unknown && doc.OwnedClass(basis, project) is {} parent)
                type = DjangoType(new(parent.Document, parent.Class), project, types, depth - 1);
            if (type != DjangoClassType.Unknown) return types[owner] = type;
        }
        return DjangoClassType.Unknown;
    }

    private static DjangoClassType DjangoType(string? canonical) => canonical switch
    {
        "django.db.models.Model" or "django.db.models.base.Model" => DjangoClassType.Model,
        "django.db.models.Manager" or "django.db.models.manager.Manager" => DjangoClassType.Manager,
        "django.db.models.QuerySet" or "django.db.models.query.QuerySet" => DjangoClassType.QuerySet,
        _ => DjangoClassType.Unknown
    };

    private static bool ManagerAvailable(Callable owner, PythonProject project, Dictionary<Callable, DjangoClassType> types, int depth)
    {
        if (depth == 0) return false;
        var (doc, node) = owner;
        var key = (node, "objects");
        if (doc.names.ContainsKey(key))
        {
            if (!doc.initializers.TryGetValue(key, out var assignment) || doc.Kind(assignment.Value) != "call" ||
                !doc.DirectClassAssignment(node, assignment.Site)) return false;
            int constructor = doc.Field(assignment.Value, "function");
            if (DjangoType(doc.Resolve(constructor, project.LocalModules)?.Canonical) == DjangoClassType.Manager) return true;
            if (doc.OwnedClass(constructor, project) is {} manager)
                return DjangoType(new(manager.Document, manager.Class), project, types, depth - 1) == DjangoClassType.Manager;
            if (doc.Kind(constructor) != "attribute" || doc.Name(constructor, "attribute") != "as_manager" || doc.MemberWritten(constructor)) return false;
            int receiver = doc.Field(constructor, "object");
            return DjangoType(doc.Resolve(receiver, project.LocalModules)?.Canonical) == DjangoClassType.QuerySet ||
                doc.OwnedClass(receiver, project) is {} set && DjangoType(new(set.Document, set.Class), project, types, depth - 1) == DjangoClassType.QuerySet;
        }
        foreach (int basis in doc.Children(doc.Field(node, "superclasses")))
            if (doc.OwnedClass(basis, project) is {} parent && DjangoType(new(parent.Document, parent.Class), project, types, depth - 1) == DjangoClassType.Model &&
                !ManagerAvailable(new(parent.Document, parent.Class), project, types, depth - 1)) return false;
        return true;
    }
}
