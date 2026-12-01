namespace Mehscan;

internal sealed partial class PythonDocument
{
    internal const string AlchemyResource = "python-sqlalchemy-resource-access";
    private static readonly RuleDefinition AlchemySelector = new(AlchemyResource, "sink", "resource_access", "medium", 1,
        ["CWE-639"], ["sqlalchemy", "verify-owner-or-tenant-policy"], []);
    private static readonly RuleDefinition AlchemyOwner = AlchemySelector with
    {
        Id = "python-sqlalchemy-owner-scoped-control", Kind = "validation", Tags = ["sqlalchemy", "owner-scoped-control"]
    };

    private sealed record AlchemySelection(int Model, List<DjangoSelector> Filters, List<int> Comparisons);

    private void AddAlchemyResources(PythonProject project, List<PythonEvidence> evidence, Dictionary<int, PythonEvidence> ingress, List<DirectPath> paths)
    {
        if (enteredContexts.Count == 0 && !names.Values.Any(import => import != null && Head(import.Canonical) is "sqlalchemy" or "flask_sqlalchemy")) return;
        var modules = project.LocalModules;
        foreach (int site in calls)
        {
            int function = Field(site, "function");
            if (Kind(function) != "attribute" || MemberWritten(function)) continue;
            string name = Name(function, "attribute");
            if (name is not ("get" or "execute" or "scalar" or "scalars" or "first" or "one" or "one_or_none")) continue;
            int receiver = Field(function, "object");
            var args = Args(site);
            if (!args.FixedPositionalCount || args.OpaqueKeywords || !Valid(site)) continue;
            AlchemySelection? selection;
            if (name is "first" or "one" or "one_or_none")
                selection = BoundAlchemySelection(receiver, project, legacy: true);
            else if (DatabaseReceiver(receiver, modules, 12) == DatabaseType.AlchemySession && (!AsyncDatabaseOrigin(receiver, modules, 8) || Awaited(site)))
            {
                if (name == "get")
                {
                    int entity = args.Operand(0, "entity"), key = args.Operand(1, "ident");
                    selection = entity >= 0 && key >= 0 ? new(entity, [new("pk", key, site)], []) : null;
                }
                else
                    selection = BoundAlchemySelection(args.Operand(0, "statement"), project, legacy: false);
            }
            else
            {
                if (name != "get" || BoundAlchemySelection(receiver, project, legacy: true) is not {} legacy ||
                    args.Operand(0, "ident") is not (>= 0 and var key)) continue;
                selection = legacy;
                selection.Filters.Add(new("pk", key, site));
            }
            if (selection == null) continue;
            var (model, filters, comparisons) = selection;
            foreach (int condition in comparisons.Take(16))
                if (AlchemyComparison(condition, model) is {} bound) filters.Add(bound);
            if (filters.Count == 0) continue;
            var owner = filters.FirstOrDefault(AlchemyOwnerSelector);
            var candidates = filters.Where(filter => !AlchemyOwnerSelector(filter)).ToList();
            var selected = PrimarySelector(candidates, ownerBound: false, ingress);
            if (selected.Value <= 0) continue;
            bool scoped = owner.Value > 0;
            var rule = scoped ? AlchemyOwner : AlchemySelector;
            var operands = new Dictionary<string, int> { ["filter"] = selected.Value, ["model"] = model };
            OperandFact[] facts = [.. filters.Select(filter => filter.Site).Where(call => call != site).Distinct().Take(4)
                .Select(call => new OperandFact("queryset_producer", "semantic_definition", Locate(call), "bound SQLAlchemy selector", ["per_site_scope"]))];
            if (scoped) operands.Add("owner", owner.Value);
            var observed = Observe(rule, site, Locate(site), operands, rule.Tags, facts, null);
            var item = observed with
            {
                Context = observed.Context with { ResourcePolicy = scoped
                    ? new("owner_scoped", "the query compares an owner field to a bound request principal")
                    : new("unknown", "verify the selected identity, effective query filters, and post-load policy") }
            };
            evidence.Add(item);
            if (!scoped)
            {
                if (ingress.Count != 0) LinkDirectInputs(item, operands, ingress, paths, composition: true);
                AddForwardedSink(site, item, operands, followComposition: true);
            }
        }
    }

    private AlchemySelection? BoundAlchemySelection(int expression, PythonProject project, bool legacy)
    {
        List<DjangoSelector> filters = [];
        List<int> comparisons = [];
        for (int depth = 0; depth < 10; depth++)
        {
            expression = StableValue(expression);
            if (legacy && Kind(expression) == "attribute" && Name(expression, "attribute") == "query" && !MemberWritten(expression))
            {
                int model = Field(expression, "object");
                return FlaskMappedModel(model, project) ? new(model, filters, comparisons) : null;
            }
            if (Kind(expression) != "call") return null;
            int function = Field(expression, "function");
            var args = Args(expression);
            if (!args.FixedPositionalCount || args.OpaqueKeywords) return null;
            if (!legacy && Resolve(function, bindingModules)?.Canonical is
                "sqlalchemy.select" or "sqlalchemy.sql.select" or "sqlalchemy.sql.expression.select")
                return args.PositionalCount == 1 && args.Operand(0, null) is >= 0 and var model ? new(model, filters, comparisons) : null;
            if (Kind(function) != "attribute" || MemberWritten(function)) return null;
            string method = Name(function, "attribute");
            int receiver = Field(function, "object");
            if (legacy && method == "query" && DatabaseReceiver(receiver, bindingModules, 12) == DatabaseType.AlchemySession &&
                !AsyncDatabaseOrigin(receiver, bindingModules, 8))
                return args.PositionalCount == 1 && args.Operand(0, null) is >= 0 and var model ? new(model, filters, comparisons) : null;
            if (method == "filter_by") AddDjangoSelectors(expression, args, filters);
            else if (method is "where" or "filter")
                for (int i = 0; i < args.PositionalCount && comparisons.Count < 16; i++) comparisons.Add(args.Operand(i, null));
            else if (method is not ("order_by" or "limit" or "offset" or "options" or "execution_options" or "with_for_update")) return null;
            expression = receiver;
        }
        return null;
    }

    private DjangoSelector? AlchemyComparison(int node, int model)
    {
        node = UnwrapSql(node);
        if (Kind(node) != "comparison_operator" || Children(node).ToArray() is not [var left, var right] ||
            !tree.Children(node).Any(token => Kind(token) == "==")) return null;
        return Selector(left, right) ?? Selector(right, left);

        DjangoSelector? Selector(int member, int value) => Kind(member) == "attribute" && !MemberWritten(member) &&
            QualifiedName(model) is {} entity && QualifiedName(Field(member, "object")) == entity
            ? new(Name(member, "attribute"), value, node) : null;
    }

    private bool AlchemyOwnerSelector(DjangoSelector filter)
    {
        if (OwnerSelector(filter)) return true;
        if (filter.Field is not ("owner" or "owner_id" or "user" or "user_id")) return false;
        int value = StableValue(filter.Value);
        if (filter.Field.EndsWith("_id", StringComparison.Ordinal))
        {
            if (Kind(value) != "attribute" || Name(value, "attribute") is not ("id" or "pk")) return false;
            value = Field(value, "object");
        }
        return Resolve(value, bindingModules)?.Canonical is "flask_login.current_user" or "flask_login.utils.current_user";
    }

    private bool FlaskMappedModel(int node, PythonProject project)
    {
        if (OwnedClass(node, project) is not {} owner || owner.Document.names.ContainsKey((owner.Class, "query"))) return false;
        var doc = owner.Document;
        return doc.Children(doc.Field(owner.Class, "superclasses")).Any(basis => doc.Kind(basis) == "attribute" &&
            doc.Name(basis, "attribute") == "Model" && doc.FlaskAlchemyExtension(doc.Field(basis, "object"), project, 8));
    }

    private bool FlaskAlchemyExtension(int node, PythonProject project, int depth)
    {
        if (depth <= 0 || MemberWritten(node)) return false;
        int value = StableValue(node);
        if (Kind(value) == "call" && Resolve(Field(value, "function"), project.LocalModules)?.Canonical is
            "flask_sqlalchemy.SQLAlchemy" or "flask_sqlalchemy.extension.SQLAlchemy") return true;
        return Resolve(node, project.LocalModules, allowProject: true) is {} binding &&
            project.ExportedAlchemyExtension(this, binding.Canonical, depth);
    }

    internal bool AlchemyExtensionExport(string name, PythonProject project, int depth)
    {
        if (depth <= 0) return false;
        if (initializers.TryGetValue((0, name), out var assignment) && AtModuleTop(assignment.Site) && WildcardsLeave(0, name, assignment.Site))
            return FlaskAlchemyExtension(assignment.Value, project, depth);
        return names.GetValueOrDefault((0, name)) is {} imported && WildcardsLeave(0, name, imported.Location) &&
            project.ExportedAlchemyExtension(this, imported.Canonical, depth);
    }
}
