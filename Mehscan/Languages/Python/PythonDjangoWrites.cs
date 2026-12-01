namespace Mehscan;

internal sealed partial class PythonDocument
{
    private static readonly RuleDefinition SensitiveSerializer = new("python-drf-sensitive-serializer-write", "sink", "resource_access", "medium", 1,
        ["CWE-915"], ["django", "serializer", "mass-assignment", "review:source-flow-required"], []);
    private static readonly RuleDefinition SensitiveModelField = SensitiveSerializer with
    {
        Id = "python-django-sensitive-field-mutation", Tags = ["django", "model", "mass-assignment", "review:source-flow-required"]
    };

    private void AddDjangoWrites(PythonProject project, List<PythonEvidence> evidence, Dictionary<int, PythonEvidence> ingress, List<DirectPath> paths)
    {
        if (source.Bytes.AsSpan().IndexOf("save"u8) < 0) return;
        Dictionary<Callable, DjangoClassType> types = [];
        Dictionary<(int Block, int Receiver), (int Call, Callable Model)> saves = [];
        foreach (int call in calls)
        {
            int function = Field(call, "function");
            if (Kind(function) != "attribute" || MemberWritten(function) || Name(function, "attribute") != "save" || !Valid(call)) continue;
            int receiver = StableValue(Field(function, "object"));
            if (Kind(receiver) != "call") continue;
            int factory = Field(receiver, "function");
            if (SerializerAt(factory, project, types) is {} serializer)
            {
                ObserveSerializer(call, receiver, serializer);
                continue;
            }
            if (tree[call].Parent is var statement && Kind(statement) == "expression_statement" &&
                DjangoInstance(receiver, project, types) is {} model && !model.Document.names.ContainsKey((model.Node, "save")))
            {
                saves.TryAdd((tree[statement].Parent, receiver), (call, model));
                if (mutations != null && Kind(scopes[call]) == "function_definition" && MutationBodyCall(call))
                    mutations.Effects[call] = "Django Model.save";
            }
        }
        if (saves.Count == 0) return;
        Dictionary<(int Block, int Receiver, string Field), (int Site, int Member, int Value)> modified = [];
        for (int assignment = 1; assignment < tree.Count; assignment++)
        {
            if (Kind(assignment) is not ("assignment" or "augmented_assignment") || !Valid(assignment)) continue;
            int member = Field(assignment, "left");
            if (Kind(member) != "attribute" || !SensitiveField(Name(member, "attribute"))) continue;
            int value = Field(assignment, "right"), statement = tree[assignment].Parent;
            int receiver = StableValue(Field(member, "object"));
            if (value < 0 || !saves.TryGetValue((tree[statement].Parent, receiver), out var save) || save.Call <= assignment) continue;
            modified[(tree[statement].Parent, receiver, Name(member, "attribute"))] = (assignment, member, value);
        }
        foreach (var (key, write) in modified)
        {
            var save = saves[(key.Block, key.Receiver)];
            ObserveWrite(SensitiveModelField, write.Site, write.Value, write.Member,
                [ModelFact(save.Model), new("queryset_producer", "semantic_definition", Locate(save.Call), "save on the modified model", ["runtime_transaction"])]);
        }

        void ObserveSerializer(int call, int creation, SerializerPolicy serializer)
        {
            var save = Args(call);
            int data = Args(creation).Keyword("data");
            if (data < 0 || save.OpaqueKeywords || !ValidatedSerializer(creation, call)) return;
            if (mutations != null && Kind(scopes[call]) == "function_definition" && MutationBodyCall(call))
                mutations.Effects[call] = "DRF ModelSerializer.save";
            var writable = serializer.Fields.Where(field => !save.HasKeyword(field)).ToArray();
            if (writable.Length == 0) return;
            var facts = new[]
            {
                ModelFact(serializer.Model),
                new OperandFact("orm_model", "semantic_definition", serializer.Metadata, "writable fields: " + string.Join(", ", writable),
                    ["runtime_permissions", "caller_related_field_constraints"])
            };
            ObserveWrite(SensitiveSerializer, call, data, Field(creation, "function"), facts);
        }

        void ObserveWrite(RuleDefinition rule, int site, int data, int operation, OperandFact[] facts)
        {
            var operands = new Dictionary<string, int> { ["assigned_fields"] = data, ["operation"] = operation };
            var item = Observe(rule, site, Locate(site), operands, rule.Tags, facts, null);
            evidence.Add(item);
            if (ingress.Count != 0) LinkDirectInputs(item, operands, ingress, paths, composition: true);
            AddForwardedSink(site, item, operands, followComposition: true);
        }
    }

    private static bool SensitiveField(string name) => name is "available_credit" or "balance" or "credit" or "role" or "is_staff" or
        "is_superuser" or "owner" or "owner_id" or "user_id" or "account_id" or "tenant_id" or "status" or "approved" or "is_approved";

    private Callable? DjangoInstance(int creation, PythonProject project, Dictionary<Callable, DjangoClassType> types)
    {
        int function = Field(creation, "function");
        if (Kind(function) == "attribute" && !MemberWritten(function) && Name(function, "attribute") is "get" or "first" or "last")
            return QueryAt(Field(function, "object"), project, types, 8)?.Model;
        return ModelAt(function, project, types);
    }

    private sealed record SerializerPolicy(Callable Model, string[] Fields, Location Metadata);

    private SerializerPolicy? SerializerAt(int constructor, PythonProject project, Dictionary<Callable, DjangoClassType> types)
    {
        if (OwnedClass(constructor, project) is not {} owned) return null;
        var (doc, owner) = owned;
        if (doc.HasDecorator(owner) || new[] { "__init__", "get_fields", "create", "update", "is_valid", "save" }.Any(name => doc.names.ContainsKey((owner, name))) ||
            doc.Children(doc.Field(owner, "superclasses")).ToArray() is not [var basis] || doc.Resolve(basis, project.LocalModules)?.Canonical is not
                ("rest_framework.serializers.ModelSerializer" or "rest_framework.serializers.HyperlinkedModelSerializer")) return null;
        int[] metaClasses = doc.Children(doc.Field(owner, "body")).Where(node => doc.Kind(node) == "class_definition" &&
            doc.Name(node, "name") == "Meta").Take(2).ToArray();
        if (metaClasses.Length != 1) return null;
        int meta = metaClasses[0];
        if (doc.ModelAt(doc.MetaAssignment(meta, "model"), project, types) is not {} model ||
            doc.LiteralStrings(doc.MetaAssignment(meta, "fields")) is not {} fields) return null;
        int readonlyConfig = doc.MetaAssignment(meta, "read_only_fields");
        if (readonlyConfig < 0 && doc.names.ContainsKey((meta, "read_only_fields"))) return null;
        var readOnlyFields = readonlyConfig < 0 ? [] : doc.LiteralStrings(readonlyConfig);
        if (readOnlyFields == null) return null;
        int kwargs = doc.MetaAssignment(meta, "extra_kwargs");
        if (kwargs < 0 && doc.names.ContainsKey((meta, "extra_kwargs"))) return null;
        var extra = kwargs >= 0 ? doc.DictionaryItems(kwargs) : null;
        if (kwargs >= 0 && extra == null) return null;
        string[] exposed = [.. fields.Where(name => SensitiveField(name) && !readOnlyFields.Contains(name) &&
            !doc.ReadOnlySerializerField(owner, name, extra, project.LocalModules)).Distinct(StringComparer.Ordinal)];
        return new(model, exposed, doc.Locate(meta));
    }

    private int MetaAssignment(int owner, string name) =>
        initializers.TryGetValue((owner, name), out var row) && DirectClassAssignment(owner, row.Site) ? row.Value : -1;

    private bool ReadOnlySerializerField(int owner, string name, Dictionary<string, int>? extra, IReadOnlySet<string> modules)
    {
        if (extra?.TryGetValue(name, out int options) == true &&
            (DictionaryItems(options) is not {} flags || flags.TryGetValue("read_only", out int flag) && Kind(StableValue(flag)) != "false")) return true;
        int field = MetaAssignment(owner, name);
        if (field < 0) return names.ContainsKey((owner, name));
        if (Kind(field) != "call" || Resolve(Field(field, "function"), modules)?.Canonical is not {} constructor ||
            !constructor.StartsWith("rest_framework.", StringComparison.Ordinal)) return true;
        var args = Args(field);
        return args.OpaqueKeywords || args.HasKeyword("read_only") && Kind(StableValue(args.Keyword("read_only"))) != "false";
    }

    private bool ValidatedSerializer(int creation, int save)
    {
        foreach (int ancestor in tree.Ancestors(save))
        {
            if (ancestor == scopes[save]) break;
            if (Kind(ancestor) != "if_statement") continue;
            int branch = Field(ancestor, "consequence");
            if (branch >= 0 && save > branch && save < tree[branch].Next && IsValidCall(Field(ancestor, "condition"))) return true;
        }
        int statement = tree[save].Parent;
        if (Kind(statement) != "expression_statement") return false;
        int parent = tree[statement].Parent;
        foreach (int preceding in Children(parent))
        {
            if (preceding >= statement) break;
            if (Kind(preceding) != "expression_statement") continue;
            int call = Children(preceding).FirstOrDefault(-1);
            if (IsValidCall(call) && Kind(StableValue(Args(call).Keyword("raise_exception"))) == "true") return true;
        }
        return false;

        bool IsValidCall(int node)
        {
            node = UnwrapSql(node);
            if (Kind(node) != "call") return false;
            int function = Field(node, "function");
            return Kind(function) == "attribute" && Name(function, "attribute") == "is_valid" && !MemberWritten(function) &&
                StableValue(Field(function, "object")) == creation && Valid(node);
        }
    }
}
