namespace Mehscan;

internal sealed partial class KotlinDocument
{
    internal const string StoredSource = "kotlin-spring-data-persisted-string-source";
    private static readonly RuleDefinition StoredDefinition = new(StoredSource, "source", "stored_user_content", "medium", 1,
        ["CWE-79"], ["kotlin", "spring-data", "stored-data", "second-order"], []);
    internal sealed record StoredProperty(string Entity, string Name, Location Declaration, int ConstructorSlot);
    internal sealed record StoredRepository(string Type, string Entity, bool Jpa);
    internal sealed record StoredIdentity(string Entity, string Name, int ConstructorSlot, string Type);
    internal readonly record struct StorageSlot(string Repository, string Entity, string Property);
    internal sealed record StoredWrite(StorageSlot Slot, Location Input, Location Assignment, Location Save,
        string? RowKey, Location? KeyLocation, Location? Adapter);
    private sealed record StorageOperation(StoredRepository Repository, int Argument, Location? Adapter = null);

    private ILookup<string, StoredRepository>? repositories;
    private ILookup<string, StoredProperty>? storedProperties;
    internal ILookup<string, StoredIdentity>? StoredIdentities { get; set; }
    private ILookup<StorageSlot, StoredWrite>? storedWrites;
    private readonly Dictionary<int, KotlinEvidence> storageSources = [];

    internal IEnumerable<StoredProperty> StoredProperties()
    {
        foreach (var (entity, member, name, slot, type) in PersistentMembers())
            if (Text(Child(member, "binding_pattern_kind")) == "var" && Exact(Text(type), "kotlin.String", type, type: true))
                yield return new(entity, name, Locate(member), slot);
    }

    internal IEnumerable<StoredIdentity> StoredKeys()
    {
        foreach (var (entity, member, name, slot, type) in PersistentMembers())
        {
            if (!PersistenceAnnotation(member, "Id") || PersistenceAnnotation(member, "GeneratedValue")) continue;
            int owner = tree.Ancestors(member).FirstOrDefault(IsClass, -1);
            var declared = Named(Child(owner, "primary_constructor")).Concat(Named(Child(owner, "class_body")))
                .Where(n => PersistenceAnnotation(n, "Id") || PersistenceAnnotation(n, "EmbeddedId")).Take(2).ToArray();
            if (declared is not [var unique] || unique != member || PersistenceAnnotation(owner, "IdClass")) continue;
            string? canonical = new[] { "kotlin.String", "kotlin.Int", "kotlin.Long" }
                .FirstOrDefault(candidate => Exact(Text(type), candidate, type, type: true));
            if (canonical != null) yield return new(entity, name, slot, canonical);
        }
    }

    private bool PersistenceAnnotation(int node, string name) =>
        HasAnnotation(node, "jakarta.persistence.", name) || HasAnnotation(node, "javax.persistence.", name);

    private IEnumerable<(string Entity, int Member, string Name, int Slot, int Type)> PersistentMembers()
    {
        foreach (int entity in Named(0).Where(n => Kind(n) == "class_declaration" && Valid(n)))
        {
            if (!PersistenceAnnotation(entity, "Entity") ||
                Child(entity, "delegation_specifier") >= 0) continue;
            string name = Text(Child(entity, "type_identifier"));
            if (name.Length == 0) continue;
            int body = Child(entity, "class_body");
            int[] parameters = Named(Child(entity, "primary_constructor")).Where(n => Kind(n) == "class_parameter").ToArray();
            bool directInitializer = !Named(body).Any(n => Kind(n) is "secondary_constructor" or "anonymous_initializer");
            var members = Named(body).Where(n => Kind(n) == "property_declaration").Concat(parameters);
            foreach (int member in members)
            {
                if (Text(Child(member, "binding_pattern_kind")) is not ("val" or "var") ||
                    Named(member).Any(n => Kind(n) is "getter" or "setter" or "property_delegate") || PersistenceAnnotation(member, "Transient") ||
                    Named(Child(member, "modifiers")).Any(n => Text(n).Contains("Transient", StringComparison.Ordinal))) continue;
                int variable = Kind(member) == "class_parameter" ? member : Child(member, "variable_declaration");
                int id = Child(variable, "simple_identifier");
                if (id >= 0 && Type(variable) is >= 0 and var type)
                    yield return (Qualified(Package, name), member, Text(id), directInitializer ? Array.IndexOf(parameters, member) : -1, type);
            }
        }
    }

    internal IEnumerable<StoredRepository> StoredRepositories()
    {
        const string jpa = "org.springframework.data.jpa.repository.JpaRepository";
        const string crud = "org.springframework.data.repository.CrudRepository";
        foreach (int repository in Named(0).Where(n => Kind(n) == "class_declaration" && Valid(n)))
        {
            if (!tree.Children(repository).Any(n => Text(n) == "interface") || Child(repository, "class_body") >= 0 ||
                Named(repository).Where(n => Kind(n) == "delegation_specifier").ToArray() is not [var baseType]) continue;
            int type = Child(baseType, "user_type");
            bool isJpa = Exact(Text(type), jpa, type, type: true);
            if (!isJpa && !Exact(Text(type), crud, type, type: true)) continue;
            int entityType = Type(Child(Child(type, "type_arguments"), "type_projection"));
            string name = Text(Child(repository, "type_identifier"));
            if (name.Length != 0 && ProjectTypeName(Text(entityType), entityType) is {} entity)
                yield return new(Qualified(Package, name), entity, isJpa);
        }
    }

    internal void SetStorageDeclarations(ILookup<string, StoredProperty> properties, ILookup<string, StoredRepository> repos)
    {
        storedProperties = properties;
        repositories = repos;
    }

    internal IEnumerable<StoredWrite> StorageWrites()
    {
        if (repositories == null || repositories.Count == 0) yield break;
        CollectParameters();
        if (parameters.Count == 0) yield break;
        for (int save = 1; save < tree.Count; save++)
        {
            if (StorageWriteOperation(save, allowAdapter: true) is not { Argument: var record, Repository: var repository } operation ||
                !Valid(save) || Reach(save).State != "reachable" || Statements(save) is not (>= 0 and var block) ||
                Lookup(record) is not { Member: false, Mutable: false, Value: >= 0 } local ||
                Callable(local.Declaration) != Callable(save) || Statements(local.Declaration) != block ||
                ConstructorType(local.Value) != repository.Entity || !Valid(block) || tree[block].End - tree[block].Start > 16384) continue;

            var assignments = new Dictionary<string, int>(StringComparer.Ordinal);
            bool escaped = false;
            foreach (int mention in ModelMentions(local, save))
            {
                int target = tree[mention].Parent;
                int write = tree[target].Parent;
                if (Receiver(target) != mention || Kind(write) != "assignment" || Statements(write) != block ||
                    !tree.Children(write).Any(n => Text(n) == "=") || Named(write).FirstOrDefault(-1) != target)
                {
                    escaped = true;
                    break;
                }
                assignments[Member(target)] = write;
            }
            if (escaped) continue;
            var identity = StoredIdentityAt(repository.Entity);
            int key = identity == null ? -1 : Assigned(identity.Name, identity.ConstructorSlot).Value;
            string? row = KeyValue(identity, key);
            foreach (var field in storedProperties![repository.Entity].Where(p => StoredPropertyAt(p.Entity, p.Name) != null))
            {
                var (value, write) = Assigned(field.Name, field.ConstructorSlot);
                if (value < 0) continue;
                foreach (var origin in Origins(value, "content", 0).Where(origin => origin.Evidence.Capability == "http_request_data"))
                    yield return new(new(repository.Type, repository.Entity, field.Name), origin.Evidence.Location,
                        Locate(write >= 0 ? write : value), Locate(save), row, row != null ? Locate(key) : null, operation.Adapter);
            }

            (int Value, int Assignment) Assigned(string name, int slot)
            {
                int write = assignments.GetValueOrDefault(name, -1);
                return (write >= 0 ? Named(write).LastOrDefault(-1) : slot >= 0 ? Argument(local.Value, name, slot) : -1, write);
            }
        }
    }

    private IEnumerable<int> ModelMentions(Binding local, int until)
    {
        for (int n = tree[local.Declaration].Next; n < until; n++)
            if (Kind(n) is "simple_identifier" or "interpolated_identifier" && Text(n) == Text(local.Name) &&
                Lookup(n)?.Name == local.Name) yield return n;
    }

    private StoredRepository? RepositoryAt(int receiver) =>
        ReceiverProjectType(receiver) is {} type && repositories?[type].Take(2).ToArray() is [var repository] ? repository : null;

    private StoredProperty? StoredPropertyAt(string entity, string property) =>
        storedProperties?[entity].Where(p => p.Name == property).Take(2).ToArray() is [var field] ? field : null;

    private StoredIdentity? StoredIdentityAt(string entity) =>
        StoredIdentities?[entity].Take(2).ToArray() is [var identity] ? identity : null;

    private string? KeyValue(StoredIdentity? identity, int n)
    {
        if (identity == null) return null;
        var value = Literal(n).Value;
        if (identity.Type == "kotlin.String" && value is StringLiteral text) return "string:" + text.Value;
        int origin = LocalOrigin(n);
        if (ConstantValue(origin) is >= 0 and var constant) origin = constant;
        string? numeric = value is NumberLiteral number ? number.Value : Kind(origin) == "long_literal" ? Text(origin) : null;
        if (identity.Type is "kotlin.Int" or "kotlin.Long" && numeric != null &&
            long.TryParse(numeric.TrimEnd('l', 'L').Replace("_", "", StringComparison.Ordinal),
                System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long key))
            return "integer:" + key.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return null;
    }

    private PathOrigin? StoredOrigin(int n)
    {
        if (storedWrites == null || storedWrites.Count == 0 || Kind(n) != "navigation_expression") return null;
        int model = Receiver(n), retrieval = LocalOrigin(model);
        if (Lookup(model) is {} binding && (binding.Mutable || ModelMentions(binding, model).Any())) return null;
        if (Kind(retrieval) == "postfix_expression" && Text(retrieval).EndsWith("!!", StringComparison.Ordinal))
            retrieval = LocalOrigin(Named(retrieval).FirstOrDefault(-1));
        if (StorageReadOperation(retrieval, allowAdapter: true) is not { Repository: var repository, Argument: var key } read ||
            StoredPropertyAt(repository.Entity, Member(n)) is not {} property)
            return null;
        string? row = KeyValue(StoredIdentityAt(repository.Entity), key);
        bool numeric = row?.StartsWith("integer:", StringComparison.Ordinal) == true;
        var writes = storedWrites[new(repository.Type, property.Entity, property.Name)]
            .Where(write => !numeric || write.RowKey == null || write.RowKey == row).Distinct().Take(4).ToArray();
        if (writes.Length == 0) return null;
        if (!storageSources.TryGetValue(n, out var evidence))
        {
            evidence = Add(n, StoredDefinition, new() { ["property"] = n }, "mehscan Kotlin Spring Data storage 1");
            storageSources.Add(n, evidence);
        }
        bool matchedKey = row != null && writes.All(write => write.RowKey == row);
        List<PathStep> steps = [new("alias", property.Declaration, null, "persisted entity property")];
        foreach (var write in writes)
        {
            steps.AddRange([new("alias", write.Input, null, "request input to the stored property"),
                new("assignment", write.Assignment, null, "write to the same entity property"),
                new("alias", write.Save, null, "save through the same repository type")]);
            if (write.KeyLocation is {} assigned && row != null && write.RowKey == row)
                steps.Add(new("alias", assigned, null, "assigned key matches the repository lookup key"));
            if (write.Adapter is {} adapter) steps.Add(new("alias", adapter, null, "source-owned storage adapter delegates the write"));
        }
        if (read.Adapter is {} reader) steps.Add(new("alias", reader, null, "source-owned storage adapter delegates the read"));
        if (matchedKey) steps.Add(new("alias", Locate(key), null, "repository lookup uses the same declared primary key"));
        return new(evidence, [.. steps],
            [matchedKey ? "The declared primary key matches. Confirm the deployed database partition and the write and read ordering." :
                "The storage relationship is for this repository and entity property. Row identity and deployed database configuration remain open."]);
    }

    private StorageOperation? StorageWriteOperation(int site, bool allowAdapter)
    {
        if (ReadCall(site) is not { Arguments: [var value], NamedArguments: false } call) return null;
        if (call.Method is "save" or "saveAndFlush" && RepositoryAt(call.Receiver) is {} repository &&
            (call.Method == "save" || repository.Jpa)) return new(repository, value);
        return allowAdapter ? AdapterOperation(site, call, write: true) : null;
    }

    private StorageOperation? StorageReadOperation(int retrieval, bool allowAdapter)
    {
        if (ReadCall(retrieval) is not { NamedArguments: false } call) return null;
        if (call is { Method: "orElseThrow" or "get", Arguments: [] } &&
            ReadCall(LocalOrigin(call.Receiver)) is { Method: "findById", Arguments: [var selector], NamedArguments: false } optional &&
            RepositoryAt(optional.Receiver) is {} optionalRepository)
            return new(optionalRepository, selector);
        if (call.Arguments is [var key] && RepositoryAt(call.Receiver) is {} repository &&
            (call.Method == "getReferenceById" && repository.Jpa ||
             Exact(call.Method, "org.springframework.data.repository.findByIdOrNull", retrieval)))
            return new(repository, key);
        return allowAdapter ? AdapterOperation(retrieval, call, write: false) : null;
    }
}
