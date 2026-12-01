namespace Mehscan;

internal sealed partial class KotlinDocument
{
    internal const string StoredSource = "kotlin-spring-data-persisted-string-source";
    private static readonly RuleDefinition StoredDefinition = new(StoredSource, "source", "stored_user_content", "medium", 1,
        ["CWE-79"], ["kotlin", "spring-data", "stored-data", "second-order"], []);
    internal sealed record StoredProperty(string Entity, string Name, Location Declaration, int ConstructorSlot);
    internal sealed record StoredRepository(string Type, string Entity, bool Jpa);
    internal readonly record struct StorageSlot(string Repository, string Entity, string Property);
    internal sealed record StoredWrite(StorageSlot Slot, Location Input, Location Assignment, Location Save);

    private ILookup<string, StoredRepository>? repositories;
    private ILookup<string, StoredProperty>? storedProperties;
    private ILookup<StorageSlot, StoredWrite>? storedWrites;
    private readonly Dictionary<int, KotlinEvidence> storageSources = [];

    internal IEnumerable<StoredProperty> StoredProperties()
    {
        foreach (int entity in Named(0).Where(n => Kind(n) == "class_declaration" && Valid(n)))
        {
            if (!(HasAnnotation(entity, "jakarta.persistence.", "Entity") || HasAnnotation(entity, "javax.persistence.", "Entity")) ||
                Child(entity, "delegation_specifier") >= 0) continue;
            string name = Text(Child(entity, "type_identifier"));
            if (name.Length == 0) continue;
            int body = Child(entity, "class_body");
            int[] parameters = Named(Child(entity, "primary_constructor")).Where(n => Kind(n) == "class_parameter").ToArray();
            bool directInitializer = !Named(body).Any(n => Kind(n) is "secondary_constructor" or "anonymous_initializer");
            var members = Named(body).Where(n => Kind(n) == "property_declaration").Concat(parameters);
            foreach (int member in members)
            {
                if (Text(Child(member, "binding_pattern_kind")) != "var" || Named(member).Any(n => Kind(n) is "getter" or "setter" or "property_delegate") ||
                    HasAnnotation(member, "jakarta.persistence.", "Transient") || HasAnnotation(member, "javax.persistence.", "Transient") ||
                    Named(Child(member, "modifiers")).Any(n => Text(n).Contains("Transient", StringComparison.Ordinal))) continue;
                int variable = Kind(member) == "class_parameter" ? member : Child(member, "variable_declaration");
                int id = Child(variable, "simple_identifier");
                if (id < 0 || !Exact(Text(Type(variable)), "kotlin.String", variable, type: true)) continue;
                yield return new(Qualified(Package, name), Text(id), Locate(member), directInitializer ? Array.IndexOf(parameters, member) : -1);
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
            if (ReadCall(save) is not { Method: "save" or "saveAndFlush", Arguments: [var record], NamedArguments: false } call ||
                RepositoryAt(call.Receiver) is not {} repository || call.Method == "saveAndFlush" && !repository.Jpa ||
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
            foreach (var field in storedProperties![repository.Entity].Where(p => StoredPropertyAt(p.Entity, p.Name) != null))
            {
                int write = assignments.GetValueOrDefault(field.Name, -1);
                int value = write >= 0 ? Named(write).LastOrDefault(-1) :
                    field.ConstructorSlot >= 0 ? Argument(local.Value, field.Name, field.ConstructorSlot) : -1;
                if (value < 0) continue;
                foreach (var origin in Origins(value, "content", 0).Where(origin => origin.Evidence.Capability == "http_request_data"))
                    yield return new(new(repository.Type, repository.Entity, field.Name), origin.Evidence.Location,
                        Locate(write >= 0 ? write : value), Locate(save));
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

    private PathOrigin? StoredOrigin(int n)
    {
        if (storedWrites == null || storedWrites.Count == 0 || Kind(n) != "navigation_expression") return null;
        int model = Receiver(n), retrieval = LocalOrigin(model);
        if (Lookup(model) is {} binding && (binding.Mutable || ModelMentions(binding, model).Any())) return null;
        if (Kind(retrieval) == "postfix_expression" && Text(retrieval).EndsWith("!!", StringComparison.Ordinal))
            retrieval = LocalOrigin(Named(retrieval).FirstOrDefault(-1));
        if (StorageReadRepository(retrieval) is not {} repository || StoredPropertyAt(repository.Entity, Member(n)) is not {} property)
            return null;
        var writes = storedWrites[new(repository.Type, property.Entity, property.Name)].Distinct().Take(4).ToArray();
        if (writes.Length == 0) return null;
        if (!storageSources.TryGetValue(n, out var evidence))
        {
            evidence = Add(n, StoredDefinition, new() { ["property"] = n }, "mehscan Kotlin Spring Data storage 1");
            storageSources.Add(n, evidence);
        }
        return new(evidence, [new("alias", property.Declaration, null, "persisted entity property"),
            .. writes.SelectMany(write => new PathStep[]
            {
                new("alias", write.Input, null, "request input to the stored property"),
                new("assignment", write.Assignment, null, "write to the same entity property"),
                new("alias", write.Save, null, "save through the same repository type")
            })], ["The storage relationship is for this repository and entity property. Row identity and deployed database configuration remain open."]);
    }

    private StoredRepository? StorageReadRepository(int retrieval)
    {
        if (ReadCall(retrieval) is not { NamedArguments: false } call) return null;
        if (call is { Method: "orElseThrow" or "get", Arguments: [] } &&
            ReadCall(LocalOrigin(call.Receiver)) is { Method: "findById", Arguments: [_], NamedArguments: false } optional)
            return RepositoryAt(optional.Receiver);
        if (call.Arguments.Length != 1 || RepositoryAt(call.Receiver) is not {} repository) return null;
        if (call.Method == "getReferenceById" && repository.Jpa ||
            Exact(call.Method, "org.springframework.data.repository.findByIdOrNull", retrieval))
            return repository;
        return null;
    }
}
