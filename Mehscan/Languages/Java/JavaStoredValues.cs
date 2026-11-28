namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string StoredSource = "java-persisted-user-command-construction-source";
    private const string StoredSink = "java-proved-shell-helper-invocation";
    private const string StoredWrite = "java-stored-command-property-persistence";
    internal readonly record struct StoredSlot(string Repository, string Entity, string Property);
    internal sealed record StoredValue(StoredSlot Slot, JavaDocument Document, int Setter, int Value, string InputId);
    private sealed record ProcessConsumer(int Execution, bool Shell);
    private sealed record RetrievedValue(int Retrieval, int Getter, StoredSlot Slot);
    private readonly Dictionary<int, PathStep[]> storedSteps = [];

    internal IEnumerable<StoredValue> CollectStoredWrites()
    {
        if (parameterSources.Count == 0) yield break;
        foreach (int save in operations)
        {
            if (Operation(save) != "save" || Args(save) is not [int model] ||
                !TryRepository(save, out var repository, out var entity) || !LocalModel(model, entity) || Guarded(save)) continue;
            int block = Block(save), owner = Method(save);
            Dictionary<string, int> setters = new(StringComparer.Ordinal);
            foreach (int call in operations)
            {
                if (call >= save) break;
                if (Method(call) == owner && Block(call) == block && SameValue(Receiver(call), model) &&
                    Property(call, "set", entity) is {} property) setters[property] = call;
            }
            foreach (var (property, setter) in setters)
            {
                if (Args(setter) is not [int value] || StoredInput(value) is not {} input) continue;
                yield return new(new(repository.QualifiedName, entity.QualifiedName, property), this, setter, value, input.Evidence.Id);
            }
        }
    }

    internal IEnumerable<string> ProcessHelperNames() => observations.Values
        .Where(o => o.Item.RuleId == "java-process-execution" && Operation(o.Node) == "exec")
        .Select(o => o.Item.EnclosingSymbol).OfType<string>();

    internal void CollectStoredReads(ILookup<StoredSlot, StoredValue> stored, HashSet<string> helpers)
    {
        foreach (int call in operations)
        {
            if (!Valid(call) || Kind(call) != "method_invocation") continue;
            int command;
            ProcessConsumer? implementation = null;
            JavaDocument? helper = null;
            if (observations.TryGetValue(("java-process-execution", call), out var sink) &&
                sink.Operands.TryGetValue("command", out int operand)) command = operand;
            else
            {
                if (!helpers.Contains(Operation(call)) || Lookup(Receiver(call)) is not {} b ||
                    project.Find(TypeReference(Text(b.Type))) is not { Interface: false } owner ||
                    Args(call) is not [int arg] ||
                    owner.Document.ProvedProcessOperand(owner.Node, Operation(call)) is not {} consumer) continue;
                command = arg;
                implementation = consumer;
                helper = owner.Document;
            }

            int expression = ValueOrigin(command);
            var matches = StoredOperands(expression, 0)
                .SelectMany(read => stored[read.Slot].Select(write => (Read: read, Write: write.Document.RecordStoredWrite(write))))
                .Where(pair => pair.Write != null).Select(pair => (pair.Read, Write: pair.Write!))
                .DistinctBy(pair => (pair.Read.Getter, pair.Write.Id)).OrderBy(pair => pair.Write.Id, StringComparer.Ordinal).ToArray();
            if (matches.Length == 0) continue;
            var source = Add(expression, StoredSource, "source", "stored_user_content", [], ["CWE-78"],
                ["stored-data", "user-controlled", "command-construction", "second-order"], "high", UploadEngine,
                related: matches.Select(pair => pair.Write.Id).Distinct(StringComparer.Ordinal).ToArray());
            if (source == null) continue;
            storedSteps.TryAdd(expression, matches.SelectMany(pair => new PathStep[]
            {
                new("alias", pair.Write.Location, pair.Write.Id, "persisted " + pair.Read.Slot.Property),
                new("alias", Location(pair.Read.Retrieval), null, "repository retrieval"),
                new("alias", Location(pair.Read.Getter), null, "read " + pair.Read.Slot.Property)
            }).Distinct().ToArray());
            if (helper == null || implementation == null) continue;
            var evidence = Add(call, StoredSink, "sink", "process_execution", new() { ["command"] = command }, ["CWE-78"],
                ["process", "project-proved-helper", implementation.Shell ? "process-invocation:shell-command" : "process-invocation:executable-selection"],
                "high", UploadEngine);
            if (evidence != null) evidence.Captures!["helper_execution"] = helper.Capture(implementation.Execution);
        }
    }

    private JavaEvidence? RecordStoredWrite(StoredValue write)
    {
        if (observations.TryGetValue(("java-uploaded-original-filename-persistence", write.Setter), out var existing)) return existing.Item;
        return Add(write.Setter, StoredWrite, "sensitive_operation", "stored_user_content", new() { ["value"] = write.Value }, ["CWE-78"],
            ["stored-data", "command-property", "database-persistence"], "high", UploadEngine, related: [write.InputId]);
    }

    private ProcessConsumer? ProvedProcessOperand(int owner, string name)
    {
        var methods = Implementations(owner, name, 1).Take(2).ToArray();
        if (methods is not [int target]) return null;
        int parameter = ParameterName(target, 0);
        foreach (var observation in observations.Values)
        {
            int call = observation.Node;
            if (observation.Item.RuleId != "java-process-execution" || Method(call) != target ||
                Operation(call) != "exec" || Guarded(call) || !observation.Operands.TryGetValue("command", out int actual)) continue;
            int value = ValueOrigin(actual);
            if (Lookup(value)?.Name == parameter && !writes.GetValueOrDefault(parameter, []).Any(n => n < value))
                return new(call, false);
            if (Kind(value) == "array_creation_expression") value = Field(value, "value");
            if (Kind(value) == "array_initializer" && Named(value).ToArray() is [int program, int option, int command] &&
                Literal(program).Value is StringLiteral { Value: "sh" or "bash" or "/bin/sh" or "/bin/bash" } &&
                Literal(option).Value is StringLiteral { Value: "-c" } &&
                SameUnchangedParameter(command, parameter)) return new(call, true);
        }
        return null;
    }

    private bool SameUnchangedParameter(int n, int parameter) => Lookup(ValueOrigin(n))?.Name == parameter &&
        !writes.GetValueOrDefault(parameter, []).Any(write => write < n);

    private IEnumerable<RetrievedValue> StoredOperands(int n, int depth)
    {
        if (n < 0 || depth >= MaximumFlowDepth) yield break;
        n = ValueOrigin(n);
        if (StoredRead(n) is {} read) { yield return read; yield break; }
        IEnumerable<int> operands;
        if (Kind(n) == "binary_expression" && FieldText(n, "operator") == "+") operands = [Field(n, "left"), Field(n, "right")];
        else if (Operation(n) == "format" && StaticCall(n, "java.lang.String") && Args(n) is [int format, .. var args] &&
            Literal(format).Value is StringLiteral literal && SimpleFormatSlots(literal.Value) is int slots && slots >= 1 && slots <= args.Length)
            operands = args.Take(slots);
        else yield break;
        foreach (int operand in operands)
        foreach (var match in StoredOperands(operand, depth + 1))
            yield return match;
    }

    private static int SimpleFormatSlots(string format)
    {
        int result = 0;
        for (int i = 0; i < format.Length; i++)
        {
            if (format[i] != '%') continue;
            if (++i >= format.Length) return -1;
            if (format[i] == 's') result++;
            else if (format[i] is not ('%' or 'n')) return -1;
        }
        return result;
    }

    private RetrievedValue? StoredRead(int n)
    {
        if (!Operation(n).StartsWith("get", StringComparison.Ordinal) || Args(n).Length != 0) return null;
        int model = Receiver(n), query = ValueOrigin(model);
        if (Operation(query) is "orElseThrow" or "get" && Args(query).Length == 0)
        {
            query = ValueOrigin(Receiver(query));
            if (!TryRepository(query, out var optional, out _) || !optional.SpringRepository) return null;
        }
        if (Operation(query) is not ("findById" or "getReferenceById") || Args(query).Length != 1 ||
            !TryRepository(query, out var repo, out var entity) || !LocalModel(model, entity) ||
            !repo.SpringRepository && !repo.Document.DeclaresModelLookup(repo.Node, Operation(query), entity.QualifiedName) ||
            Property(n, "get", entity) is not {} property) return null;
        if (operations.Any(call => call > query && call < n && SameValue(Receiver(call), model) && Property(call, "set", entity) == property))
            return null;
        return new(query, n, new(repo.QualifiedName, entity.QualifiedName, property));
    }

    private bool DeclaresModelLookup(int owner, string operation, string entity)
    {
        var matches = Named(Field(owner, "body")).Where(method => Kind(method) == "method_declaration" &&
            FieldText(method, "name") == operation && Parameters(method).Count() == 1).Take(2).ToArray();
        return matches is [int lookup] && TypeReference(FieldText(lookup, "type")) == entity;
    }

    private bool TryRepository(int call, out ProjectType repository, out ProjectType entity)
    {
        if (Lookup(Receiver(call)) is {} b && project.Find(TypeReference(Text(b.Type))) is { RepositoryEntity: {} model } owner &&
            project.Find(owner.Document.TypeReference(model)) is {} declaration)
        {
            repository = owner;
            entity = declaration;
            return true;
        }
        repository = entity = null!;
        return false;
    }

    private bool LocalModel(int model, ProjectType entity) => Lookup(model) is {} binding && !binding.IsField &&
        (TypeReference(Text(binding.Type)) == entity.QualifiedName || Text(binding.Type) == "var" && Stable(binding, model));

    private string? Property(int call, string prefix, ProjectType entity)
    {
        string method = Operation(call);
        if (method.Length <= prefix.Length || !method.StartsWith(prefix, StringComparison.Ordinal)) return null;
        string name = char.ToLowerInvariant(method[prefix.Length]) + method[(prefix.Length + 1)..];
        return entity.Document.HasProperty(entity.Node, name, method, prefix == "set") ? name : null;
    }

    private bool HasProperty(int entity, string property, string method, bool setter)
    {
        int body = Field(entity, "body");
        if (!Named(body).Where(n => Kind(n) == "field_declaration").SelectMany(Named)
            .Any(n => Kind(n) == "variable_declarator" && FieldText(n, "name") == property)) return false;
        var implementations = Implementations(entity, method, setter ? 1 : 0).Take(2).ToArray();
        if (implementations.Length == 0) return true;
        if (implementations is not [int impl] || Named(Field(impl, "body")).ToArray() is not [int statement]) return false;
        int expression = Named(statement).FirstOrDefault(-1);
        if (setter)
        {
            if (Kind(expression) != "assignment_expression" || FieldText(expression, "operator") != "=" ||
                Lookup(Field(expression, "right"))?.Name != ParameterName(impl, 0)) return false;
            expression = Field(expression, "left");
        }
        else if (Kind(statement) != "return_statement") return false;
        return Lookup(expression) is { IsField: true } field && Text(field.Name) == property;
    }

    private InputBinding? StoredInput(int n)
    {
        n = ValueOrigin(n);
        if (LocalInput(n) is {} direct) return direct;
        int receiver = Receiver(n);
        if (Operation(n) == "getOriginalFilename" && Instance(receiver, MultipartType)) return LocalInput(receiver);
        return Lookup(receiver) is {} b && project.Find(TypeReference(Text(b.Type))) is {} model &&
            Args(n).Length == 0 && Property(n, "get", model) != null ? LocalInput(receiver) : null;
    }

    private int ValueOrigin(int n)
    {
        n = Unwrap(n);
        for (int depth = 0; depth < MaximumFlowDepth && Lookup(n) is {} b && !b.IsField && Stable(b, n); depth++)
            n = Unwrap(b.Value);
        return n;
    }

    private int Block(int n) => Ancestor(n, kind => kind == "block");
}
