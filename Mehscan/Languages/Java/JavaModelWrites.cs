namespace Mehscan;

internal sealed partial class JavaDocument
{
    private static readonly string[] WritableSecurityFields = ["role", "roles", "admin", "isAdmin", "enabled", "active", "ownerId", "accountId", "tenantId", "permissions", "balance"];
    private const string BeanUtils = "org.springframework.beans.BeanUtils";

    private void CollectModelWrites()
    {
        if (parameterSources.Count == 0) return;
        foreach (int save in operations)
        {
            if (Operation(save) != "save" || !Valid(save) || Lookup(Receiver(save)) is not {} repository ||
                project.Find(TypeReference(Text(repository.Type))) is not { RepositoryEntity: {} entity } ||
                Args(save) is not [int model] || Lookup(model) is not {} target || ShortName(Text(target.Type)) != ShortName(entity) ||
                project.Find(TypeReference(Text(target.Type))) is not {} declaration) continue;
            var fields = declaration.Document.ModelSecurityFields(declaration.Node);
            if (fields.Length == 0) continue;
            if (LocalInput(model) != null)
                Store(save, "spring-data-request-entity-mass-assignment", new() { ["input"] = model, ["input_type"] = target.Type },
                    ["mass-assignment", "request-entity", "direct-save"]);
            int owner = Method(save);
            foreach (int call in operations)
            {
                if (call >= save) break;
                if (!Contains(owner, call) || !Valid(call) || Method(call) != owner) continue;
                CollectModelTransfer(call, model, fields);
            }
        }
    }

    private string[] ModelSecurityFields(int type) =>
        Named(Field(type, "body")).Where(n => Kind(n) == "field_declaration")
            .SelectMany(n => Named(n).Where(child => Kind(child) == "variable_declarator").Select(child => FieldText(child, "name")))
            .Where(name => WritableSecurityFields.Contains(name, StringComparer.OrdinalIgnoreCase)).ToArray();

    private void CollectModelTransfer(int call, int target, string[] fields)
    {
        string method = Operation(call);
        int receiver = Receiver(call);
        if (method == "copyProperties" && StaticCall(call, BeanUtils))
        {
            int[] args = Args(call);
            if (args is not [int input, int destination, ..] || !SameValue(destination, target) || LocalInput(input) == null) return;
            var ignored = args.Skip(2).Select(n => (Literal(n).Value as StringLiteral)?.Value).ToHashSet(StringComparer.Ordinal);
            if (fields.All(field => ignored.Contains(field)))
                Add(call, "java-bean-copy-ignore-list-control", "validation", "resource_access", new() { ["input"] = input, ["target"] = destination },
                    ["CWE-915"], ["mass-assignment", "bean-copy", "sensitive-fields-ignored"], "high", PersistenceEngine);
            else
                Store(call, "bean-copy-persistent-mass-assignment", new() { ["input"] = input, ["target"] = destination },
                    ["mass-assignment", "bean-copy", "persistent-target"]);
        }
        else if (method == "readValue" && Operation(receiver) == "readerForUpdating" &&
            Instance(Receiver(receiver), "com.fasterxml.jackson.databind.ObjectMapper") && Args(receiver) is [int updated] &&
            SameValue(updated, target) && Args(call) is [int payload, ..] && LocalInput(payload) != null)
            Store(call, "jackson-persistent-update-mass-assignment", new() { ["input"] = payload, ["target"] = updated },
                ["mass-assignment", "jackson", "persistent-target"]);
        else if (method.StartsWith("set", StringComparison.Ordinal) && fields.Any(field => method.AsSpan(3).Equals(field, StringComparison.OrdinalIgnoreCase)) &&
            SameValue(receiver, target) && Args(call) is [int value] &&
            (LocalInput(value) != null || Operation(value).StartsWith("get", StringComparison.Ordinal) && Args(value).Length == 0 && LocalInput(Receiver(value)) != null))
            Store(call, "sensitive-field-explicit-request-assignment", new() { ["input"] = value, ["target"] = target },
                ["mass-assignment", "explicit-request-assignment", "sensitive-field"]);
    }

    private InputBinding? LocalInput(int n, int depth = 0)
    {
        if (depth >= 4 || Lookup(Unwrap(n)) is not {} binding || binding.IsField ||
            writes.GetValueOrDefault(binding.Name, []).Any(write => write < n)) return null;
        return parameterSources.TryGetValue(binding.Name, out var input) ? input :
            Stable(binding, n) ? LocalInput(binding.Value, depth + 1) : null;
    }

    private void Store(int n, string rule, Dictionary<string, int> captures, string[] tags) =>
        Add(n, "java-" + rule, "sensitive_operation", "resource_access", captures, ["CWE-915"], tags, "high", PersistenceEngine);
}
