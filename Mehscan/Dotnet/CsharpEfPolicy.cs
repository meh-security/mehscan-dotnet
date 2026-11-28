namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string EfScoped = "csharp-ef-owner-scoped-query-control", EfLookup = "csharp-ef-unscoped-resource-query",
        EfMapped = "csharp-ef-explicit-field-update-control", EfMass = "csharp-ef-sensitive-model-mass-assignment",
        EfAllowed = "csharp-sensitive-field-allowlist-control", EfSelected = "csharp-request-selected-sensitive-response-field";
    public static readonly string[] EfPolicyRuleIds = [EfScoped, EfLookup, EfMapped, EfMass, EfAllowed, EfSelected];

    private readonly List<int> modelCalls = [];
    private static readonly ResourcePolicy OwnerPolicy = new("owner_scoped", "same EF predicate compares the resource to the authenticated principal");
    private static readonly ResourcePolicy UnknownPolicy = new("unknown", "request-selected key is present without an observed same-query owner or tenant predicate; verify global query filters and post-load resource authorization");
    private static readonly string[] KeyFields = ["Id", "ID", "OrderId", "OwnerId", "UserId", "AccountId", "TenantId"];
    private static readonly string[] OwnerFields = ["OwnerId", "UserId", "AccountId", "TenantId"];
    private static readonly string[] PrincipalValues = ["User.FindFirstValue(", "HttpContext.User.FindFirstValue(", "User.Identity.Name", "HttpContext.User.Identity.Name"];

    private static bool SensitiveField(string name) => name.ToLowerInvariant() is "role" or "roles" or "isadmin" or "isadministrator" or
        "password" or "passwordhash" or "securitystamp" or "concurrencystamp" or "totpsecret" or "mfarecoverycodes" or "apikey" or
        "secret" or "ownerid" or "userid" or "tenantid" or "accountid" or "balance";

    public bool HasModelOperations()
    {
        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function");
            if (Kind(fn) != "member_access_expression") continue;
            string method = Compact(Name(fn)).Split('<', 2)[0];
            if (method is "FromSql" or "SqlQuery" or "SqlQueryRaw" or "ExecuteSqlCommand" or "ExecuteSqlCommandAsync" or
                "Find" or "FindAsync" or "First" or "FirstAsync" or "FirstOrDefault" or "FirstOrDefaultAsync" or "Single" or "SingleAsync" or
                "SingleOrDefault" or "SingleOrDefaultAsync" or "ToList" or "ToListAsync" or "ToArray" or "ToArrayAsync" or
                "Add" or "AddAsync" or "Update" or "UpdateRange" or "SetValues" or "GetProperty") modelCalls.Add(call);
        }
        return modelCalls.Count > 0;
    }

    private string? ModelEntity(int site, string receiver, EfModel model)
    {
        string[] parts = receiver.Split('.', 3);
        if (ModelVariable(site, parts[0]) is not {} bound) return null;
        return EntityType(Compact(bound)) ?? (parts.Length > 1 ? model.Contexts.GetValueOrDefault(Terminal(bound.Trim().TrimEnd('?')))?.GetValueOrDefault(parts[1]) : null);
    }

    public void CollectEfPolicy(EfModel model)
    {
        foreach (int call in modelCalls)
        {
            int fn = tree.Field(call, "function"), receiver = tree.Field(fn, "expression"), input = FirstArgument(call);
            string method = Name(fn), target = Compact(Text(receiver));
            if (method is "GetProperty")
            {
                if (input >= 0) ResponseField(call, input, target, model);
                continue;
            }
            if (method == "SetValues")
            {
                if (target.EndsWith(".CurrentValues", StringComparison.Ordinal) && Identifier(Text(input).Trim()) &&
                    ModelVariable(call, Text(input).Trim()) is {} type)
                    ModelWrite(call, input, Terminal(type.Trim().TrimEnd('?')), method, model);
                continue;
            }
            if (method is "Update" or "UpdateRange" or "Add" or "AddAsync")
            {
                if (input >= 0 && ModelEntity(call, target, model) is {} entity) ModelWrite(call, input, entity, method, model);
                continue;
            }
            if (method is not ("Find" or "FindAsync" or "First" or "FirstAsync" or "FirstOrDefault" or "FirstOrDefaultAsync" or
                "Single" or "SingleAsync" or "SingleOrDefault" or "SingleOrDefaultAsync" or "ToList" or "ToListAsync" or "ToArray" or "ToArrayAsync")) continue;
            int where = target.IndexOf(".Where(", StringComparison.Ordinal);
            if (ModelEntity(call, where < 0 ? target : target[..where], model) is not {} resource) continue;
            bool find = method is "Find" or "FindAsync";
            int operand = find || where < 0 ? input : receiver;
            if (operand < 0) continue;
            string filter = Compact(Text(operand));
            if (!find && !KeyFields.Any(f => filter.Contains("." + f + "==", StringComparison.Ordinal)) &&
                !filter.Contains(".Id.Equals(", StringComparison.Ordinal) && !filter.Contains(".ID.Equals(", StringComparison.Ordinal)) continue;
            bool scoped = OwnerFields.Any(f => PrincipalValues.Any(p => filter.Contains("." + f + "==" + p, StringComparison.Ordinal)));
            string[] tags = scoped ? ["ef-core", "resource-access", "owner-or-tenant-scoped"] :
                ["ef-core", "resource-access", "request-selected-key", "needs-verification", "verify-global-query-filter-or-resource-authorization"];
            if (!scoped && find && Named(tree.Field(call, "arguments")).Count(n => Kind(n) != "comment") == 1 &&
                RecordReload(call, operand, receiver, method, [.. tags, "model:" + resource, "operation:" + method])) continue;
            Policy(call, operand, scoped ? EfScoped : EfLookup, scoped, "filter", "CWE-639", [.. tags, "model:" + resource, "operation:" + method], scoped ? OwnerPolicy : UnknownPolicy);
        }
    }

    private void ModelWrite(int call, int input, string entity, string method, EfModel model)
    {
        if (!model.Sensitive.TryGetValue(entity, out var fields)) return;
        if (Identifier(Text(input).Trim()))
            Policy(call, input, EfMass, false, "assigned_fields", "CWE-915", ["ef-core", "mass-assignment", "model-write",
                "model:" + entity, "sensitive-fields:" + string.Join(',', fields), "operation:" + method]);
        else if (Kind(input) == "object_creation_expression")
        {
            for (int n = input + 1; n < tree[input].Next; n++)
            {
                if (Kind(n) != "assignment_expression") continue;
                string name = Compact(Text(tree.Field(n, "left")));
                if (fields.Contains(name.StartsWith("this.", StringComparison.Ordinal) ? name[5..] : name)) return;
            }
            Policy(call, input, EfMapped, true, "assigned_fields", "CWE-915", ["ef-core", "model-write", "explicit-field-mapping", "model:" + entity]);
        }
    }

    private void ResponseField(int call, int input, string target, EfModel model)
    {
        string selector = Text(input).Trim();
        if (!Identifier(selector)) return;
        string? type = target.StartsWith("typeof(", StringComparison.Ordinal) && target.EndsWith(')') ? target[7..^1] :
            target.EndsWith(".GetType()", StringComparison.Ordinal) ? ModelVariable(call, target[..^10]) : null;
        if (type == null) return;
        string entity = Terminal(type.Trim().TrimEnd('?'));
        if (!model.Sensitive.TryGetValue(entity, out var fields) || !tree.Ancestors(call).Any(n => Kind(n) == "invocation_expression" &&
            Terminal(Compact(Text(tree.Field(n, "function")))) is "Ok" or "Json" or "JsonResult")) return;
        int allowlist = SafeFieldAllowlist(call, selector, fields);
        if (allowlist >= 0)
            Policy(allowlist, input, EfAllowed, true, "field_selector", "CWE-200", ["aspnet-core", "reflection", "response-field-selection", "literal-allowlist", "model:" + entity]);
        else
            Policy(call, input, EfSelected, false, "field_selector", "CWE-200", ["aspnet-core", "reflection", "response-field-selection", "model:" + entity, "sensitive-fields:" + string.Join(',', fields)]);
    }

    private int SafeFieldAllowlist(int site, string selector, SortedSet<string> sensitive)
    {
        int method = FindAncestor(site, "method_declaration");
        if (method < 0) return -1;
        foreach (int call in invocations)
        {
            if (call < method) continue;
            if (call >= site) break;
            string fn = Compact(Text(tree.Field(call, "function")));
            if (!fn.EndsWith(".Contains", StringComparison.Ordinal)) return -1;
            if (Text(FirstArgument(call)).Trim() != selector) continue;
            int guard = FindAncestor(call, "if_statement");
            if (guard < 0 || Compact(Text(tree.Field(guard, "condition"))) != "!" + fn + "(" + selector + ")" ||
                Termination(tree.Field(guard, "consequence")) == null) continue;
            int decl = ReceiverDeclarations(fn[..^9]).FirstOrDefault(n => method < n && n < call && Kind(n) == "variable_declarator", -1);
            if (decl < 0) return -1;
            bool hasValue = false, allowed = true;
            for (int n = decl; n < tree[decl].Next; n++)
            {
                if (Kind(n) != "string_literal") continue;
                string value = Text(n);
                if (value.Length < 2 || value[0] != '"' || value[^1] != '"') continue;
                hasValue = true;
                if (sensitive.Contains(value[1..^1])) { allowed = false; break; }
            }
            if (hasValue && allowed) return decl;
        }
        return -1;
    }

    private void Policy(int site, int operand, string rule, bool control, string role, string cwe, string[] tags, ResourcePolicy? policy = null) =>
        AddObservation(site, operand, rule, control ? "validation" : "sink", "resource_access", role, [cwe], tags, EfEngine, "medium", includeLiteral: false, policy: policy);
}
