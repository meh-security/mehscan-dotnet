namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string PrivilegeSink = "csharp-request-controlled-role-assignment", PrivilegeReview = "csharp-identity-role-assignment-review",
        PrivilegeGuard = "csharp-role-assignment-caller-control", PrivilegeEngine = "mehscan csharp bounded privilege assignment 1";
    public static readonly string[] PrivilegeRuleIds = [PrivilegeSink, PrivilegeReview, PrivilegeGuard];

    public void CollectPrivileges()
    {
        bool addToRole = tree.Source.IndexOf("AddToRoleAsync"u8) >= 0;
        if (!addToRole && tree.Source.IndexOf("Update"u8) < 0) return;
        HashSet<int> reportedGuards = [];
        HashSet<string> managers = new(StringComparer.Ordinal);
        if (addToRole && (Imports("Microsoft.AspNetCore.Identity") || Compact(Text(0)).Contains("Microsoft.AspNetCore.Identity.UserManager<")))
        {
            for (int n = 0; n < tree.Count; n++)
            {
                if (Kind(n) is not ("variable_declaration" or "parameter") || !Compact(Text(n)).Contains("UserManager<")) continue;
                for (int v = n; v < tree[n].Next; v++)
                    if (Kind(v) is "variable_declarator" or "parameter") managers.Add(Name(v));
            }
        }
        foreach (int method in methods)
        {
            string symbol = Name(method);
            var sources = Evidence.Where(e => e.Kind == "source" && e.Capability == "http_request_data" &&
                e.EnclosingSymbol == symbol && e.Captures?.ContainsKey("parameter") == true).ToArray();
            for (int n = method + 1; n < tree[method].Next; n++)
            {
                if (Kind(n) == "method_declaration") { n = tree[n].Next - 1; continue; }
                if (Kind(n) == "assignment_expression" && sources.Length != 0)
                {
                    int left = tree.Field(n, "left"), right = tree.Field(n, "right");
                    if (Kind(left) != "member_access_expression" || Name(left).ToLowerInvariant() is not
                        ("role" or "roles" or "isadmin" or "isadministrator" or "permission" or "permissions" or "privilege" or "privileges")) continue;
                    string target = Text(tree.Field(left, "expression")).Trim();
                    if (!Identifier(target) || Bound(right) is not {} input) continue;
                    bool persisted = false;
                    for (int after = tree[n].Next; after < tree[method].Next && !persisted; after++)
                    {
                        if (Kind(after) != "invocation_expression" || tree[after].Start <= tree[n].End) continue;
                        string call = Compact(Text(after));
                        persisted = call.Contains(".Update(" + target) || call.Contains(".UpdateAsync(" + target) || call.Contains(".UpdateRange(" + target);
                    }
                    if (persisted && !Controlled(n)) Assignment(n, left, right, -1, input, true);
                }
                else if (managers.Count != 0 && Kind(n) == "invocation_expression")
                {
                    string function = Compact(Text(tree.Field(n, "function")));
                    if (!function.EndsWith(".AddToRoleAsync", StringComparison.Ordinal)) continue;
                    string receiver = function[..^".AddToRoleAsync".Length];
                    if (!managers.Contains(receiver.StartsWith("this.", StringComparison.Ordinal) ? receiver[5..] : receiver)) continue;
                    int arg = Named(tree.Field(n, "arguments")).Skip(1).FirstOrDefault(-1);
                    if (arg < 0 || Controlled(n)) continue;
                    int role = Kind(arg) == "argument" ? Named(arg).FirstOrDefault(arg) : arg;
                    int decision = tree.Ancestors(n).TakeWhile(a => a != method).Where(a => Kind(a) == "if_statement")
                        .Select(a => tree.Field(a, "condition")).FirstOrDefault(a => Bound(a) != null, -1);
                    if (decision < 0 || Bound(decision) is not {} input)
                    {
                        var item = AddObservation(n, n, PrivilegeReview, "sensitive_operation", "authorization", "operation", ["CWE-862", "CWE-915"],
                            ["identity", "role-assignment", "needs-verification", "verify-server-owned-caller-privilege"], PrivilegeEngine, "medium", includeLiteral: false);
                        item.Captures!.Add("role", Capture(role));
                        continue;
                    }
                    string parameter = input.Captures!["parameter"].Text + ".";
                    int prior = -1;
                    for (int i = method + 1; i < n; i++)
                    {
                        if (Kind(i) != "if_statement" || tree[i].End >= tree[n].Start) continue;
                        int condition = tree.Field(i, "condition");
                        string text = Compact(Text(condition));
                        if (text.Contains(parameter) && (text.Contains("admin", StringComparison.OrdinalIgnoreCase) ||
                            text.Contains("role", StringComparison.OrdinalIgnoreCase) || text.Contains("privilege", StringComparison.OrdinalIgnoreCase)) &&
                            Rejects(tree.Field(i, "consequence"))) { prior = condition; break; }
                    }
                    Assignment(n, decision, role, prior, input, false);
                }
            }

            DotnetEvidence? Bound(int expression)
            {
                string text = Compact(Text(expression));
                return sources.FirstOrDefault(e => text == e.Captures!["parameter"].Text || text.Contains(e.Captures["parameter"].Text + "."));
            }

            bool Controlled(int op)
            {
                int owner = FindAncestor(method, "class_declaration"), guard = -1;
                int classBody = tree.Field(owner, "body");
                foreach (var (start, end) in new[] { (method, tree[method].Next), (owner, classBody) })
                {
                    for (int a = start; a >= 0 && a < end; a++)
                    {
                        if (Kind(a) != "attribute") continue;
                        string text = Compact(Text(a));
                        if (text.StartsWith("Authorize(", StringComparison.Ordinal) && text.Contains("Roles=")) { guard = a; break; }
                    }
                    if (guard >= 0) break;
                }
                if (guard < 0)
                    for (int i = method + 1; i < tree[method].Next; i++)
                    {
                        if (Kind(i) != "if_statement") continue;
                        int condition = tree.Field(i, "condition"), body = tree.Field(i, "consequence");
                        string text = Compact(Text(condition));
                        if (text.Contains("User.IsInRole(") && (ContainsNode(body, op) || tree[i].End < tree[op].Start &&
                            text.TrimStart('(').StartsWith('!') && Rejects(body))) { guard = condition; break; }
                    }
                if (guard < 0) return false;
                if (!reportedGuards.Add(guard)) return true;
                var item = AddObservation(guard, guard, PrivilegeGuard, "guard", "authorization", "caller_policy", ["CWE-862", "CWE-915"],
                    ["identity", "role-assignment", "server-owned-caller-authorization"], PrivilegeEngine, "medium", includeLiteral: false);
                item.Captures!.Add("operation", Capture(op));
                return true;
            }
        }
    }

    private bool Rejects(int branch)
    {
        if (branch >= 0)
            for (int n = branch; n < tree[branch].Next; n++)
                if (Kind(n) is "return_statement" or "throw_statement") return true;
        return false;
    }

    private void Assignment(int op, int assigned, int role, int guard, DotnetEvidence input, bool property)
    {
        var sink = AddObservation(op, op, PrivilegeSink, "sink", "resource_access", "operation", ["CWE-862", "CWE-915"],
            ["identity", "role-assignment", property ? "request-controlled-value" : "request-controlled-decision",
                property ? "persisted-privilege-property" : "client-controlled-authorization", "needs-verification", "verify-server-owned-caller-privilege"],
            PrivilegeEngine, "medium", [input.Id], includeLiteral: false);
        var captures = sink.Captures!;
        captures.Add("assigned_fields", Capture(assigned));
        captures.Add("role", Capture(role));
        if (property) captures.Add("assignment", Capture(op));
        List<PathStep> steps = [];
        if (guard >= 0)
        {
            captures.Add("client_authorization_guard", Capture(guard));
            steps.Add(new("ineffective_protection", captures["client_authorization_guard"].Location, null, "request-bound model property cannot establish caller privilege"));
        }
        if (!Usable(input) || !Usable(sink)) return;
        steps.Add(property ? new("assignment", sink.Location, null, "request-bound privilege value assigned to a persisted identity property") :
            Alias(assigned, "request-bound decision controls administrative role assignment"));
        steps.Add(Alias(role, "role selected for identity assignment"));
        AddInputPath(input, sink, [.. steps], reason: "csharp_privilege_assignment_relationship_is_syntactic", cwes: ["CWE-915"]);
    }
}
