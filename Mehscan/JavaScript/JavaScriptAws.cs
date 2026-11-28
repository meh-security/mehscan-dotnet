namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private IEnumerable<(int Node, string Request)> AwsFunctions(int handler, string request)
    {
        yield return (handler, request);
        var seen = new HashSet<int> { handler };
        foreach (int call in BodyNodes(handler).Where(n => Kind(n) == "call_expression"))
        {
            int callee = Callee(call);
            if (Kind(callee) != "identifier" || Lookup(Text(callee), call) is not {} binding) continue;
            int fn = Function(Kind(binding.Declaration)) ? binding.Declaration : binding.Value;
            if (!Function(Kind(fn)) || seen.Contains(fn)) continue;
            var args = Children(Field(call, "arguments")).ToArray();
            var parameters = Parameters(fn);
            int slot = Array.FindIndex(args, n => Kind(n) == "identifier" && Text(n) == request && Lookup(request, n)?.Declaration == handler);
            if (slot >= 0 && slot < parameters.Length && Kind(parameters[slot]) == "identifier" && seen.Add(fn)) yield return (fn, Text(parameters[slot]));
        }
    }

    private void CollectAws(int fn, string request, JavaScriptRoute route, bool handler)
    {
        var emitted = new List<(string Rule, int Node)>();
        void Fact(int node, int operand, string rule, string role, string kind, string capability, string[] tags, string canonical, string observed, string? cwe = null)
        {
            if (!ValidSite(node)) return;
            Procedural(node, rule, kind, capability, new() { [role] = operand }, cwe == null ? [] : [cwe], tags, "medium", ServerlessEngine,
                new(canonical, observed, "alias", "high"));
            var key = (Label + "-" + rule, node);
            emitted.Add(key);
            var item = observations[key];
            observations[key] = item with { Context = item.Context with { HttpRoutes = [route] } };
        }
        var members = new Dictionary<int, string>();
        foreach (int n in BodyNodes(fn))
        {
            int parent = tree[n].Parent;
            if (Kind(n) == "member_expression")
            {
                string value = Member(n);
                string? field = RequestField("aws-lambda", value, request, false);
                if (field == null || Lookup(request, n)?.Declaration != fn || Field(parent, "object") == n) continue;
                if (Kind(parent) == "variable_declarator" && Field(parent, "value") == n && Kind(Field(parent, "name")) == "identifier") members[parent] = field;
                else AddServerless(n, "value", value, "aws-lambda", route, field, null);
            }
            else if (Kind(n) == "identifier" && ValueBinding(n) is {} b && members.TryGetValue(b.Declaration, out string? field))
                AddServerless(n, "value", Text(n), "aws-lambda", route, field, null);
            else if (Kind(n) == "call_expression")
            {
                int callee = Callee(n), obj = Field(callee, "object");
                if (Kind(obj) != "identifier" || ValueBinding(obj) is not {} client || Kind(client.Value) != "new_expression") continue;
                string? service = Resolve(Member(Callee(client.Value)), client.Value).Name;
                string method = Text(Field(callee, "property")), observed = Member(callee);
                int arg = Children(Field(n, "arguments")).FirstOrDefault(-1);
                if (arg < 0) continue;
                if (service == "aws-sdk.DynamoDB.DocumentClient" && method is "put" or "update" or "delete" or "get" or "query" or "scan")
                    Fact(n, arg, "aws-dynamodb-operation", "operation", "sensitive_operation", "database_query", ["aws", "dynamodb", method, "data-store", "context-only"], service, observed);
                if (service != "aws-sdk.S3" || method is not ("putObject" or "upload" or "getObject" or "deleteObject")) continue;
                Fact(n, arg, "aws-s3-object-operation", "object", "sensitive_operation", method == "getObject" ? "filesystem_read" : "filesystem_write",
                    ["aws", "s3", method, "object-store", "context-only"], service, observed);
                if (QuotedRoute(PropertyValue(arg, "ACL")) == "public-read")
                    Fact(arg, arg, "aws-s3-public-object-acl", "acl", "security_configuration", "authorization",
                        ["aws", "s3", "public-read", "object-acl", "deployment-context-required"], service + ".ACL", "public-read", "CWE-732");
            }
            else if (handler && Kind(n) == "object")
            {
                int body = PropertyValue(n, "body");
                if (Member(body).EndsWith(".stack", StringComparison.Ordinal))
                    Fact(body, body, "lambda-stack-trace-response", "body", "sink", "http_request_handling",
                        ["aws", "lambda", "http-response", "stack-trace", "sensitive-output"], "aws-lambda.APIGatewayProxyResult.body", Text(body), "CWE-209");
                int headers = PropertyValue(n, "headers"), location = PropertyValue(headers, "Location");
                if (location < 0) location = PropertyValue(headers, "location");
                if (location >= 0) Fact(location, location, "lambda-redirect-response", "location", "sink", "redirect",
                    Literal(location).State == "known" ? ["aws", "lambda", "http-response", "redirect"] :
                    ["aws", "lambda", "http-response", "redirect", "review-origin:decision-critical", "review-language:" + Label],
                    "aws-lambda.APIGatewayProxyResult.headers.Location", Text(location), "CWE-601");
            }
        }
        foreach (var key in emitted)
        {
            var item = observations[key];
            var related = observations.Where(p => p.Value.Kind == "source" && p.Value.Capability == "http_request_data" &&
                p.Value.EnclosingSymbol == item.EnclosingSymbol).OrderBy(p => p.Key.Node).Select(p => p.Value.Id).Distinct().ToArray();
            if (related.Length > 0) observations[key] = item with { RelatedEvidence = related };
        }
    }
}
