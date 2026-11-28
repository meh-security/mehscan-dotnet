namespace Mehscan;

internal sealed partial class CsharpDocument
{
    internal const string Controller = "csharp-aspnet-controller-parameter-source", Minimal = "csharp-aspnet-minimal-parameter-source";
    private static readonly string[] ServiceSuffixes = ["Service", "Repository", "DbContext", "Client", "Logger", "Options", "Configuration"];

    public void CollectHttp()
    {
        foreach (int method in methods)
        {
            var attrs = Attributes(method).ToArray();
            int owner = FindAncestor(method, "class_declaration");
            bool baseController = HasControllerBase(owner);
            if (!attrs.Any(a => a is "HttpGet" or "HttpPost" or "HttpPut" or "HttpDelete" or "HttpPatch" or "HttpHead" or "HttpOptions" or "AcceptVerbs") &&
                (attrs.Contains("NonAction") || !Modifier(method, "public") || Modifier(method, "static") ||
                 !(baseController || Name(owner).EndsWith("Controller", StringComparison.Ordinal)))) continue;
            int modelOwner = tree.Ancestors(method).FirstOrDefault(i => Kind(i) is "class_declaration" or "record_declaration", -1);
            bool model = Attributes(modelOwner).Contains("ApiController") || (modelOwner == owner ? baseController : HasControllerBase(modelOwner));
            foreach (int p in Parameters(method))
            {
                string type = Terminal(ParameterType(p));
                if (IsService(p, type)) continue;
                string? binding = Binding(p) ?? (FormFile(type) ? "from_form" : Scalar(type) ? "from_query" :
                    model && type.Length > 0 ? "from_model" : null);
                if (binding != null) AddParameter(p, Controller, Name(method), binding, false);
            }
        }

        foreach (int call in invocations)
        {
            int args = tree.Field(call, "arguments");
            if (args < 0) continue;
            string verb = Terminal(System.Text.Encoding.UTF8.GetString(tree.Source[tree[call].Start..tree[args].Start]).Trim());
            if (verb is not ("MapGet" or "MapPost" or "MapDelete" or "MapPatch" or "MapPut")) continue;
            var pair = Named(args).Take(2).Select(n => Kind(n) == "argument" ? Named(n).LastOrDefault(-1) : n).ToArray();
            if (pair.Length != 2 || Kind(pair[1]) != "lambda_expression") continue;
            string route = Text(pair[0]).Trim();
            if (!TemplateDocument.Literal(route) || route.Length < 2) continue;
            route = route[(route.StartsWith('@') ? 2 : 1)..^1];
            int parameters = tree.Field(pair[1], "parameters");
            bool implicitName = Kind(parameters) == "implicit_parameter";
            foreach (int p in implicitName ? [parameters] : Children(parameters, "parameter"))
            {
                string type = Terminal(ParameterType(p));
                if (IsService(p, type)) continue;
                string name = implicitName ? Text(p) : Name(p);
                string? binding = Binding(p) ?? (FormFile(type) ? "from_form" : RouteParameter(route, name) ? "from_route" :
                    implicitName || Scalar(type) ? "from_query" :
                    verb is "MapPost" or "MapPut" or "MapPatch" && declaredTypes.Contains(type) ? "from_body" : null);
                if (binding != null) AddParameter(p, Minimal, $"{verb} {route}", binding, false);
            }
        }
    }

    private bool HasControllerBase(int n)
    {
        foreach (int b in Bases(n))
            for (int i = b; i < tree[b].Next; i++)
                if (tree.Text(i).SequenceEqual("Controller"u8) || tree.Text(i).SequenceEqual("ControllerBase"u8)) return true;
        return false;
    }

    private static bool RouteParameter(string route, string name)
    {
        var remaining = route.AsSpan();
        int open;
        while ((open = remaining.IndexOf('{')) >= 0)
        {
            remaining = remaining[(open + 1)..];
            int next = remaining.IndexOf('{'), end = remaining.IndexOf('}');
            if (end < 0) return false;
            if (next >= 0 && next < end) continue;
            var candidate = remaining[..end].TrimStart('*');
            int bound = candidate.IndexOfAny(':', '?', '=');
            if ((bound >= 0 ? candidate[..bound] : candidate).Equals(name, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private bool IsService(int p, string type) =>
        Attributes(p).Any(a => a is "FromServices" or "FromKeyedServices") ||
        type is "HttpContext" or "HttpRequest" or "HttpResponse" or "ClaimsPrincipal" or "CancellationToken" or
            "IServiceProvider" or "IConfiguration" or "ILogger" or "IHostEnvironment" or "IWebHostEnvironment" ||
        ServiceSuffixes.Any(suffix => type.EndsWith(suffix, StringComparison.Ordinal));

    private string? Binding(int p)
    {
        foreach (var attribute in Attributes(p))
        {
            var result = attribute switch
            {
                "FromQuery" => "from_query", "FromRoute" => "from_route", "FromBody" => "from_body",
                "FromForm" => "from_form", "FromHeader" => "from_header", _ => null
            };
            if (result != null) return result;
        }
        return null;
    }

    private static bool FormFile(string type) => type is "IFormFile" or "IFormFileCollection" or "IEnumerable<IFormFile>" or "IFormFile[]";
    private static bool Scalar(string type) => type is "string" or "String" or "bool" or "Boolean" or "byte" or "sbyte" or
        "short" or "ushort" or "int" or "uint" or "long" or "ulong" or "float" or "double" or "decimal" or "char" or
        "Guid" or "DateTime" or "DateTimeOffset" or "TimeSpan";
}
