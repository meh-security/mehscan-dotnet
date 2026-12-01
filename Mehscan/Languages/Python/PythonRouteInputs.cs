namespace Mehscan;

internal sealed partial class PythonDocument
{
    private static readonly RuleDefinition DjangoHandler = new("python-django-handler-entrypoint", "entrypoint", "http_request_handling", "high", 1,
        [], ["http", "django", "bound-route"], []);
    private readonly Dictionary<int, PythonHttpRoute[]> handlerRoutes = [];

    private void AddRouteInputs(RuleDefinition rule, Dictionary<int, PythonEvidence> output)
    {
        foreach (var (handler, registrations) in routedHandlers)
        {
            handlerRoutes[handler] = [.. registrations.SelectMany(registration => registration.Routes).DistinctBy(route => (route.Method, route.Path))];
            var frameworks = registrations.Select(route => route.Framework).Distinct(StringComparer.Ordinal).ToArray();
            if (frameworks.Length != 1) continue;
            string framework = frameworks[0];
            var signature = Signature(handler, allowVariadic: true);
            if (signature == null) continue;
            var request = framework switch
            {
                "django" or "django-class" => "django.http.HttpRequest",
                "drf" or "drf-class" => "rest_framework.request.Request",
                _ => null
            };
            int slot = framework is "django-class" or "drf-class" ? 1 : 0;
            int requestParameter = request != null && slot < signature.Length && signature[slot].Positional
                ? signature[slot].Declaration : -1;
            if (requestParameter >= 0) routeRequests[handler] = (requestParameter, request!);

            string routeFamily = request != null ? "django" : framework;
            var sourceRule = rule with { Id = framework == "connexion" ? "python-openapi-operation-parameter" : "python-" + routeFamily + "-route-parameter",
                Version = 1, Tags = [.. rule.Tags, "route-parameter"] };
            foreach (var parameter in signature)
            {
                if (parameter.Declaration == requestParameter || !StableParameter(handler, parameter)) continue;
                var bindings = registrations.Where(registration => RouteBindsParameter(registration, parameter.Name)).ToArray();
                if (bindings.Length == 0) continue;
                routeParameters.Add((handler, parameter.Name), parameter.Declaration);
                if (bindings.All(binding => binding.ObjectBodies?.Contains(parameter.Name) == true))
                    objectBodyParameters.Add(parameter.Declaration);
                var evidence = Observe(sourceRule, parameter.Declaration, Locate(parameter.Declaration), new() { ["name"] = parameter.Declaration },
                    sourceRule.Tags, RouteBindingFacts(bindings), null);
                output.Add(parameter.Declaration, WithRouteContext(evidence, handler));
            }
        }
    }

    private bool StableParameter(int handler, ArgumentSlot parameter) =>
        flowParameters.GetValueOrDefault((handler, parameter.Name), -1) == parameter.Declaration;

    private void AddResolvedHandlers(List<PythonEvidence> output)
    {
        foreach (var (handler, registrations) in routedHandlers)
        {
            bool django = registrations.Any(registration => registration.Framework is "django" or "django-class" or "drf" or "drf-class");
            if (!django && !registrations.Any(registration => registration.Framework == "connexion")) continue;
            int name = Field(handler, "name");
            var rule = django ? DjangoHandler : OpenApiHandler;
            var definition = Observe(rule, name, Locate(name), new() { ["handler"] = name },
                rule.Tags, RouteBindingFacts(registrations), null);
            output.Add(WithRouteContext(definition with { EnclosingSymbol = Text(name) }, handler));
            if (mutations != null)
                foreach (var registration in registrations.Where(registration => registration.Framework != "connexion" && registration.Routes.Any(IsMutationRoute)))
                    mutations.Registrations.Add(new(handler, name, -1, registration.Registration, registration.Routes, registration.Mounts));
        }
    }

    private static OperandFact[] RouteBindingFacts(IEnumerable<RouteBinding> routes) => [.. routes.SelectMany(route => route.Mounts.Prepend(route.Registration))
        .Distinct().Take(8).Select(site => new OperandFact("route_registration", "semantic_definition", site,
            "framework handler registration", ["runtime_registration"]))];

    private static bool RouteBindsParameter(RouteBinding route, string name)
    {
        if (route.DeclaredParameters != null) return route.DeclaredParameters.Contains(name);
        if (RouteBindsParameter(route.Template, name, route.Framework == "fastapi", route.Regex)) return true;
        return !route.Regex && route.Routes.Any(candidate => RouteBindsParameter(candidate.Path, name, route.Framework == "fastapi", false));
    }

    private static bool RouteBindsParameter(ReadOnlySpan<char> template, string name, bool braces, bool regex)
    {
        while (!template.IsEmpty)
        {
            int start = regex ? template.IndexOf("(?P<", StringComparison.Ordinal) : template.IndexOf(braces ? '{' : '<');
            if (start < 0) break;
            template = template[(start + (regex ? 4 : 1))..];
            int end = template.IndexOf(braces ? '}' : '>');
            if (end < 0) break;
            var token = template[..end];
            int colon = token.IndexOf(':');
            if (!regex && colon >= 0) token = braces ? token[..colon] : token[(colon + 1)..];
            if (token.SequenceEqual(name.AsSpan())) return true;
            template = template[(end + 1)..];
        }
        return false;
    }

    private int RouteParameterSource(int node)
    {
        if (routeParameters.Count == 0 || Kind(node) != "identifier") return -1;
        string name = Text(node);
        foreach (int scope in LookupScopes(node))
        {
            if (wildcardImports.Contains(scope)) return -1;
            if (!names.ContainsKey((scope, name))) continue;
            return routeParameters.GetValueOrDefault((scope, name), -1);
        }
        return -1;
    }
}
