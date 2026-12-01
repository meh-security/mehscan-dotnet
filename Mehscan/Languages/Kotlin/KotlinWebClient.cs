namespace Mehscan;

internal sealed partial class KotlinDocument
{
    private enum ReactiveStage { Request, Response, Publisher }
    internal sealed record KotlinWebClientBean(KotlinDocument Document, string Project, string Name, int Factory, int Declaration);

    internal IEnumerable<KotlinWebClientBean> WebClientBeans()
    {
        const string contextAnnotations = "org.springframework.context.annotation.";
        foreach (int owner in Named(0).Where(IsClass))
        {
            if (!HasAnnotation(owner, contextAnnotations, "Configuration")) continue;
            foreach (int method in Named(Child(owner, "class_body")).Where(n => Kind(n) == "function_declaration" && Valid(n)))
            {
                int annotation = AnnotationOn(method, contextAnnotations + "Bean");
                if (annotation < 0 || !Exact(Text(Type(method)), WebClient, method, type: true)) continue;
                int invoked = Child(annotation, "constructor_invocation");
                // A bean with explicit aliases or names needs separate constant resolution.
                if (Named(Child(invoked, "value_arguments")).Any()) continue;
                string name = Text(Child(method, "simple_identifier"));
                if (name.Length != 0) yield return new(this, KotlinKtorConfiguration.Project(Path, "kotlin") ?? "", name, ReturnExpression(method), method);
            }
        }
    }

    private void AddWebClientContext(int uri, Dictionary<string, SourceMatch> captures, List<OperandFact> facts, List<string> tags)
    {
        var call = ReadCall(uri)!.Value;
        int argument = call.Arguments.FirstOrDefault(TrailingLambda(uri));
        string? overload = Kind(argument) == "lambda_literal" ? "builder_function" :
            Is(argument, "java.net.URI") ? "uri_value" :
            Kind(argument) == "string_literal" || Is(argument, "kotlin.String") ? "string_template" : null;
        if (overload != null)
        {
            if (overload == "builder_function" && !captures.ContainsKey("url")) captures["builder"] = Capture(argument);
            string contract = overload switch
            {
                "uri_value" => "The default URI-valued overload uses the supplied URI directly.",
                "builder_function" => "The default URI-function overload provides the configured builder and uses the function's returned URI.",
                _ => "The default String overload calls the configured factory's uriString, then builds or invokes the supplied function. It does not use expand."
            };
            facts.Add(new("kotlin_webclient_overload", "query_structure", Locate(argument), overload, [contract]));
        }

        int end = uri, consumer = -1;
        ReactiveStage stage = ReactiveStage.Request;
        for (int depth = 0; depth < MaxDepth; depth++)
        {
            int navigation = tree[end].Parent;
            if (Receiver(navigation) != end || ReadCall(tree[navigation].Parent) is not { NamedArguments: false } next)
                break;
            int parent = tree[navigation].Parent;
            if (stage == ReactiveStage.Request && next.Method == "retrieve" && next.Arguments.Length == 0)
                stage = ReactiveStage.Response;
            else if (stage == ReactiveStage.Response && next.Method is "bodyToMono" or "bodyToFlux" or "toEntity" or "toBodilessEntity")
                stage = ReactiveStage.Publisher;
            else if (stage == ReactiveStage.Publisher &&
                (next.Method is "block" or "blockOptional" or "blockFirst" or "blockLast" or "toFuture" && next.Arguments.Length == 0 ||
                 next.Method == "subscribe" && next.Arguments.Length <= 3 && TrailingLambda(parent) < 0))
            {
                consumer = parent;
                break;
            }
            else break;
            end = parent;
        }

        if (consumer >= 0)
        {
            captures["consumer"] = Capture(consumer);
            tags.Add("outbound-request:observed-reactive-consumer");
        }
        else
        {
            bool unused = stage == ReactiveStage.Publisher && UnusedLocalInitializer(end);
            tags.Add(unused ? "outbound-request:unused-reactive-context" : "outbound-request:subscription-or-handoff-unresolved");
        }
        AddWebClientBuilderFacts(call.Receiver, overload, facts);
    }

    private bool UnusedLocalInitializer(int value)
    {
        int property = tree[value].Parent;
        int name = Child(Child(property, "variable_declaration"), "simple_identifier");
        int owner = Callable(property);
        if (Kind(property) != "property_declaration" || Kind(tree[property].Parent) != "statements" || name < 0 || owner < 0 ||
            !Valid(owner) || tree[owner].End - tree[owner].Start > 16384 || Text(Child(property, "binding_pattern_kind")) != "val" ||
            Named(property).LastOrDefault(-1) != value) return false;
        string variable = Text(name);
        // Treat same-name mentions in nested or shadowed code as possible uses.
        for (int n = tree[property].Next; n < tree[owner].Next; n++)
            if (Kind(n) is "simple_identifier" or "interpolated_identifier" && Text(n).Trim('`') == variable) return false;
        return true;
    }

    private void AddWebClientBuilderFacts(int spec, string? overload, List<OperandFact> facts)
    {
        if (ReadCall(LocalOrigin(spec)) is not { Receiver: >= 0 } request || !Is(request.Receiver, WebClient)) return;
        int client = LocalOrigin(request.Receiver);
        if (Lookup(client) is { Member: true, Mutable: false } injected && Kind(injected.Declaration) == "class_parameter")
        {
            int annotation = AnnotationOn(injected.Declaration, "org.springframework.beans.factory.annotation.Qualifier");
            int name = Argument(Child(annotation, "constructor_invocation"), "value", 0);
            string project = KotlinKtorConfiguration.Project(Path, "kotlin") ?? "";
            if (Literal(name).Value is StringLiteral label &&
                webClientBeans[(project, label.Value)].Take(2).ToArray() is [var bean])
            {
                bean.Document.AddPolicy(facts, "kotlin_webclient_policy", bean.Declaration, "Matching source bean for the exact qualifier",
                    "This is a source-declared provider candidate. Verify active configuration, conditions and proxy wiring.");
                bean.Document.AddWebClientFactoryFacts(bean.Document.LocalOrigin(bean.Factory), overload, facts);
            }
            return;
        }
        AddWebClientFactoryFacts(client, overload, facts);
    }

    private void AddWebClientFactoryFacts(int client, string? overload, List<OperandFact> facts)
    {
        if (ReadCall(client) is not { Method: "build", Arguments: [], NamedArguments: false } build) return;
        var chain = new List<int>();
        int builder = LocalOrigin(build.Receiver);
        for (int depth = 0; depth < MaxDepth && ReadCall(builder) is { NamedArguments: false } step; depth++)
        {
            if (step.Method == "builder" && Static(step.Receiver, WebClient, builder))
            {
                AddWebClientPolicyChain(chain, overload, facts);
                return;
            }
            chain.Add(builder);
            builder = LocalOrigin(step.Receiver);
        }
    }

    private int AnnotationOn(int declaration, string canonical) => Named(Child(declaration, "modifiers"))
        .FirstOrDefault(n => Kind(n) == "annotation" && Annotation(n, canonical), -1);

    private void AddWebClientPolicyChain(List<int> chain, string? overload, List<OperandFact> facts)
    {
        var filters = new List<int>();
        int currentFactory = chain.FirstOrDefault(n => ReadCall(n)?.Method == "uriBuilderFactory", -1);
        int currentExchange = chain.FirstOrDefault(n => ReadCall(n)?.Method == "exchangeFunction", -1);
        for (int i = chain.Count - 1; i >= 0; i--)
        {
            int step = chain[i];
            var call = ReadCall(step)!.Value;
            switch (call.Method)
            {
                case "filter":
                    filters.Add(step);
                    break;
                case "filters":
                    int lambda = TrailingLambda(step);
                    if (SingleLambdaCall(lambda) is { Method: "clear", Arguments: [] } clear &&
                        LambdaParameters(lambda) is [var list] && Text(clear.Receiver) == Text(list))
                    {
                        filters.Clear();
                        Add(step, "filters_cleared", "This callback clears the previously registered filters.");
                    }
                    else Add(step, "filter_list_callback", "Inspect how this callback changes the retained filters and their order.");
                    break;
                case "uriBuilderFactory":
                    if (step != currentFactory)
                    {
                        Add(step, "earlier_uri_builder_factory", "A later uriBuilderFactory call replaces this argument on the shown builder.");
                        break;
                    }
                    Add(step, call.Method, overload == "uri_value" ? "The URI-valued overload bypasses this factory for the initial URI." :
                        "For a String argument inspect uriString, and for a URI function inspect the builder and explicit return.");
                    if (call.Arguments is [var factory] && LocalOrigin(factory) is >= 0 and var producer)
                        Add(producer, "uri_factory_argument", "Inspect the supplied factory's exact overload, delegation and overrides.");
                    break;
                case "defaultRequest":
                    Add(step, call.Method, "The default request callback runs during spec creation, before the explicit uri call.");
                    break;
                case "exchangeFunction":
                    Add(step, call.Method, step == currentExchange ?
                        "The configured exchange function takes precedence over the connector used by the default exchange. Inspect whether it performs transport." :
                        "A later exchangeFunction call replaces this argument on the shown builder.");
                    break;
                case "baseUrl":
                    Add(step, call.Method, currentFactory >= 0 ?
                        "An explicit URI builder factory takes precedence over the builder's base URL setting." :
                        "The base URL is a default for relative URI inputs. Check the actual URI representation.");
                    break;
                case "clientConnector":
                    Add(step, call.Method, "Inspect this builder setting together with later settings and transport configuration.");
                    break;
            }
        }
        foreach (int filter in filters)
        {
            Add(filter, "filter", "Filter registrations run in builder order when retained. Inspect forwarding and later rewrites.");
            int lambda = TrailingLambda(filter);
            if (lambda < 0 && ReadCall(filter)?.Arguments is [var arg]) lambda = TrailingLambda(LocalOrigin(arg));
            if (LambdaParameters(lambda) is not [var request, var next]) continue;
            int body = Child(lambda, "statements");
            int exchange = Named(body).LastOrDefault(-1);
            if (ReadCall(exchange) is not { Method: "exchange", Arguments: [var forwarded], NamedArguments: false } dispatch ||
                !IsLambdaParameter(dispatch.Receiver, next, lambda)) continue;
            if (IsLambdaParameter(forwarded, request, lambda))
                Add(exchange, "filter_forwards_original", "This final exchange passes the original filter parameter.");
            else if (FilterUrl(forwarded, request, lambda) is >= 0 and var rewrite)
            {
                Add(exchange, "filter_forwards_replacement", "This final exchange forwards the shown request copy. Verify conditions, later filters and transport.");
                Add(rewrite, "filter_replacement_uri", "URI argument on the exact request copy passed to exchange.");
            }
        }

        void Add(int node, string value, string check)
        {
            if (Valid(node)) facts.Add(new("kotlin_webclient_policy", "query_structure", Locate(node), value, [check]));
        }
    }

    private Call? SingleLambdaCall(int lambda) => Named(Child(lambda, "statements")).ToArray() is [var call] ? ReadCall(call) : null;

    private int[] LambdaParameters(int lambda) => Named(Child(lambda, "lambda_parameters"))
        .Select(p => Child(p, "simple_identifier")).Where(p => p >= 0).ToArray();

    private bool IsLambdaParameter(int site, int parameter, int lambda) =>
        Kind(site) == "simple_identifier" && Text(site) == Text(parameter) &&
        (Lookup(site) is not {} binding || binding.Name == parameter || !Contains(lambda, binding.Declaration));

    private int FilterUrl(int forwarded, int request, int lambda)
    {
        if (ReadCall(forwarded) is not { Method: "build", Arguments: [], NamedArguments: false } built ||
            ReadCall(built.Receiver) is not { Method: "url", Arguments: [var target], NamedArguments: false } rewrite ||
            ReadCall(rewrite.Receiver) is not { Method: "from", Arguments: [var original], NamedArguments: false } factory ||
            !Static(factory.Receiver, "org.springframework.web.reactive.function.client.ClientRequest", rewrite.Receiver) ||
            !IsLambdaParameter(original, request, lambda)) return -1;
        return target;
    }
}
