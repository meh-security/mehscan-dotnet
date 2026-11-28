namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string NetworkEngine = "mehscan java-network-transport-policy 1";
    private const string HttpClient = "java.net.http.HttpClient";
    private const string HttpRequest = "java.net.http.HttpRequest";
    private const string RestTemplate = "org.springframework.web.client.RestTemplate";
    private const string RestOperations = "org.springframework.web.client.RestOperations";
    private const string WebClient = "org.springframework.web.reactive.function.client.WebClient";
    private static readonly string[] RestOperationsNames = ["getForObject", "getForEntity", "postForObject", "postForEntity", "postForLocation", "put", "patchForObject", "delete", "exchange", "execute", "headForHeaders", "optionsForAllow"];

    private void CollectNetwork()
    {
        foreach (int n in operations)
        {
            if (!Valid(n)) continue;
            if (Kind(n) == "object_creation_expression")
            {
                ApacheRequest(n);
                continue;
            }
            int receiver = Receiver(n);
            string method = Operation(n);
            if (method is "send" or "sendAsync" && Instance(receiver, HttpClient) && Args(n) is [int request, ..] && Instance(request, HttpRequest))
            {
                int endpoint = HttpEndpoint(request);
                NetworkOperation(n, "java-jdk-http-client-dispatch", "sink", endpoint < 0 ? new() { ["request"] = request } : new() { ["endpoint"] = endpoint, ["request"] = request },
                    ["http", "ssrf", "jdk-http-client", "request-dispatch"], endpoint);
            }
            else if (method is "newBuilder" or "uri" && Instance(n, HttpRequest + ".Builder") && Args(n) is [int uri])
                NetworkOperation(n, "java-jdk-http-request-builder", "resource", new() { ["endpoint"] = uri },
                    ["http", "ssrf", "jdk-http-client", "request-builder", "outbound-request:construction-context"]);
            else if (RestOperationsNames.Contains(method) && (Instance(receiver, RestTemplate) || Instance(receiver, RestOperations)) && Args(n) is [int endpoint, ..])
            {
                if (Instance(endpoint, "org.springframework.http.RequestEntity"))
                    NetworkOperation(n, "java-spring-requestentity-dispatch", "sensitive_operation", new() { ["request"] = endpoint },
                        ["http", "spring", "rest-template", "request-object-dispatch"]);
                else
                    NetworkOperation(n, "java-spring-resttemplate-outbound-request", "sink", new() { ["endpoint"] = endpoint },
                        ["http", "ssrf", "spring", "rest-template", method], endpoint);
            }
            else if (method == "openConnection" && Instance(receiver, "java.net.URL"))
                NetworkOperation(n, "java-url-connection", "resource", new() { ["endpoint"] = receiver },
                    ["jdk", "url-connection", "outbound-request:construction-context"]);
            else if (method is "connect" or "getInputStream" or "getContent" or "getResponseCode" && UrlOrigin(receiver) is int url && url >= 0)
                NetworkOperation(n, "java-url-connection-dispatch", "sink", new() { ["endpoint"] = url },
                    ["jdk", "url-connection", "outbound-request:transport"], url);
            else if (method == "uri" && WebClientRequest(receiver) && Args(n) is [int target, ..])
                NetworkOperation(n, "java-spring-webclient-outbound-request", "sink", new() { ["endpoint"] = target },
                    ["http", "ssrf", "spring", "web-client", "outbound-request:subscription-or-handoff-unresolved"], target);
            else if (method is "execute" or "executeOpen" && ApacheReceiver(receiver) && Args(n) is [int apache, ..])
                NetworkOperation(n, "java-apache-http-dispatch", "sink", new() { ["request"] = apache },
                    ["http", "ssrf", "apache-http-client", "request-dispatch"]);
            else CollectNetworkPolicy(n, method, receiver);
        }
        CollectTlsPolicy();
    }

    private void NetworkOperation(int n, string rule, string kind, Dictionary<string, int> operands, string[] tags, int reviewOperand = -1)
    {
        if (reviewOperand >= 0 && Literal(reviewOperand).State != "known")
            tags = [.. tags, "review-origin:decision-critical", "review-language:java"];
        Add(n, rule, kind, "outbound_network_request", operands, ["CWE-918"], tags, "high", NetworkEngine);
    }

    private int HttpEndpoint(int request, int depth = 0)
    {
        if (depth >= 5) return -1;
        if (Lookup(request) is {} binding && Stable(binding, request)) return HttpEndpoint(binding.Value, depth + 1);
        string operation = Operation(request);
        if (operation is "uri" or "newBuilder" && Args(request) is [int endpoint]) return endpoint;
        return Kind(request) == "method_invocation" ? HttpEndpoint(Receiver(request), depth + 1) : -1;
    }

    private int UrlOrigin(int connection, int depth = 0)
    {
        if (depth >= 5) return -1;
        if (Lookup(connection) is {} binding && Stable(binding, connection)) return UrlOrigin(binding.Value, depth + 1);
        return Operation(connection) == "openConnection" && Instance(Receiver(connection), "java.net.URL") ? Receiver(connection) : -1;
    }

    private bool WebClientRequest(int n) => Operation(n) is "get" or "post" or "put" or "patch" or "delete" or "method" &&
        (Instance(Receiver(n), WebClient) || Operation(Receiver(n)) == "create" && StaticCall(Receiver(n), WebClient));

    private static readonly string[] ApacheClients = ["org.apache.http.client.HttpClient", "org.apache.http.impl.client.CloseableHttpClient",
        "org.apache.hc.client5.http.classic.HttpClient", "org.apache.hc.client5.http.impl.classic.CloseableHttpClient"];
    private bool ApacheReceiver(int receiver) => InstanceAny(receiver, ApacheClients);
    private void ApacheRequest(int n)
    {
        string type = FieldText(n, "type"), method = ShortName(type);
        if (method is not ("HttpGet" or "HttpPost" or "HttpPut" or "HttpDelete" or "HttpHead" or "HttpPatch" or "HttpOptions" or "HttpTrace") ||
            !TypeAny(type, ["org.apache.http.client.methods." + method, "org.apache.hc.client5.http.classic.methods." + method]) || Args(n) is not [int endpoint, ..]) return;
        NetworkOperation(n, "java-apache-http-request", "resource", new() { ["endpoint"] = endpoint },
            ["http", "ssrf", "apache-http-client", method, "outbound-request:construction-context"]);
    }

    private void CollectNetworkPolicy(int n, string method, int receiver)
    {
        if (method is "isLoopbackAddress" or "isSiteLocalAddress" or "isLinkLocalAddress" or "isAnyLocalAddress" or "isMulticastAddress" &&
            Instance(receiver, "java.net.InetAddress"))
            Add(n, "java-inet-private-address-check", "validation", "url_destination_validation", new() { ["address"] = receiver },
                ["CWE-918"], ["url", "ssrf", "private-address", method], "high", NetworkEngine);
        if (method is "equals" or "equalsIgnoreCase" && Args(n) is [int value])
        {
            int candidate = Text(receiver) == "\"https\"" ? value : Text(value) == "\"https\"" ? receiver : -1;
            if (candidate >= 0 && Operation(candidate) == "getScheme" && Instance(Receiver(candidate), "java.net.URI"))
                Add(n, "java-uri-https-scheme-control", "validation", "url_destination_validation", new() { ["endpoint"] = Receiver(candidate) },
                    ["CWE-918"], ["url", "ssrf", "scheme", "https"], "high", NetworkEngine);
        }
        if (method == "contains" && Args(n) is [int host] && Operation(host) == "getHost" && Instance(Receiver(host), "java.net.URI"))
            Add(n, "java-uri-host-policy-control", "validation", "url_destination_validation", new() { ["endpoint"] = Receiver(host) },
                ["CWE-918"], ["url", "ssrf", "host-policy", method], "high", NetworkEngine);
    }
}
