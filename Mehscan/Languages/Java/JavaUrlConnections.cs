namespace Mehscan;

internal sealed partial class JavaDocument
{
    internal const string UnresolvedUrlConnectionRule = "java-url-connection-consumer";
    private const string UrlType = "java.net.URL";
    private const string UrlConnectionType = "java.net.URLConnection";
    private const string HttpConnectionType = "java.net.HttpURLConnection";
    private const string HttpsConnectionType = "javax.net.ssl.HttpsURLConnection";
    private const string ProxyPolicyTag = "outbound-request:unresolved-proxy-policy";
    private readonly Dictionary<int, int> urlConnectionEscapes = [];

    private bool CollectUrlOperation(int call, string method, int receiver)
    {
        if (method == "openConnection" && Instance(receiver, UrlType) && Args(call) is { Length: <= 1 } opening)
        {
            UrlConnectionProducer(call, receiver, opening);
            return true;
        }
        if (method is "openStream" or "getContent" && Instance(receiver, UrlType) &&
            (method == "openStream" ? Args(call).Length == 0 : Args(call).Length <= 1))
        {
            int endpoint = UrlEndpoint(receiver);
            NetworkOperation(call, "java-url-read", "sink", new() { ["endpoint"] = endpoint, ["connection"] = receiver },
                ["jdk", "url-connection", "outbound-request:transport"], endpoint);
            return true;
        }
        int arity = UrlConsumerArity(method);
        if (arity < 0 || !(method is "getResponseCode" or "getResponseMessage"
                ? InstanceAny(receiver, [HttpConnectionType, HttpsConnectionType])
                : InstanceAny(receiver, [UrlConnectionType, HttpConnectionType, HttpsConnectionType]))) return false;
        int argumentCount = Args(call).Length;
        if (argumentCount != arity && (method != "getContent" || argumentCount != 1)) return false;

        int openingCall = UrlConnectionOrigin(receiver);
        if (openingCall < 0)
        {
            NetworkOperation(call, UnresolvedUrlConnectionRule, "sink", new() { ["connection"] = receiver },
                ["jdk", "url-connection", "outbound-request:transport", "outbound-request:unresolved-producer"]);
            return true;
        }

        int url = Receiver(openingCall);
        int target = UrlEndpoint(url);
        int[] options = Args(openingCall);
        var producer = UrlConnectionProducer(openingCall, url, options);
        var operands = new Dictionary<string, int> { ["endpoint"] = target, ["connection"] = receiver };
        string[] tags = ["jdk", "url-connection", "outbound-request:transport"];
        if (options is [int proxy])
        {
            operands["proxy"] = proxy;
            if (!KnownDirectProxy(proxy)) tags = [.. tags, ProxyPolicyTag];
        }
        NetworkOperation(call, "java-url-connection-dispatch", "sink", operands, tags, target,
            producer == null ? null : [producer.Id]);
        return true;
    }

    private JavaEvidence? UrlConnectionProducer(int call, int receiver, int[] options)
    {
        var operands = new Dictionary<string, int> { ["endpoint"] = UrlEndpoint(receiver) };
        string[] tags = ["jdk", "url-connection", "outbound-request:construction-context"];
        if (options is [int proxy])
        {
            operands["proxy"] = proxy;
            if (!KnownDirectProxy(proxy)) tags = [.. tags, ProxyPolicyTag];
        }
        return NetworkOperation(call, "java-url-connection", "resource", operands, tags);
    }

    private bool KnownDirectProxy(int proxy) => Lookup(Receiver(proxy)) == null && IsConstant(proxy, "java.net.Proxy", "NO_PROXY");

    private int UrlConnectionOrigin(int receiver)
    {
        receiver = Unwrap(receiver);
        if (Lookup(receiver) is { IsField: false } binding && Stable(binding, receiver))
        {
            int initializer = Unwrap(binding.Value);
            if (Operation(initializer) != "openConnection" || FirstUrlConnectionEscape(binding) < receiver) return -1;
            receiver = initializer;
        }
        return Operation(receiver) == "openConnection" && Instance(Receiver(receiver), UrlType) && Args(receiver).Length <= 1 ? receiver : -1;
    }

    private int FirstUrlConnectionEscape(Binding binding)
    {
        if (urlConnectionEscapes.TryGetValue(binding.Name, out int escape)) return escape;
        int declaration = tree[binding.Name].Parent;
        for (int n = tree[declaration].Next; n < tree[binding.Scope].Next; n++)
        {
            if (Kind(n) != "identifier" || !tree.Text(n).SequenceEqual(tree.Text(binding.Name)) || Lookup(n) != binding) continue;
            int parent = tree[n].Parent;
            string method = Operation(parent);
            if (Receiver(parent) == n && (UrlConsumerArity(method) >= 0 || method is "getURL" or "getConnectTimeout" or
                "getReadTimeout" or "getRequestProperty" or "getRequestProperties" or "setConnectTimeout" or "setReadTimeout" or
                "setRequestMethod" or "setRequestProperty" or "addRequestProperty" or "setDoInput" or "setDoOutput" or
                "setUseCaches" or "setAllowUserInteraction" or "setIfModifiedSince" or "setInstanceFollowRedirects" or
                "setHostnameVerifier" or "setSSLSocketFactory")) continue;
            return urlConnectionEscapes[binding.Name] = n;
        }
        return urlConnectionEscapes[binding.Name] = int.MaxValue;
    }

    private int UrlEndpoint(int n, int depth = 0)
    {
        if (depth >= 5) return n;
        n = Unwrap(n);
        if (Lookup(n) is { IsField: false } binding && Stable(binding, n)) return UrlEndpoint(binding.Value, depth + 1);
        if (Kind(n) == "object_creation_expression" && InstanceAny(n, [UrlType, "java.net.URI"]) && Args(n) is [int endpoint]) return endpoint;
        if (Operation(n) == "toURL" && Instance(Receiver(n), "java.net.URI")) return UrlEndpoint(Receiver(n), depth + 1);
        if (Operation(n) == "create" && StaticCall(n, "java.net.URI") && Args(n) is [int value]) return value;
        return n;
    }

    private static int UrlConsumerArity(string method) => method switch
    {
        "connect" or "getInputStream" or "getOutputStream" or "getHeaderFields" or "getResponseCode" or "getResponseMessage" or
        "getContent" or "getContentType" or "getContentEncoding" or "getContentLength" or "getContentLengthLong" or "getDate" or
        "getExpiration" or "getLastModified" => 0,
        "getHeaderField" or "getHeaderFieldKey" => 1,
        "getHeaderFieldDate" or "getHeaderFieldInt" or "getHeaderFieldLong" => 2,
        _ => -1
    };
}
