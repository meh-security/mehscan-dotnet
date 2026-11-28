namespace Mehscan;

internal sealed partial class CsharpDocument
{
    internal const string Grpc = "csharp-grpc-request-parameter-source", Hub = "csharp-signalr-hub-parameter-source",
        Wcf = "csharp-wcf-operation-parameter-source";

    public void IndexContracts(Dictionary<string, HashSet<string>?> index)
    {
        foreach (int contract in contracts)
        {
            var signatures = new HashSet<string>(StringComparer.Ordinal);
            for (int i = contract + 1; i < tree[contract].Next; i++)
                if (Kind(i) == "method_declaration" && Attributes(i).Contains("OperationContract"))
                    signatures.Add(Signature(i));
            if (signatures.Count == 0) continue;
            string name = Name(contract);
            if (!index.TryAdd(name, signatures)) index[name] = null;
        }
    }

    private string Signature(int method) => $"{Name(method)}({string.Join(',', Parameters(method).Select(ParameterType))})";

    public void CollectRpc(Dictionary<string, HashSet<string>?> known)
    {
        var classes = new Dictionary<int, (bool Grpc, bool Hub, HashSet<string>? Contract)>();
        bool grpcImports = Imports("Grpc.Core"), hubImports = Imports("Microsoft.AspNetCore.SignalR");
        foreach (int method in methods)
        {
            if (!Modifier(method, "public")) continue;
            // v0.19.0 binds RPC methods against the outermost enclosing class.
            int owner = tree.Ancestors(method).LastOrDefault(i => Kind(i) == "class_declaration", -1);
            if (owner < 0) continue;
            if (!classes.TryGetValue(owner, out var framework))
            {
                var bases = Bases(owner).Select(n => TypeName(Text(n))).ToArray();
                var contracts = bases.Select(b => known.GetValueOrDefault(Terminal(b))).OfType<HashSet<string>>().ToArray();
                framework = (bases.Any(b => b.Contains('.') && Terminal(b).EndsWith("Base", StringComparison.Ordinal)),
                    hubImports && bases.Any(b => Terminal(b) == "Hub" || Terminal(b).StartsWith("Hub<", StringComparison.Ordinal)),
                    contracts.Length == 1 ? contracts[0] : null);
                classes.Add(owner, framework);
            }
            string protocol, rule;
            if (framework.Contract?.Contains(Signature(method)) == true) (protocol, rule) = ("wcf", Wcf);
            else if (framework.Grpc && Modifier(method, "override") && Parameters(method).Select(ParameterType).Any(t =>
                Terminal(t) == "ServerCallContext" && (grpcImports || t.Contains("Grpc.Core.")))) (protocol, rule) = ("grpc", Grpc);
            else if (framework.Hub && !Modifier(method, "static") && !Modifier(method, "override") &&
                !Attributes(method).Contains("NonHubMethod")) (protocol, rule) = ("signalr", Hub);
            else continue;
            foreach (int p in Parameters(method))
            {
                string t = Terminal(ParameterType(p));
                if (IsService(p, t)) continue;
                if (rule == Grpc && (t == "ServerCallContext" || t.StartsWith("IServerStreamWriter<", StringComparison.Ordinal) ||
                    t.StartsWith("IAsyncStreamReader<", StringComparison.Ordinal))) continue;
                if (rule == Hub && (t.StartsWith("IProgress<", StringComparison.Ordinal) || t.StartsWith("ChannelWriter<", StringComparison.Ordinal))) continue;
                AddParameter(p, rule, Name(method), protocol, true);
            }
        }
    }
}
