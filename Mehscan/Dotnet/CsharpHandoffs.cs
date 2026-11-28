namespace Mehscan;

internal sealed partial class CsharpDocument
{
    public const string Forwarded = "csharp-controller-service-parameter-source";
    public sealed record HandoffMethod(string Owner, string Name, SourceMatch[] Parameters, int File);
    public sealed record HandoffCall(HandoffMethod Caller, int From, string Receiver, string Method, int Arity, int To, Location Call, bool Controller);
    public sealed record Handoff(HandoffMethod Target, int Index, HandoffCall First, HandoffCall? Second);
    public sealed class HandoffFile
    {
        public readonly List<(string Owner, string Base)> Bases = [];
        public readonly List<HandoffMethod> Methods = [];
        public readonly List<HandoffCall> Calls = [];
    }

    public static bool MayReferenceService(ReadOnlySpan<byte> text) => text.IndexOf("Service"u8) >= 0 || text.IndexOf("Repository"u8) >= 0 ||
        text.IndexOf("Store"u8) >= 0 || text.IndexOf("Provider"u8) >= 0 || text.IndexOf("Manager"u8) >= 0;

    public static bool MayBindController(ReadOnlySpan<byte> text) => text.IndexOf("Controller"u8) >= 0 ||
        text.IndexOf("Http"u8) >= 0 || text.IndexOf("AcceptVerbs"u8) >= 0;

    public HandoffFile ReadHandoffs(int fileIndex)
    {
        var result = new HandoffFile();
        bool hasCalls = MayReferenceService(tree.Source);
        Dictionary<(int Owner, string Member), string> members = [];
        for (int n = 0; n < tree.Count; n++)
        {
            if (Kind(n) is "class_declaration" or "record_declaration")
            {
                string name = Name(n);
                foreach (int b in Bases(n))
                    if (HandoffType(b) is {} type) result.Bases.Add((name, type));
            }
            else if (hasCalls && Kind(n) == "field_declaration")
            {
                int decl = Children(n, "variable_declaration").FirstOrDefault(-1);
                if (HandoffType(tree.Field(decl, "type")) is {} type)
                    foreach (int field in Children(decl, "variable_declarator")) members[(Owner(n), Name(field))] = type;
            }
        }
        if (hasCalls)
            for (int n = 0; n < tree.Count; n++)
                if (Kind(n) == "property_declaration" && HandoffType(tree.Field(n, "type")) is {} type) members[(Owner(n), Name(n))] = type;
        foreach (int method in methods)
        {
            int owner = Owner(method);
            if (owner < 0 || !Identifier(Name(method))) continue;
            int[] parameters = [.. Parameters(method).Where(p => Identifier(Name(p)))];
            var record = new HandoffMethod(Name(owner), Name(method), parameters.Select(p => Capture(tree.Field(p, "name"))).ToArray(), fileIndex);
            result.Methods.Add(record);
            if (!hasCalls || parameters.Length == 0) continue;
            Dictionary<string, List<(int Scope, int End, string? Type)>> locals = new(StringComparer.Ordinal);
            foreach (int p in parameters) AddLocal(Name(p), method, 0, HandoffType(tree.Field(p, "type")));
            for (int n = method + 1; n < tree[method].Next; n++)
            {
                if (Skip(n)) { n = tree[n].Next - 1; continue; }
                if (Kind(n) != "variable_declarator") continue;
                int scope = tree.Ancestors(n).FirstOrDefault(a => Kind(a) is "block" or "for_statement" or "for_each_statement" or "using_statement" or "fixed_statement", method);
                string? type = HandoffType(tree.Field(tree[n].Parent, "type"));
                AddLocal(Name(n), scope, tree[n].End, type == "var" ? null : type);
            }
            for (int n = method + 1; n < tree[method].Next; n++)
            {
                if (Skip(n)) { n = tree[n].Next - 1; continue; }
                if (Kind(n) != "invocation_expression") continue;
                int fn = tree.Field(n, "function");
                if (Kind(fn) != "member_access_expression" || !Identifier(Name(fn))) continue;
                string name = Text(tree.Field(fn, "expression")).Trim();
                if (!Identifier(name)) continue;
                string? receiver = members.GetValueOrDefault((owner, name));
                if (locals.TryGetValue(name, out var scoped))
                {
                    var candidate = scoped.Where(v => ContainsNode(v.Scope, n)).OrderBy(v => tree[v.Scope].End - tree[v.Scope].Start).ThenByDescending(v => v.End).FirstOrDefault();
                    if (candidate.Scope != 0) receiver = candidate.End <= tree[n].Start ? candidate.Type : null;
                }
                if (receiver == null || !ServiceType(receiver.TrimStart('I'))) continue;
                var args = Named(tree.Field(n, "arguments")).ToArray();
                if (args.Any(a => { string raw = Text(a).Trim(); return raw.Contains(':') || raw.StartsWith("ref ", StringComparison.Ordinal) ||
                    raw.StartsWith("out ", StringComparison.Ordinal) || raw.StartsWith("in ", StringComparison.Ordinal); })) continue;
                for (int i = 0; i < args.Length; i++)
                {
                    int value = Kind(args[i]) == "argument" ? Named(args[i]).LastOrDefault(args[i]) : args[i];
                    int from = Array.FindIndex(record.Parameters, p => p.Text == Text(value).Trim());
                    if (from < 0) continue;
                    bool bound = inputParameters.TryGetValue(method, out var sources) && sources.Any(s => s.RuleId == Controller && s.Location == record.Parameters[from].Location);
                    result.Calls.Add(new(record, from, receiver, Name(fn), args.Length, i, source.Locate(tree[n].Start, tree[n].End), bound));
                }
            }
            void AddLocal(string name, int scope, int end, string? type)
            {
                if (!locals.TryGetValue(name, out var list)) locals.Add(name, list = []);
                list.Add((scope, end, type));
            }
        }
        return result;

        bool Skip(int n) => Kind(n) is "lambda_expression" or "local_function_statement" or "anonymous_method_expression" or "method_declaration";
        int Owner(int n) => tree.Ancestors(n).FirstOrDefault(a => Kind(a) is "class_declaration" or "record_declaration", -1);
        static bool ServiceType(string s) => s.EndsWith("Service", StringComparison.Ordinal) || s.EndsWith("Repository", StringComparison.Ordinal) ||
            s.EndsWith("Store", StringComparison.Ordinal) || s.EndsWith("Provider", StringComparison.Ordinal) || s.EndsWith("Manager", StringComparison.Ordinal);
    }

    private string? HandoffType(int n)
    {
        string type = Terminal(TypeName(Text(n)).Split('<', 2)[0]);
        return Identifier(type) ? type : null;
    }

    public static ILookup<int, Handoff> ResolveHandoffs(IEnumerable<HandoffFile> catalogs)
    {
        var files = catalogs.ToArray();
        var calls = files.SelectMany(f => f.Calls).ToArray();
        List<Handoff> found = [];
        if (!calls.Any(c => c.Controller)) return found.ToLookup(h => h.Target.File);
        var methods = files.SelectMany(f => f.Methods).ToLookup(m => (m.Owner, m.Name, m.Parameters.Length));
        var owners = methods.Select(group => group.Key.Owner).ToHashSet(StringComparer.Ordinal);
        var implementations = files.SelectMany(f => f.Bases).Distinct().ToLookup(t => t.Base, t => t.Owner, StringComparer.Ordinal);
        var forwards = calls.ToLookup(c => (c.Caller.Owner, c.Caller.Name, c.Caller.Parameters.Length, c.From));
        foreach (var controller in calls.Where(c => c.Controller))
        {
            if (Resolve(controller) is not {} service) continue;
            found.Add(new(service, controller.To, controller, null));
            foreach (var next in forwards[(service.Owner, service.Name, service.Parameters.Length, controller.To)])
            {
                if (Resolve(next) is not {} target || service.Owner == target.Owner && service.Name == target.Name && service.Parameters.Length == target.Parameters.Length) continue;
                found.Add(new(target, next.To, controller, next));
            }
        }
        return found.OrderBy(h => h.Target.Parameters[h.Index].Location.Start.ByteOffset)
            .ThenBy(h => h.First.Call.Path, StringComparer.Ordinal).ThenBy(h => h.First.Call.Start.ByteOffset)
            .DistinctBy(h => (h.Target.Parameters[h.Index].Location, h.First.Call, h.First.Caller.Parameters[h.First.From].Location)).ToLookup(h => h.Target.File);

        HandoffMethod? Resolve(HandoffCall c)
        {
            IEnumerable<string> types = owners.Contains(c.Receiver) ? [c.Receiver] : implementations[c.Receiver];
            var candidates = types.SelectMany(t => methods[(t, c.Method, c.Arity)]).Take(2).ToArray();
            return candidates.Length == 1 ? candidates[0] : null;
        }
    }

    public void AddHandoffs(IEnumerable<Handoff> handoffs)
    {
        var parameters = methods.SelectMany(method => Parameters(method).Select(p => (Method: method, Name: tree.Field(p, "name"))))
            .Where(p => p.Name >= 0).ToLookup(p => tree[p.Name].Start);
        foreach (var h in handoffs)
        {
            var target = h.Target.Parameters[h.Index];
            var param = parameters[target.Location.Start.ByteOffset].FirstOrDefault(p => tree[p.Name].End == target.Location.End.ByteOffset);
            if (param.Name == 0) continue;
            var input = h.First.Caller.Parameters[h.First.From];
            var key = string.Create(System.Globalization.CultureInfo.InvariantCulture,
                $"{file.Relative}\0{Forwarded}\0{target.Location.Start.ByteOffset}\0{input.Location.Path}\0{h.First.Call.Start.ByteOffset}\0{input.Location.Start.ByteOffset}\0{h.Second?.Call.Start.ByteOffset ?? 0}");
            var captures = new Dictionary<string, SourceMatch> { ["parameter"] = target, ["controller_source"] = input,
                ["controller_call"] = new(h.First.Method, h.First.Call), ["controller_action"] = new(h.First.Caller.Name, input.Location) };
            if (h.Second is {} forwarded) captures.Add("service_call", new(forwarded.Method, forwarded.Call));
            var item = new DotnetEvidence(EvidenceId.Hash("ev-", key), Forwarded, "source", "http_request_data", target.Location, h.Target.Name,
                captures, ["CWE-20"], ["http", "request", "attacker-controlled", "aspnet-core", h.Second == null ? "controller-service-handoff" : "controller-service-repository-handoff",
                    h.Second == null ? "single-hop" : "two-hop", "unique-syntactic-target"], "medium", new("ast", "mehscan csharp-controller-service-summary 1", 1),
                new(false, Reach(param.Name), (regions ??= new(source.Bytes)).At(tree[param.Name].Start, tree[param.Name].End)),
                [EvidenceId.For(input.Location.Path, Controller, input.Location.Start.ByteOffset, input.Location.End.ByteOffset)]);
            Evidence.Add(item);
            if (!inputParameters.TryGetValue(param.Method, out var list)) inputParameters.Add(param.Method, list = []);
            list.Add(item);
        }
    }
}
