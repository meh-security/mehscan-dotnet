namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string PersistentOwnershipEngine = "tree-sitter c-family ownership-contract relationship";
    private static readonly string[] PersistentCwes = ["CWE-401", "CWE-404", "CWE-772"];
    private readonly record struct StateMember(int Owner, int Member);
    private sealed record StoredAllocation(NativeDocument Doc, FunctionSites Sites, string Type, string Member,
        int Store, StateMember Target, int Allocator);
    private sealed record GatedRelease(NativeDocument Doc, string Type, string Member, Call Call, StateMember Target,
        int Condition, StateMember Gate, int Flag);

    internal static Func<string, string, string?> HeaderRecordResolver(NativeDocument?[] documents, NativeSourceProject project)
    {
        var byPath = documents.OfType<NativeDocument>().ToDictionary(doc => doc.FullPath,
            OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        var types = new Dictionary<(string File, string Name), string?>();
        return FromHeaders;

        string? FromHeaders(string path, string name)
        {
            if (types.TryGetValue((path, name), out string? cached)) return cached;
            string[] matches = project.IncludedPaths(path).Where(p => !byPath.Comparer.Equals(p, path))
                .SelectMany(p => byPath[p].NamedRecords(name)).Distinct(StringComparer.Ordinal).ToArray();
            string? result = matches is [string type] ? type : null;
            types.Add((path, name), result);
            return result;
        }
    }

    internal static void LinkPersistentOwnership(NativeDocument?[] documents, Func<string, string, string?> fromHeaders)
    {
        var source = documents.OfType<NativeDocument>();
        var releases = source.SelectMany(doc => doc.FindGatedReleases(fromHeaders))
            .ToLookup(release => (release.Doc.SyntaxLanguage, release.Type, release.Member));
        if (releases.Count == 0) return;
        foreach (var allocation in source.SelectMany(doc => doc.FindStoredAllocations(fromHeaders)))
            foreach (var release in releases[(allocation.Doc.SyntaxLanguage, allocation.Type, allocation.Member)])
                allocation.Doc.EmitPersistentOwnership(allocation, release);
    }

    private IEnumerable<StoredAllocation> FindStoredAllocations(Func<string, string, string?> fromHeaders)
    {
        if (!HasText("->"u8) || !HasText("alloc"u8)) yield break;
        foreach (var sites in Scopes().Values)
            foreach (int store in sites.Changes)
            {
                if (!Is(Field(store, "operator"), "="u8) || !TryStateMember(Field(store, "left"), out var target) ||
                    RecordType(target.Owner, fromHeaders) is not {} type || !Applicable(store)) continue;
                int value = WithoutCast(Field(store, "right"));
                if (Kind(value) != "call_expression") continue;
                var call = Site(value);
                if (!OwnershipApi(call, "alloc")) continue;
                yield return new(this, sites, type, Text(target.Member), store, target, value);
            }
    }

    private IEnumerable<GatedRelease> FindGatedReleases(Func<string, string, string?> fromHeaders)
    {
        if (!HasText("->"u8) || !HasText("&"u8) || !(HasText("free"u8) || HasText("release"u8) || HasText("destroy"u8))) yield break;
        foreach (var sites in Scopes().Values)
            foreach (var call in sites.Calls)
            {
                if (!OwnershipApi(call, "free", "release", "destroy")) continue;
                int branch = Ancestor(call.Node, "if_statement");
                if (branch < 0 || !Inside(call.Node, Field(branch, "consequence")) ||
                    !Applicable(call.Node)) continue;
                int condition = Field(branch, "condition");
                var terms = BitwiseTerms(condition).ToArray();
                foreach (int argument in call.Args)
                {
                    if (!TryStateMember(argument, out var target) || RecordType(target.Owner, fromHeaders) is not {} type) continue;
                    string member = Text(target.Member);
                    foreach (int term in terms)
                    {
                        if (!TryStateMember(term, out var gate) || !SameLocal(target.Owner, gate.Owner)) continue;
                        int flag = terms.FirstOrDefault(n => OwnershipFlag(member, n), -1);
                        if (flag >= 0) yield return new(this, type, member, call, target, condition, gate, flag);
                    }
                }
            }
    }

    private IEnumerable<int> BitwiseTerms(int node, int depth = 0)
    {
        node = Unwrap(node);
        if (node < 0 || depth >= 8) yield break;
        if (!Is(Field(node, "operator"), "&"u8)) { yield return node; yield break; }
        foreach (int term in BitwiseTerms(Field(node, "left"), depth + 1)) yield return term;
        foreach (int term in BitwiseTerms(Field(node, "right"), depth + 1)) yield return term;
    }

    private bool OwnershipApi(Call call, string prefix, string? second = null, string? third = null)
    {
        string name = call.Name.TrimStart(':');
        if (!NativeCallIndex.Identifier(name) || Names.Macro(name, call.Node)) return false;
        if (name is "malloc" or "free") return call.Args.Length == 1 && GlobalApi(call).Length != 0;
        if (name is "calloc" or "realloc") return prefix == "alloc" && call.Args.Length == 2 && GlobalApi(call).Length != 0;
        return name.StartsWith(prefix, StringComparison.Ordinal) || name.StartsWith("m" + prefix, StringComparison.Ordinal) ||
            second != null && name.StartsWith(second, StringComparison.Ordinal) ||
            third != null && name.StartsWith(third, StringComparison.Ordinal);
    }

    private bool TryStateMember(int node, out StateMember member)
    {
        node = Unwrap(node);
        int owner = Field(node, "argument"), name = Field(node, "field");
        member = new(owner, name);
        return Kind(node) == "field_expression" && Is(Field(node, "operator"), "->"u8) &&
            Kind(owner) == "identifier" && Kind(name) is "field_identifier" or "identifier";
    }

    // The named record and its fields identify compatible definitions across translation units.
    // A spelling-only or locally shadowed type cannot connect two files.
    private string? RecordType(int owner, Func<string, string, string?> fromHeaders)
    {
        int binding = Names.BindingDeclaration(owner, Text(owner));
        int declaration = Kind(binding) == "init_declarator" ? Parent(binding) : binding;
        if (Kind(Field(binding, "declarator")) != "pointer_declarator") return null;
        int type = Field(declaration, "type");
        if (Kind(type) is "type_identifier" or "identifier")
        {
            int declared = Names.BindingDeclaration(type, Text(type));
            if (declared < 0) return fromHeaders(file.FullPath, Names.QualifiedName(type, Text(type))) ??
                fromHeaders(file.FullPath, Text(type));
            type = Kind(declared) == "type_definition" ? Field(declared, "type") : declared;
        }
        int tag = Field(type, "name");
        if (tag >= 0 && Field(type, "body") < 0)
        {
            int defined = Names.BindingDeclaration(type, Text(tag));
            if (Kind(defined) == "type_definition") defined = Field(defined, "type");
            if (defined >= 0 && defined != type) return RecordShape(defined);
            return fromHeaders(file.FullPath, Names.QualifiedName(type, Text(tag)));
        }
        return RecordShape(type);
    }

    private IEnumerable<string> NamedRecords(string name)
    {
        foreach (int type in Within(0, "struct_specifier").Concat(Within(0, "class_specifier")))
        {
            if (RecordShape(type) is not {} shape) continue;
            int alias = Kind(Parent(type)) == "type_definition" ? Field(Parent(type), "declarator") : -1;
            if (Names.QualifiedName(type, Text(Field(type, "name"))) == name ||
                alias >= 0 && Names.QualifiedName(type, Text(alias)) == name) yield return shape;
        }
    }

    private string? RecordShape(int type)
    {
        if (Kind(type) is not ("struct_specifier" or "class_specifier") || Function(type) >= 0 ||
            Field(type, "body") is not (>= 0 and var body) || Field(type, "name") is not (>= 0 and var name) ||
            Available(type).State != "always" || !WellFormed(type)) return null;
        string qualified = Names.QualifiedName(type, Text(name));
        if (tree.Ancestors(type).Any(n => Kind(n) == "namespace_definition" && Field(n, "name") < 0))
            qualified = FullPath + "\0" + qualified;
        return qualified + ":" + string.Concat(Text(body).Where(c => !char.IsWhiteSpace(c)));
    }

    private bool OwnershipFlag(string member, int node)
    {
        if (Kind(node) != "identifier") return false;
        string[] terms = Text(node).Split('_', StringSplitOptions.RemoveEmptyEntries);
        if (!terms.Any(t => t is "OWN" or "OWNED" or "FREE")) return false;
        string resource = member.ToLowerInvariant().Replace("_", "", StringComparison.Ordinal);
        foreach (string suffix in new[] { "buffer", "pointer", "data", "ptr", "buf" })
            if (resource.EndsWith(suffix, StringComparison.Ordinal)) { resource = resource[..^suffix.Length]; break; }
        return resource.Length >= 3 && terms.Any(t => t.Equals(resource, StringComparison.OrdinalIgnoreCase));
    }

    private int OwnershipRegistration(StoredAllocation allocation, string gate, string flag)
    {
        int proof = -1, owner = allocation.Target.Owner;
        foreach (int change in allocation.Sites.Changes)
        {
            if (!TryStateMember(Field(change, "left"), out var left) || !SameLocal(left.Owner, owner) ||
                Text(left.Member) != gate || !Applicable(change)) continue;
            int value = Field(change, "right");
            if (change < allocation.Store && Is(Field(change, "operator"), "|="u8) && Is(value, System.Text.Encoding.UTF8.GetBytes(flag)) &&
                Covers(change, allocation.Store) && Dominates(change, allocation.Store)) proof = change;
            else proof = -1;
        }
        if (proof >= 0 && allocation.Sites.Calls.Any(c => c.Node > proof && c.Node <= allocation.Allocator && Applicable(c.Node) &&
            c.Args.Any(a => SameLocal(Unwrap(a), owner) || TryStateMember(a, out var argument) && SameLocal(argument.Owner, owner)))) return -1;
        return proof;
    }

    private void EmitPersistentOwnership(StoredAllocation allocation, GatedRelease release)
    {
        var other = release.Doc;
        string flag = other.Text(release.Flag);
        int registration = OwnershipRegistration(allocation, other.Text(release.Gate.Member), flag);
        var origin = Observe(allocation.Store, "c-family-owned-state-allocation", "source", "owned_resource_allocation",
            PersistentCwes, ["native", "allocation-stored-in-owned-state"], PersistentOwnershipEngine,
            [("owner", allocation.Target.Owner), ("member", allocation.Target.Member), ("allocation", allocation.Store), ("allocator", allocation.Allocator)]);
        var sink = other.Observe(release.Call.Node, "c-family-ownership-gated-release", "sink", "ownership_gated_release",
            PersistentCwes, ["native", "release-requires-ownership-flag"], PersistentOwnershipEngine,
            [("owner", release.Target.Owner), ("member", release.Target.Member), ("flag_member", release.Gate.Member), ("ownership_flag", release.Flag),
                ("release_gate", release.Condition), ("release", release.Call.Node)], [origin.Id]);
        var proof = registration < 0 ? null : Observe(registration, "c-family-ownership-flag-registration", "validation",
            "ownership_flag_registration", PersistentCwes, ["native", "owned-state-registered"], PersistentOwnershipEngine,
            [("owner", allocation.Target.Owner), ("flag_member", Field(Field(registration, "left"), "field")),
                ("ownership_flag", Field(registration, "right")), ("registration", registration)], [origin.Id]);
        string state = proof == null ? "Unknown" : "Protected";
        PathStep[] steps = proof == null ? [Step("source", origin), Step("sink", sink)] :
            [Step("source", origin), Step("protection", proof), Step("sink", sink)];
        other.Paths.Add(new(FlowId(origin, sink, state, steps), origin.Id, sink.Id, sink.Capability, PersistentCwes, state.ToLowerInvariant(),
            steps, proof == null ? ["persistent_allocation_ownership_registration_not_found", "exceptional_exit_before_manual_release_requires_confirmation"] :
            null, new("mehscan c-family ownership-contract relationship 1", 1), proof == null ? null : [proof.Id]));
    }
}
