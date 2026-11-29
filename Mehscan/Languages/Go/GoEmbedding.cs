using System.Collections.Frozen;

namespace Mehscan;

internal sealed record GoTypeMembers(IReadOnlyDictionary<string, string?> Fields, string?[] Embedded, bool IsStruct,
    IReadOnlySet<string>? InterfaceMethods = null)
{
    internal static readonly GoTypeMembers Unknown = new(FrozenDictionary<string, string?>.Empty, [], false);
}

internal sealed partial class GoProject
{
    private readonly record struct MethodMatch(int Depth, string? Owner);

    internal bool HasEmbeddedMethods(GoDocument doc, string owner) =>
        FieldOwner(doc, owner) is {} key && types.GetValueOrDefault(key)?.Embedded.Length > 0;

    internal bool IsStruct(GoDocument doc, string owner) =>
        FieldOwner(doc, owner) is {} key && types.GetValueOrDefault(key)?.IsStruct == true;

    internal bool HasInterfaceMethod(GoDocument doc, string owner, string name) =>
        FieldOwner(doc, owner) is {} key && types.GetValueOrDefault(key)?.InterfaceMethods?.Contains(name) == true;

    internal string? PromotedMethod(GoDocument doc, string owner, string name)
    {
        if (FieldOwner(doc, owner) is not {} key) return null;
        int budget = 48;
        var match = FindMethod(key.Package, key.Owner, name, 0, ref budget);
        return budget >= 0 ? match?.Owner : null;
    }

    // Each embedding path counts separately. Equal-depth candidates are ambiguous even if they share a type.
    private MethodMatch? FindMethod(PackageKey package, string? owner, string name, int depth, ref int budget)
    {
        if (--budget < 0 || depth == 7 || owner == null) return new(depth, null);
        int separator = owner.LastIndexOf('.');
        if (separator >= 0)
        {
            if (!importPaths.TryGetValue(owner[..separator], out package))
                return new(depth, GoDocument.ModeledMethod(owner, name) ? owner : null);
            owner = owner[(separator + 1)..];
        }

        var members = types.GetValueOrDefault((package, owner));
        if (members?.IsStruct != true || members.Fields.ContainsKey(name) || functions[(package, owner, name)].Any())
            return new(depth, null);

        MethodMatch? best = null;
        foreach (string? embedded in members.Embedded)
        {
            if (FindMethod(package, embedded, name, depth + 1, ref budget) is not {} candidate) continue;
            if (best == null || candidate.Depth < best.Value.Depth) best = candidate;
            else if (candidate.Depth == best.Value.Depth) best = new(candidate.Depth, null);
        }
        return best;
    }
}

internal sealed partial class GoDocument
{
    private Dictionary<(string Owner, string Name), string?>? promotedMethods;

    private string? MethodReceiver(Call call, int depth = 0)
    {
        string? owner = Type(call.Receiver, depth);
        if (owner == null || projectContext == null || localTypes.ContainsKey(owner) || !projectContext.HasEmbeddedMethods(this, owner)) return owner;
        promotedMethods ??= [];
        var key = (owner, call.Method);
        if (!promotedMethods.TryGetValue(key, out var promoted))
            promotedMethods.Add(key, promoted = projectContext.PromotedMethod(this, owner, call.Method));
        return promoted ?? owner;
    }

    private GoTypeMembers ReadTypeMembers(int declaration)
    {
        int structure = Field(declaration, "type");
        if (Kind(structure) == "interface_type" && Valid(structure))
            return GoTypeMembers.Unknown with { InterfaceMethods = Children(structure).Where(n => Kind(n) == "method_elem")
                .Select(n => Name(n, "name")).ToFrozenSet(StringComparer.Ordinal) };
        if (Kind(structure) != "struct_type" || !Valid(structure)) return GoTypeMembers.Unknown;
        int fields = Children(structure).FirstOrDefault(n => Kind(n) == "field_declaration_list", -1);
        Dictionary<string, string?> names = new(StringComparer.Ordinal);
        List<string?>? embedded = null;
        foreach (int field in Children(fields))
        {
            if (Kind(field) != "field_declaration") continue;
            int type = Field(field, "type");
            string? resolved = DeclaredType(type);
            bool named = false;
            foreach (int identifier in Children(field))
            {
                if (tree.FieldName(identifier) != "name") continue;
                named = true;
                AddField(Text(identifier), resolved);
            }
            if (named) continue;

            string name = Kind(type) == "qualified_type" ? Name(type, "name") : Kind(type) == "type_identifier" ? Text(type) : "";
            if (name.Length > 0) AddField(name, resolved);
            (embedded ??= []).Add(resolved);
        }
        return new(names, embedded?.ToArray() ?? [], true);

        void AddField(string name, string? type)
        {
            if (!names.TryAdd(name, type)) names[name] = null;
        }
    }
}
