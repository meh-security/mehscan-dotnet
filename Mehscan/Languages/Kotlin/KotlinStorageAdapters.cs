namespace Mehscan;

internal sealed partial class KotlinDocument
{
    internal sealed record StorageAdapter(string Owner, string Method, StoredRepository Repository, bool Write, bool Closed, Location Declaration);
    internal ILookup<(string Owner, string Method, bool Write), StorageAdapter>? StorageAdapters { get; set; }

    internal IEnumerable<StorageAdapter> StorageAdapterDeclarations()
    {
        if (repositories == null || repositories.Count == 0) yield break;
        foreach (int type in Named(0).Where(n => Kind(n) == "class_declaration" && Valid(n)))
        {
            if (tree.Children(type).Any(n => Text(n) == "interface") || Child(type, "delegation_specifier") >= 0) continue;
            string owner = Qualified(Package, Text(Child(type, "type_identifier")));
            bool closedType = !Named(Child(type, "modifiers")).Any(n => Kind(n) == "annotation" || Text(n) is "open" or "abstract" or "sealed");
            foreach (var overloads in Named(Child(type, "class_body")).Where(n => Kind(n) == "function_declaration").GroupBy(n => Text(Child(n, "simple_identifier"))))
            {
                if (overloads.Take(2).ToArray() is not [var method] || !Valid(method) || ExtensionReceiver(method) >= 0 ||
                    Named(Child(method, "function_value_parameters")).ToArray() is not [var parameter] ||
                    Kind(parameter) != "parameter" || Child(parameter, "simple_identifier") is not (>= 0 and var name)) continue;
                bool closed = (closedType || Named(Child(method, "modifiers")).Any(n => Text(n) == "final")) &&
                    !Named(Child(method, "modifiers")).Any(n => Text(n) is "open" or "abstract" or "external");
                int expression = ReturnExpression(method);
                int write = expression;
                if (write < 0 && Named(Child(Child(method, "function_body"), "statements")).ToArray() is [var single]) write = single;
                write = LocalOrigin(write);
                if (StorageWriteOperation(write, allowAdapter: false) is {} writer && Lookup(LocalOrigin(writer.Argument))?.Name == name &&
                    ProjectTypeName(Text(Type(parameter)), parameter) == writer.Repository.Entity)
                    yield return new(owner, overloads.Key, writer.Repository, true, closed, Locate(write));
                if (StorageReadOperation(LocalOrigin(expression), allowAdapter: false) is {} reader && Lookup(LocalOrigin(reader.Argument))?.Name == name &&
                    ProjectTypeName(Text(Type(method)), method) == reader.Repository.Entity)
                    yield return new(owner, overloads.Key, reader.Repository, false, closed, Locate(LocalOrigin(expression)));
            }
        }
    }

    private StorageOperation? AdapterOperation(int site, Call call, bool write)
    {
        if (StorageAdapters == null || StorageAdapters.Count == 0 || call.Arguments is not [var arg] ||
            TrailingLambda(site) >= 0 || call.Receiver < 0) return null;
        string? exact = ConstructorType(LocalOrigin(call.Receiver));
        string? owner = exact ?? ReceiverProjectType(call.Receiver);
        if (owner == null || StorageAdapters[(owner, call.Method, write)].Take(2).ToArray() is not [var target] ||
            !target.Closed && exact == null) return null;
        return new(target.Repository, arg, target.Declaration);
    }
}
