namespace Mehscan;

internal sealed partial class PythonDocument
{
    internal (PythonDocument Document, int Class)? InstanceExport(string name, PythonProject project, int depth)
    {
        if (depth <= 0) return null;
        if (initializers.TryGetValue((0, name), out var value) && AtModuleTop(value.Site) && WildcardsLeave(0, name, value.Site))
            return InstanceClass(value.Value, project);
        return names.GetValueOrDefault((0, name)) is {} imported && WildcardsLeave(0, name, imported.Location)
            ? project.ExportedInstance(this, imported.Canonical, depth) : null;
    }

    private (PythonDocument Document, int Class)? InstanceClass(int creation, PythonProject project)
    {
        creation = StableValue(creation);
        return Kind(creation) == "call" && Valid(creation) ? OwnedClass(Field(creation, "function"), project) : null;
    }

    private Callable? MemberCallable(int reference, PythonProject project)
    {
        if (Kind(reference) != "attribute" || MemberWritten(reference)) return null;
        string method = Name(reference, "attribute");
        if (method.StartsWith("__", StringComparison.Ordinal)) return null;
        int receiver = Field(reference, "object");
        (PythonDocument Document, int Class)? owner = null;
        bool routedSelf = false;
        if (InstanceMember(reference, scopes[reference]) is {} self)
        {
            owner = (this, self.Class);
            routedSelf = boundDjangoViewClasses.Contains(self.Class);
        }
        else if (InstanceClass(receiver, project) is {} local) owner = local;
        else if (Resolve(receiver, project.LocalModules, allowProject: true) is {} import)
            owner = project.ExportedInstance(this, import.Canonical, 8);
        if (owner is not {} owned) return null;
        var document = owned.Document;
        int type = owned.Class;
        var key = (type, method);
        if (!(document.StableInstanceClass(type) || routedSelf && !document.HasDynamicInstanceAccess(type)) || document.fieldValues.ContainsKey(key) ||
            !document.classMethods.TryGetValue(key, out int implementation) || implementation < 0 ||
            document.instanceParameters.GetValueOrDefault(implementation) is not {} instance ||
            document.memberWrites.Contains(instance + "." + method)) return null;
        return new(document, implementation);
    }

    private bool StableInstanceClass(int owner)
    {
        if (HasDynamicInstanceAccess(owner)) return false;
        int bases = Field(owner, "superclasses");
        return bases < 0 || !Children(bases).Any();
    }

    private bool HasDynamicInstanceAccess(int owner) => HasDecorator(owner) || names.ContainsKey((owner, "__new__")) ||
        names.ContainsKey((owner, "__getattr__")) || names.ContainsKey((owner, "__getattribute__"));

    private bool OwnedMethod(int method) => Kind(scopes[method]) == "class_definition" &&
        instanceParameters.GetValueOrDefault(method) != null &&
        classMethods.GetValueOrDefault((scopes[method], Name(method, "name")), -1) == method;
}
