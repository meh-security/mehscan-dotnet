namespace Mehscan;

internal sealed partial class JavaDocument
{
    private int RequestAccessorReceiver(int call)
    {
        if (ModelAccessor(call) is not {} accessor) return -1;
        int receiver = Receiver(call);
        string method = Operation(call);
        if (accessor.Declaration >= 0 && accessor.Type.Document.PropertyGetter(accessor.Type.Node, method))
        {
            string setter = "set" + method[3..];
            int owner = Method(call), model = ValueOrigin(receiver);
            if (!operations.TakeWhile(before => before < call).Any(before => Operation(before) == setter &&
                SameValue(ValueOrigin(Receiver(before)), model) && Method(before) == owner)) return receiver;
        }
        if (accessor.Declaration < 0 && accessor.Type.Document.RecordComponent(accessor.Type.Node, method)) return receiver;
        return -1;
    }

    private (ProjectType Type, int Declaration)? ModelAccessor(int call)
    {
        if (Kind(call) != "method_invocation" || Args(call).Length != 0 || Lookup(ValueOrigin(Receiver(call))) is not {} owner ||
            project.Find(TypeReference(Text(owner.Type))) is not { Interface: false } model) return null;
        var methods = model.Document.Implementations(model.Node, Operation(call), 0).Take(2).ToArray();
        return methods.Length <= 1 ? (model, methods.FirstOrDefault(-1)) : null;
    }

    private bool PropertyGetter(int owner, string method)
    {
        if (!method.StartsWith("get", StringComparison.Ordinal) || method.Length <= 3) return false;
        string property = char.ToLowerInvariant(method[3]) + method[4..];
        return HasProperty(owner, property, method, setter: false);
    }

    private bool RecordComponent(int owner, string name) => Kind(owner) == "record_declaration" &&
        Parameters(owner).Any(parameter => FieldText(parameter, "name") == name);
}
