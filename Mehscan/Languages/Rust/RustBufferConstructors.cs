namespace Mehscan;

internal sealed partial class RustDocument
{
    private bool CollectCarrierConstructor(Call use, int factory, int carrier, int publication, Call effect, RustSite trait,
        int length, RustDocument implementation)
    {
        int owner = Ancestor(factory, "impl_item");
        if (owner < 0 || Kind(effect.Receiver) != "field_expression" || Kind(Field(effect.Receiver, "value")) != "self") return false;
        string buffer = Named(effect.Receiver, "field");
        int position = writes.FirstOrDefault(write => Function(write) == publication &&
            Kind(Field(Field(write, "left"), "value")) == "self" && SameValue(Field(write, "right"), effect.Arg(0)), -1);
        if (position < 0) return false;
        string extent = Named(Field(position, "left"), "field");
        if (!Within(carrier, "field_expression").Any(n => Kind(Field(n, "value")) == "self" && Named(n, "field") == extent))
            return false;

        bool found = false;
        foreach (int constructor in Children(Field(owner, "body")))
        {
            if (!SafeFunction(constructor) || !IsExported(constructor) ||
                Named(constructor, "return_type") != "Self" || !Admitted(constructor)) continue;
            foreach (int value in Within(Field(constructor, "body"), "struct_expression"))
            {
                if (Named(value, "name") != "Self" || !FeedsReturnedValue(value, constructor) ||
                    Reachable(value).State == "unreachable") continue;
                int storage = ConstructorField(value, buffer), initial = ConstructorField(value, extent);
                int storageParameter = ParameterOrigin(storage, constructor, 0), extentParameter = ParameterOrigin(initial, constructor, 0);
                if (!MutableType(Field(storageParameter, "type")) || DeclaredType(Field(extentParameter, "type")) != "usize") continue;

                var limit = CallsIn(constructor).FirstOrDefault(call => call.Arguments.Length == 0 &&
                    SameValue(call.Receiver, storage) && Ancestor(call.Node, "if_expression") >= 0 &&
                    VectorCapacityMethod(trait, call.Method, implementation));
                if (limit.Arguments == null || !Inside(limit.Node, Field(Ancestor(limit.Node, "if_expression"), "condition"))) continue;
                AddEvidence(constructor, BufferPublication, "sensitive_operation", "buffer_length_publication",
                    Operands(("constructor_definition", constructor), ("buffer_origin", storageParameter), ("initial_extent", initial),
                        ("capacity_witness", limit.Node), ("carrier_call", use.Node), ("carrier_initializer", carrier),
                        ("helper_definition", factory), ("publication_definition", publication)), ["CWE-457", "CWE-119"],
                    ["review-admission-marker", "rust-buffer-initialized-prefix", "drop-carrier"], "medium",
                    "mehscan Rust destructor publication relationship 1", 1, null,
                    new() { ["length_effect"] = implementation.Match(length) });
                found = true;
                break;
            }
        }
        return found;
    }

    private int ConstructorField(int initializer, string name)
    {
        foreach (int field in Children(Field(initializer, "body")))
        {
            if (Named(field, "field") == name) return Field(field, "value");
            if (Kind(field) != "shorthand_field_initializer") continue;
            int value = Children(field).FirstOrDefault(-1);
            if (Text(value) == name) return value;
        }
        return -1;
    }

    private bool VectorCapacityMethod(RustSite trait, string name, RustDocument implementation) =>
        implementation.TraitMethods().Any(method => method.Name == name && implementation.IsVectorImplementation(method.Implementation) &&
            implementation.Trait(method.Implementation, method.Trait, project) == trait &&
            implementation.CallsIn(method.Method).Any(call => call.Method == "capacity" && implementation.Kind(call.Receiver) == "self"));
}
