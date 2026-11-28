namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string ValidatorType = "com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator";
    private const string JacksonTypeInfo = "com.fasterxml.jackson.annotation.JsonTypeInfo";
    private const string JacksonSubTypes = "com.fasterxml.jackson.annotation.JsonSubTypes";
    private const string ValidatorControl = "java-jackson-polymorphic-type-allowlist-control";
    private const string BroadValidator = "java-jackson-broad-polymorphic-type-permission";
    private const string NamedSubtypeControl = "java-jackson-named-subtype-control";

    private void CollectJacksonPolicies()
    {
        foreach (int call in operations)
        {
            if (Operation(call) != "build" || !Valid(call) || Args(call).Length != 0 || ValidatorScope(Receiver(call)) is not {} scope) continue;
            if (scope)
                SerializationPolicy(call, "jackson-broad-polymorphic-type-permission", "jackson", "broad-polymorphic-type");
            else
                SerializationControl(call, "jackson-polymorphic-type-allowlist-control", "jackson", "polymorphic-type-allowlist");
        }
        if (source.Bytes.AsSpan().IndexOf("JsonTypeInfo"u8) < 0) return;
        for (int n = 1; n < tree.Count; n++)
        {
            if (!AnnotationIs(n, JacksonTypeInfo) || !Valid(n)) continue;
            int mode = AnnotationValue(n, "use");
            if (IsConstant(mode, JacksonTypeInfo + ".Id", "CLASS") || IsConstant(mode, JacksonTypeInfo + ".Id", "MINIMAL_CLASS"))
                SerializationPolicy(n, "jackson-class-name-polymorphism", "jackson", "class-name-polymorphism");
            else if (IsConstant(mode, JacksonTypeInfo + ".Id", "NAME") && Named(tree[n].Parent).Any(HasNamedSubtypes))
                SerializationControl(n, "jackson-named-subtype-control", "jackson", "named-subtype-allowlist");
        }
    }

    // Null means the builder or one of its permissions could not be resolved.
    private bool? ValidatorScope(int call)
    {
        bool observed = false, broad = false;
        for (int depth = 0; depth < 8 && Kind(call) == "method_invocation"; depth++, call = Receiver(call))
        {
            string method = Operation(call);
            if (method == "builder" && StaticCall(call, ValidatorType) && Args(call).Length == 0)
                return observed ? broad : null;
            if (method is not ("allowIfSubType" or "allowIfBaseType") || Args(call) is not [int allowed]) return null;
            if (Kind(allowed) == "class_literal")
                broad |= IsJavaObject(allowed);
            else if (Literal(allowed).Value is StringLiteral prefix)
                broad |= prefix.Value.Length == 0 || prefix.Value is "java." or "java.lang." or "javax." or "java";
            else return null;
            observed = true;
        }
        return null;
    }

    private bool IsJavaObject(int literal) => Kind(literal) == "class_literal" &&
        TypeMatches(Text(Named(literal).FirstOrDefault(-1)), "java.lang.Object", literal);

    private bool HasNamedSubtypes(int annotation)
    {
        if (!AnnotationIs(annotation, JacksonSubTypes)) return false;
        int value = AnnotationValue(annotation, "value");
        return Kind(value) == "element_value_array_initializer" ? Named(value).Any() && Named(value).All(IsNamedSubtype) : IsNamedSubtype(value);
    }

    private bool IsNamedSubtype(int annotation) => AnnotationIs(annotation, JacksonSubTypes + ".Type") &&
        Kind(AnnotationValue(annotation, "value")) == "class_literal";

    private int AnnotationValue(int annotation, string name)
    {
        foreach (int item in Named(Field(annotation, "arguments")))
        {
            if (Kind(item) == "element_value_pair" && FieldText(item, "key") == name) return Field(item, "value");
            if (name == "value" && Kind(item) != "element_value_pair") return item;
        }
        return -1;
    }

    private string[]? MapperControls(int read)
    {
        int receiver = Receiver(read), method = Method(read);
        if (method < 0) return null;
        List<string> controls = [];
        int lastPolicy = -1;
        foreach (int call in operations)
        {
            if (call >= read) break;
            string name = Operation(call);
            if (name is not ("activateDefaultTyping" or "enableDefaultTyping" or "deactivateDefaultTyping" or "disableDefaultTyping" or "setDefaultTyping" or
                "setPolymorphicTypeValidator" or "registerSubtypes") || Method(call) != method || !SameMapper(Receiver(call), receiver)) continue;
            if (name == "registerSubtypes")
            {
                if (Contains(Block(call), read) && !Guarded(call) && observations.TryGetValue((NamedSubtypeControl, call), out var registration))
                    controls.Add(registration.Item.Id);
            }
            else lastPolicy = call;
        }
        if (lastPolicy >= 0 && Contains(Block(lastPolicy), read) && !Guarded(lastPolicy) && Args(lastPolicy) is [int validator, ..] &&
            Operation(lastPolicy) is "activateDefaultTyping" or "setPolymorphicTypeValidator")
        {
            int builder = ValueOrigin(validator);
            if (observations.TryGetValue((ValidatorControl, builder), out var restricted))
                controls.Add(restricted.Item.Id);
            else if (observations.TryGetValue((BroadValidator, builder), out var broad))
                controls.Add(broad.Item.Id);
        }
        return controls.Count == 0 ? null : [.. controls];
    }

    private bool SameMapper(int left, int right) => SameValue(left, right) ||
        ValueOrigin(left) is int instance && Kind(instance) == "object_creation_expression" && instance == ValueOrigin(right);
}
