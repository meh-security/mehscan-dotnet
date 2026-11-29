namespace Mehscan;

internal sealed partial class RustProject
{
    private bool hasCarrierEffects;
    internal bool HasCarrierEffects => hasCarrierEffects;

    private readonly Dictionary<RustSite, RustSite?> destructors = [];
    private readonly Dictionary<(RustSite Trait, string Method), RustSite?> vectorEffects = [];

    private void IndexCarrierEffects(RustDocument[] documents)
    {
        if (!documents.Any(d => d.HasLengthPublication)) return;
        foreach (var document in documents)
        foreach (var (implementation, method, trait, name) in document.TraitMethods())
        {
            if (trait is "Drop" or "std::ops::Drop" or "core::ops::Drop")
            {
                if (name == "drop" && document.Model(implementation, document.ImplType(implementation), this) is {} owner &&
                    !destructors.TryAdd(owner, new(document, method))) destructors[owner] = null;
                continue;
            }
            if (!document.IsVectorImplementation(implementation) ||
                document.Trait(implementation, trait, this) is not {} definition || document.VectorLengthEffect(method) < 0) continue;
            var key = (definition, name);
            if (!vectorEffects.TryAdd(key, new(document, method))) vectorEffects[key] = null;
        }
        hasCarrierEffects = destructors.Count > 0 && vectorEffects.Count > 0;
    }

    internal RustSite? Destructor(RustSite owner) => destructors.GetValueOrDefault(owner);

    internal RustSite? VectorEffect(RustSite trait, string method) => vectorEffects.GetValueOrDefault((trait, method));
}

internal sealed partial class RustDocument
{
    internal bool HasLengthPublication => source.Bytes.AsSpan().IndexOf("set_len"u8) >= 0;
    internal bool IsVectorImplementation(int n) => Vector(DeclaredType(Field(n, "type")));

    internal IEnumerable<(int Implementation, int Method, string Trait, string Name)> TraitMethods()
    {
        foreach (int method in functions)
        {
            int owner = Parent(Parent(method)), trait = Field(owner, "trait");
            if (Kind(owner) != "impl_item" || trait < 0 || !WellFormed(method) || Available(method).State != "always") continue;
            string canonical = Canonical(trait, TypeSpelling(trait), localValue: false);
            if (canonical.Length > 0) yield return (owner, method, canonical, Named(method, "name"));
            else if (LocalDeclaration(trait, TypeSpelling(trait), "trait_item") >= 0)
                yield return (owner, method, TypeSpelling(trait), Named(method, "name"));
        }
    }

    internal RustSite? Trait(int site, string path, RustProject index)
    {
        int local = LocalDeclaration(site, path, "trait_item");
        if (local >= 0) return new(this, local);
        var declaration = index.Resolve(this, site, path, "trait_item");
        return declaration is {} bound ? new(bound.Document, bound.Node) : null;
    }

    internal int VectorLengthEffect(int method)
    {
        var parameters = Children(Field(method, "parameters")).Where(n => Kind(n) == "parameter").ToArray();
        if (parameters.Length != 1 || DeclaredType(Field(parameters[0], "type")) != "usize") return -1;
        return CallsIn(method).Where(c => c.Method == "set_len" && Kind(c.Receiver) == "self" &&
            ParameterOrigin(c.Arg(0), method, 0) == parameters[0]).Select(c => c.Node).FirstOrDefault(-1);
    }

    private void CollectCarrierPublication(Call call, int function)
    {
        if (!project.HasCarrierEffects || call.Receiver < 0 || !SafeFunction(function) ||
            CallDefinition(call) is not {} factory || !factory.Document.SafeFunction(factory.Node) ||
            factory.Document.ResultModel(factory.Node) is not {} carrier || project.Destructor(carrier) is not {} destructor ||
            ForgottenCarrier(call.Node, function)) return;
        var doc = destructor.Document;
        foreach (var release in doc.CallsIn(destructor.Node))
        {
            if (doc.Kind(release.Receiver) != "field_expression" || doc.Named(release.Receiver, "value") != "self" ||
                doc.CallDefinition(release) is not {} publish || release.Arguments.Length != 1) continue;
            string ownerField = doc.Named(release.Receiver, "field");
            if (factory.Document.CarrierInitializer(factory.Node, carrier, ownerField) is not (>= 0 and var initialization)) continue;
            if (doc.Kind(doc.ValueOrigin(release.Arg(0))) != "field_expression") continue;
            var owner = publish.Document;
            foreach (var forward in owner.CallsIn(publish.Node))
            {
                if (forward.Arguments.Length != 1 || owner.ParameterOrigin(forward.Arg(0), publish.Node, 0) < 0 ||
                    owner.Kind(forward.Receiver) != "field_expression" || owner.Named(forward.Receiver, "value") != "self" ||
                    owner.ReceiverMember(forward.Receiver, 0) is not {} backing ||
                    owner.BoundTrait(backing, publish.Node, forward.Method) is not {} trait ||
                    project.VectorEffect(trait, forward.Method) is not {} implementation) continue;
                int length = implementation.Document.VectorLengthEffect(implementation.Node);
                if (length < 0) continue;
                if (owner == this && factory.Document == this &&
                    CollectCarrierConstructor(call, factory.Node, initialization, publish.Node, forward, trait, length, implementation.Document))
                    return;
                AddEvidence(call.Node, BufferPublication, "sensitive_operation", "buffer_length_publication",
                    Operands(("carrier_call", call.Node), ("caller_definition", function)), ["CWE-457", "CWE-119"],
                    ["review-admission-marker", "rust-buffer-initialized-prefix", "drop-carrier"], "medium",
                    "mehscan Rust destructor publication relationship 1", 1, null,
                    new()
                    {
                        ["helper_definition"] = factory.Document.Match(factory.Node),
                        ["carrier_initializer"] = factory.Document.Match(initialization),
                        ["carrier_destructor"] = doc.Match(destructor.Node),
                        ["publication_definition"] = owner.Match(publish.Node),
                        ["publication_trait"] = trait.Document.Match(trait.Node),
                        ["length_effect"] = implementation.Document.Match(length)
                    });
                return;
            }
        }
    }

    private int CarrierInitializer(int function, RustSite carrier, string ownerField)
    {
        foreach (int value in Within(Field(function, "body"), "struct_expression"))
        {
            if (Model(value, Named(value, "name"), project) != carrier || !FeedsReturnedValue(value, function)) continue;
            if (Children(Field(value, "body")).Any(field => Named(field, "field") == ownerField &&
                Kind(Unwrap(Field(field, "value"))) == "self")) return value;
        }
        return -1;
    }

    private bool ForgottenCarrier(int operation, int function)
    {
        int statement = Ancestor(operation, "let_declaration");
        int name = Field(statement, "pattern");
        foreach (var call in CallsIn(function))
        {
            if (CallPath(call) is not ("std::mem::forget" or "core::mem::forget" or "std::mem::ManuallyDrop::new" or "core::mem::ManuallyDrop::new")) continue;
            if (Unwrap(call.Arg(0)) == operation || Kind(name) == "identifier" && Scope(call.Node) == Scope(statement) &&
                Kind(Unwrap(call.Arg(0))) == "identifier" && Lookup(Unwrap(call.Arg(0)), Text(Unwrap(call.Arg(0))))?.Name == name)
                return true;
        }
        return false;
    }

    private RustSite? BoundTrait(RustSite member, int function, string method)
    {
        int memberType = member.Document.Field(member.Node, "type");
        if (member.Document.Kind(memberType) == "reference_type") memberType = member.Document.Field(memberType, "type");
        string name = member.Document.Text(memberType);
        int impl = Ancestor(function, "impl_item");
        int generics = Field(impl, "type_parameters");
        RustSite? result = null;
        foreach (int parameter in Children(generics))
        {
            if (Named(parameter, "name") != name) continue;
            foreach (int bound in Children(Field(parameter, "bounds")))
            {
                string spelling = TypeSpelling(bound);
                string canonical = Canonical(bound, spelling, localValue: false);
                var type = Trait(bound, canonical.Length > 0 ? canonical : spelling, project);
                if (type is not {} trait || project.VectorEffect(trait, method) == null) continue;
                if (result != null) return null;
                result = trait;
            }
        }
        return result;
    }
}
