namespace Mehscan;

internal sealed partial class KotlinDocument
{
    internal sealed record MethodSecurityConfiguration(string Project, Location Activation, bool? PrePost, bool? Secured, Location[] Conditions);
    internal ILookup<string, MethodSecurityConfiguration>? MethodSecurity { get; set; }

    internal IEnumerable<MethodSecurityConfiguration> SpringMethodSecurity()
    {
        if (KotlinKtorConfiguration.Project(Path, "kotlin") is not {} project) yield break;
        foreach (int type in Named(0).Where(IsClass))
        {
            if (!Valid(type) || !HasAnnotation(type, "org.springframework.context.annotation.", "Configuration")) continue;
            int annotation = AnnotationOn(type, "org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity");
            if (annotation < 0) continue;
            int invoked = Child(annotation, "constructor_invocation");
            bool? Flag(string name, bool byDefault)
            {
                int value = Argument(invoked, name, -1);
                return value < 0 ? byDefault : Literal(value).Value is BooleanLiteral declared ? declared.Value : null;
            }
            var conditions = Named(Child(type, "modifiers")).Where(n => Kind(n) == "annotation" &&
                (Annotation(n, "org.springframework.context.annotation.Profile") ||
                 Annotation(n, "org.springframework.context.annotation.Conditional") ||
                 Annotation(n, "org.springframework.boot.autoconfigure.condition.ConditionalOnProperty")))
                .Select(Locate).ToArray();
            yield return new(project, Locate(annotation), Flag("prePostEnabled", true), Flag("securedEnabled", false), conditions);
        }
    }

    private void AddMethodSecurityFacts(int annotation, List<OperandFact> facts)
    {
        if (MethodSecurity == null || KotlinKtorConfiguration.Project(Path, "kotlin") is not {} project) return;
        bool prePost = Annotation(annotation, "org.springframework.security.access.prepost.PreAuthorize");
        foreach (var configuration in MethodSecurity[project].Take(4))
        {
            bool? enabled = prePost ? configuration.PrePost : configuration.Secured;
            string option = prePost ? "prePostEnabled" : "securedEnabled";
            facts.Add(new("kotlin_spring_method_security", "query_structure", configuration.Activation,
                option + (enabled.HasValue ? " is " + (enabled.Value ? "enabled" : "disabled") : " is unresolved") + " in this source configuration",
                ["Confirm configuration selection, applicable profile and invocation through the secured Spring bean."]));
            foreach (var condition in configuration.Conditions)
                facts.Add(new("kotlin_spring_method_security_condition", "query_structure", condition, "Condition on this configuration",
                    ["Check which profiles or properties the running service uses."]));
        }
    }
}
