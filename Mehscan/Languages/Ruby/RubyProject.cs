namespace Mehscan;

// Rails constant lookup uses the declarations indexed from the scan's source scope.
internal sealed class RubyProject
{
    private sealed record ClassBinding(SourceMatch Base, string Parent, HashSet<string> Overrides);
    private readonly Dictionary<string, ClassBinding?> classes = new(StringComparer.Ordinal);
    public SourceMatch? ActiveRecordBase { get; private set; }

    public bool Defines(string name) => classes.ContainsKey(name);

    public void Index(RubySyntax syntax)
    {
        for (int n = 0; n < syntax.Tree.Count; n++)
        {
            string kind = syntax.Kind(n);
            if (kind is "method" or "singleton_method" or "alias")
            {
                if (syntax.Owner(n) is {} owner && classes.GetValueOrDefault(owner) is {} binding)
                    binding.Overrides.Add(syntax.Text(syntax.Field(n, "name")));
                continue;
            }
            bool declaration = kind is "module" or "class";
            if (!declaration && kind is not ("assignment" or "operator_assignment")) continue;
            string? name = syntax.Constant(syntax.Field(n, declaration ? "name" : "left"));
            if (name != null)
            {
                if (name.StartsWith("::", StringComparison.Ordinal)) name = name[2..];
                else if (syntax.Owner(n) is {} parent) name = parent + "::" + name;
            }
            if (declaration) syntax.DeclareNamespace(n, name);
            if (name == null) continue;

            ClassBinding? entry = null;
            if (kind == "class")
            {
                foreach (int part in syntax.Children(syntax.Field(n, "superclass")))
                    if (syntax.Constant(part) is {} baseName)
                    {
                        entry = new(syntax.Capture(part), baseName, new(StringComparer.Ordinal));
                        break;
                    }
            }
            if (!classes.TryAdd(name, entry)) classes[name] = null;
        }
    }

    public string Resolve(string name, string? scope)
    {
        if (name.StartsWith("::", StringComparison.Ordinal)) return name[2..];
        int end = name.IndexOf("::", StringComparison.Ordinal);
        string first = end < 0 ? name : name[..end];
        for (; scope != null; scope = ParentScope(scope))
            if (Defines(scope + "::" + first)) return scope + "::" + name;
        return name;
    }

    private static string? ParentScope(string name)
    {
        int end = name.LastIndexOf("::", StringComparison.Ordinal);
        return end < 0 ? null : name[..end];
    }

    public SourceMatch? Witness(string? owner, bool controller, string method)
    {
        for (int i = 0; owner != null && i < 32; i++)
        {
            if (classes.GetValueOrDefault(owner) is not {} binding || binding.Overrides.Contains(method)) return null;
            owner = Resolve(binding.Parent, ParentScope(owner));
            bool canonical = controller ? owner is "ActionController::Base" or "ActionController::API" : owner == "ActiveRecord::Base";
            if (canonical && !Defines(controller ? "ActionController" : "ActiveRecord") && !Defines(owner)) return binding.Base;
        }
        return null;
    }

    public void FinishIndex()
    {
        if (Defines("ActiveRecord") || Defines("ActiveRecord::Base")) return;
        foreach (var (name, binding) in classes.OrderBy(c => c.Key, ChangedSnapshot.PathOrder))
            if (binding != null && Resolve(binding.Parent, ParentScope(name)) == "ActiveRecord::Base")
            {
                ActiveRecordBase = binding.Base;
                return;
            }
    }
}
