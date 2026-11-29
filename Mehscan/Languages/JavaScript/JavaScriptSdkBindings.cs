namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private bool? yamlLoadOverridden;

    private bool DefaultYamlLoad(int call)
    {
        if (RuntimeModuleTarget(Callee(call)) != "js-yaml.load" ||
            Children(Field(call, "arguments")).Take(2).ToArray() is not [int payload] || Kind(payload) == "spread_element") return false;
        return !(yamlLoadOverridden ??= Subtree(0).Any(n => Kind(n) is "assignment_expression" or "augmented_assignment_expression" &&
            RuntimeModuleTarget(Field(n, "left")) == "js-yaml.load"));
    }

    private int SdkValue(int node)
    {
        node = RuntimeOperand(node);
        for (int depth = 0; depth < 4 && Kind(node) is ("identifier" or "shorthand_property_identifier") && ValueBinding(node) is {} binding; depth++)
            node = RuntimeOperand(binding.Value);
        return node;
    }

    private ILookup<int, (int Node, string? Method)> SdkMemberWrites()
    {
        return Writes().ToLookup(write => write.Receiver, write => (write.Node, write.Method));

        IEnumerable<(int Receiver, int Node, string? Method)> Writes()
        {
            foreach (int n in Subtree(0))
            {
                string kind = Kind(n);
                if (kind is not ("assignment_expression" or "augmented_assignment_expression" or "update_expression")) continue;
                int target = Field(n, kind == "update_expression" ? "argument" : "left");
                string? method = Kind(target) switch
                {
                    "member_expression" => Text(Field(target, "property")),
                    "subscript_expression" => QuotedRoute(Field(target, "index")),
                    _ => ""
                };
                if (method != "") yield return (SdkValue(Field(target, "object")), n, method?.Contains('\\') == true ? null : method);
            }
        }
    }

    private ILookup<string, int> SdkOperandUses() => Subtree(0)
        .Where(n => Kind(n) is "identifier" or "shorthand_property_identifier").ToLookup(Text, StringComparer.Ordinal);

    private bool SdkUnchangedOperand(int node, int before, Lazy<ILookup<string, int>> uses)
    {
        node = RuntimeOperand(node);
        int owner = Scope(node);
        for (int depth = 0; Kind(node) == "identifier"; depth++)
        {
            if (depth == 4 || ValueBinding(node) is not {} binding || Scope(binding.Declaration) != owner) return false;
            string name = Text(node);
            // Earlier references can mutate the object or expose it to another callable.
            if (uses.Value[name].Any(n => n > binding.Value && n != node && (n < before || Scope(n) != owner) &&
                Lookup(name, n) == binding)) return false;
            node = RuntimeOperand(binding.Value);
        }
        return true;
    }
}
