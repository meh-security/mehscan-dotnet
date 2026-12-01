namespace Mehscan;

internal sealed partial class KotlinDocument
{
    internal IEnumerable<(int First, int Last, string Symbol)> MutationSites()
    {
        projectTypes = TopLevelTypes.ToHashSet();
        for (int declaration = 1; declaration < tree.Count; declaration++)
        {
            if (Kind(declaration) != "function_declaration" || !Valid(declaration) ||
                !HasAnnotation(declaration, Spring, "PostMapping", "PutMapping", "PatchMapping", "DeleteMapping")) continue;
            int owner = tree.Ancestors(declaration).FirstOrDefault(IsClass, -1);
            if (!HasAnnotation(owner, Spring, "RestController") && !HasAnnotation(owner, "org.springframework.stereotype.", "Controller")) continue;
            int body = Child(declaration, "function_body");
            if (body < 0 || tree[declaration].End - tree[declaration].Start > 16384) continue;
            bool mutation = false;
            for (int node = body + 1; node < tree[body].Next; node++)
            {
                if (IsCallable(node)) { node = tree[node].Next - 1; continue; }
                if (ReadCall(node) is not { Receiver: >= 0 } call) continue;
                if (call.Method is "save" or "saveAll" or "saveAndFlush" or "delete" or "deleteById" or "persist" or "merge" or
                    "flush" or "remove" || call.Method.StartsWith("update", StringComparison.Ordinal))
                {
                    mutation = true;
                    break;
                }
            }
            if (mutation)
                yield return (tree[declaration].Start, tree[declaration].End, Text(Child(declaration, "simple_identifier")));
        }
    }
}
