namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const int NodePathDepth = 8;
    private const int NodePathVisitLimit = 32;

    private IEnumerable<(JavaScriptEvidence Input, List<PathStep> Steps)> NodeFileOrigins(
        int operand, ILookup<int, JavaScriptEvidence> sources)
    {
        int remaining = NodePathVisitLimit;
        return Trace(operand, 0, false);

        IEnumerable<(JavaScriptEvidence Input, List<PathStep> Steps)> Trace(int n, int depth, bool nodePath)
        {
            n = RuntimeOperand(n);
            if (n < 0 || depth > NodePathDepth || remaining-- <= 0) yield break;
            if (nodePath)
                foreach (var source in sources[n])
                    if (source.Capability == "http_request_data") yield return (source, []);

            if (Kind(n) == "identifier" && ValueBinding(n) is {} binding && Scope(binding.Declaration) == Scope(n))
            {
                foreach (var (input, steps) in Trace(binding.Value, depth + 1, nodePath))
                    yield return (input, [.. steps, new(steps.Count == 0 ? "assignment" : "alias", Location(binding.Declaration), null, Text(n))]);
                yield break;
            }
            if (Kind(n) != "call_expression") yield break;

            int callee = Callee(n);
            string? target = RuntimeModuleTarget(callee);
            if (target is "path.join" or "path.resolve" or "path.normalize" or
                "path.posix.join" or "path.posix.resolve" or "path.posix.normalize" or
                "path.win32.join" or "path.win32.resolve" or "path.win32.normalize" or
                "path/posix.join" or "path/posix.resolve" or "path/posix.normalize" or
                "path/win32.join" or "path/win32.resolve" or "path/win32.normalize")
            {
                var args = Children(Field(n, "arguments")).Take(NodePathDepth + 1).ToArray();
                if (args.Length > NodePathDepth || args.Any(a => Kind(a) == "spread_element")) yield break;
                foreach (int arg in args)
                    foreach (var (input, steps) in Trace(arg, depth + 1, true))
                        yield return (input, [.. steps, new("alias", Location(n), null, target)]);
                yield break;
            }

            // String edits preserve provenance within a known path chain. They do not establish containment.
            string operation = Text(Field(callee, "property"));
            if (!nodePath || operation is not ("trim" or "replace" or "replaceAll")) yield break;
            var parameters = Children(Field(n, "arguments")).Take(3).ToArray();
            bool bounded = operation == "trim" ? parameters.Length == 0 :
                parameters is [int pattern, int replacement] &&
                (Kind(pattern) == "regex" || Literal(pattern).Value is StringLiteral) && Literal(replacement).Value is StringLiteral;
            if (!bounded) yield break;
            foreach (var (input, steps) in Trace(Field(callee, "object"), depth + 1, true))
                yield return (input, [.. steps, new("alias", Location(n), null, operation)]);
        }
    }
}
