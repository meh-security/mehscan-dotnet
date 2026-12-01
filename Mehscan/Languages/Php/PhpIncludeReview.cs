namespace Mehscan;

internal sealed partial class PhpDocument
{
    internal const string FixedInclude = "php-fixed-code-relative-include";
    internal const string WritableInclude = "php-include-with-visible-writer";

    internal void IndexCodeIncludes()
    {
        foreach (var sites in includes.Values)
        foreach (int site in sites)
            if (Valid(site) && IncludeTarget(First(site)) is {} target)
                project.TrackInclude(target);
    }

    internal void IndexCodeWriters()
    {
        // A project-relative destination needs one of PHP's code-path magic constants.
        if (!project.HasIncludeTargets || source.Bytes.AsSpan().IndexOf("__"u8) < 0) return;
        foreach (int call in calls)
        {
            if (Kind(call) != "function_call_expression") continue;
            string? function = Resolve(Field(call, "function"), true);
            if (function is not ("file_put_contents" or "copy" or "rename" or "move_uploaded_file") ||
                !Valid(call) || Arguments(call) is not { Length: >= 2 } arguments) continue;
            int destination = arguments[function == "file_put_contents" ? 0 : 1];
            if (IncludeTarget(destination) is {} path)
                project.AddCodeWriter(path, new(this, destination));
        }
    }

    private void CollectInclude(int site)
    {
        int operand = First(site);
        string? target = IncludeTarget(operand);
        if (target == null)
        {
            Emit("php-file-inclusion", site, new() { ["path"] = operand });
            return;
        }

        if (!Valid(operand)) return;
        var writers = project.CodeWriters(target);
        bool hasRepositoryTarget = project.File(target) != null &&
            !target.Split('/').Any(segment => segment.Equals("uploads", StringComparison.OrdinalIgnoreCase) ||
                segment.Equals("cache", StringComparison.OrdinalIgnoreCase) || segment.Equals("storage", StringComparison.OrdinalIgnoreCase) ||
                segment.Equals("generated", StringComparison.OrdinalIgnoreCase));
        var facts = new List<OperandFact>
        {
            new("path", "fixed_code_relative_path", Locate(operand), target, ["target_existence_and_content_trust"])
        };
        foreach (var writer in writers)
            facts.Add(new("include_target_writer", "semantic_definition", writer.Document.Locate(writer.Node), target,
                ["writer_authority", "written_content", "execution_order"]));
        string[]? tags = writers.Count != 0 ? [WritableInclude] : hasRepositoryTarget ? [FixedInclude] : null;
        Emit("php-file-inclusion", site, new() { ["path"] = operand }, tags: tags, facts: [.. facts],
            fixedRole: ("path", target));
    }
}
