namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string ArchiveEngine = "tree-sitter c-family libarchive extraction-options relationship";
    private const string ArchivePathEngine = "mehscan c-family libarchive extraction-options relationship 1";
    private static readonly string[] ArchiveCwes = ["CWE-22", "CWE-59", "CWE-732"];
    private static readonly string[] TraversalCwe = ["CWE-22"];
    private static readonly string[] PrivilegeCwe = ["CWE-732"];

    private void CollectArchive(FunctionSites sites)
    {
        for (int i = 0; i < sites.Calls.Count; i++)
        {
            var operation = sites.Calls[i];
            string api = operation.Name.TrimStart(':');
            if (api is not ("archive_read_extract" or "archive_read_extract2" or "archive_write_header") ||
                operation.Args.Length != (api == "archive_write_header" ? 2 : 3) || GlobalApi(operation).Length == 0 ||
                !Applicable(operation.Node)) continue;
            int options = operation.Arg(2);
            if (api != "archive_read_extract")
            {
                int handle = operation.Arg(api == "archive_write_header" ? 0 : 2);
                var setup = sites.Calls.FindLastIndex(i, c => c.Node < operation.Node && c.Name.TrimStart(':') == "archive_write_disk_set_options" &&
                    c.Args.Length == 2 && SameLocal(c.Arg(0), handle) && GlobalApi(c).Length != 0 && Applicable(c.Node));
                if (setup < 0) continue;
                var config = sites.Calls[setup];
                if (!Dominates(config.Node, operation.Node) || !Covers(config.Node, operation.Node) ||
                    !Unchanged(sites, handle, config.Node, operation.Node)) continue;
                options = config.Arg(1);
            }

            var mask = ResolveArchiveFlags(sites, options, operation.Node);
            if (mask == null) continue;
            EmitArchive(operation, mask.Value.Anchor, mask.Value.Terms);
        }
    }

    private (int Anchor, List<int> Terms)? ResolveArchiveFlags(FunctionSites sites, int operand, int operation)
    {
        operand = Unwrap(operand);
        int anchor = operand;
        List<int> terms = [operand];
        if (Kind(operand) == "identifier")
        {
            int binding = Names.BindingPosition(operand, Text(operand));
            if (binding >= 0 && tree[operand].Start > binding && !Names.Macro(Text(operand), operand))
            {
                int initial = sites.Initializers.FirstOrDefault(i => tree[i].Start == binding, -1);
                if (initial >= 0 && Field(initial, "value") >= 0)
                {
                    anchor = Field(initial, "value");
                    terms = [anchor];
                }
                else terms.Clear();
                foreach (var assignment in sites.Changes)
                {
                    if (assignment >= operand) break;
                    if (tree[assignment].Start <= binding || !SameLocal(Field(assignment, "left"), operand) ||
                        !Applicable(assignment)) continue;
                    if (!Covers(assignment, operation) || !Dominates(assignment, operation)) return null;
                    int right = Field(assignment, "right");
                    if (right < 0) return null;
                    int op = Field(assignment, "operator");
                    if (Is(op, "="u8))
                    {
                        anchor = assignment;
                        terms.Clear();
                    }
                    else if (!Is(op, "|="u8) || terms.Count == 0) return null;
                    terms.Add(right);
                }
            }
        }
        if (terms.Count == 0 || !Applicable(anchor) || !Covers(anchor, operation)) return null;
        if (!terms.Any(t => tree.Text(t).IndexOf("ARCHIVE_EXTRACT_"u8) >= 0) && !terms.All(t => Is(Unwrap(t), "0"u8))) return null;
        return (anchor, terms);
    }

    private bool Dominates(int requirement, int use)
    {
        foreach (int branch in tree.Ancestors(requirement))
        {
            switch (Kind(branch))
            {
                case "if_statement" or "conditional_expression":
                    int yes = Field(branch, "consequence"), no = Field(branch, "alternative");
                    if ((Inside(requirement, yes) && !Inside(use, yes)) || (Inside(requirement, no) && !Inside(use, no))) return false;
                    break;
                case "for_statement" or "while_statement" or "do_statement" or "for_range_loop":
                    int body = Field(branch, "body");
                    if (Inside(requirement, body) && !Inside(use, body)) return false;
                    break;
                case "case_statement" or "catch_clause":
                    if (!Inside(use, branch)) return false;
                    break;
            }
        }
        return true;
    }

    private bool PositiveFlag(int operand, ReadOnlySpan<byte> flag, int depth = 0)
    {
        operand = Unwrap(operand);
        if (Is(operand, flag)) return true;
        return depth < 12 && Kind(operand) == "binary_expression" && Is(Field(operand, "operator"), "|"u8) &&
            (PositiveFlag(Field(operand, "left"), flag, depth + 1) || PositiveFlag(Field(operand, "right"), flag, depth + 1));
    }

    private bool AnyFlag(List<int> terms, ReadOnlySpan<byte> flag)
    {
        foreach (int node in terms)
            if (PositiveFlag(node, flag)) return true;
        return false;
    }

    private void EmitArchive(Call operation, int options, List<int> terms)
    {
        var entry = Observe(operation.Arg(1), "native-libarchive-entry-path", "source", "archive_entry_path", ArchiveCwes,
            ["native", "libarchive", "archive-entry-path"], ArchiveEngine, [("entry", operation.Arg(1))]);
        var sink = Observe(operation.Node, "native-libarchive-disk-extraction", "sink", "filesystem_write", ArchiveCwes,
            ["native", "libarchive", "disk-extraction"], ArchiveEngine, [("operation", operation.Node), ("options", options)], [entry.Id]);
        AddArchiveControl("dotdot", AnyFlag(terms, "ARCHIVE_EXTRACT_SECURE_NODOTDOT"u8), TraversalCwe, "dotdot-component-rejection",
            "archive_entry_dotdot_component_rejection_unproven", options, entry, sink);
        AddArchiveControl("absolute", AnyFlag(terms, "ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS"u8), TraversalCwe, "absolute-path-rejection",
            "archive_entry_absolute_path_rejection_unproven", options, entry, sink);
        AddArchiveControl("symlink", AnyFlag(terms, "ARCHIVE_EXTRACT_SECURE_SYMLINKS"u8), LinkCwe, "symlink-redirection-rejection",
            "archive_entry_symlink_redirection_rejection_unproven", options, entry, sink);
        if (!AnyFlag(terms, "ARCHIVE_EXTRACT_OWNER"u8) && !AnyFlag(terms, "ARCHIVE_EXTRACT_PERM"u8)) return;
        var metadata = Observe(options, "native-libarchive-metadata-restore-context", "security_configuration", "authorization", PrivilegeCwe,
            ["native", "libarchive", "privilege-sensitive-metadata-restore"], ArchiveEngine, [("metadata_restore_flags", options)], [sink.Id]);
        Relationship(entry, sink, PrivilegeCwe, ArchivePathEngine, "archive_controlled_owner_or_permission_restore_requires_effective_privilege_review",
            via: [Step("assignment", metadata)], keySuffix: "\0CWE-732\0metadata-restore");
    }

    private void AddArchiveControl(string invariant, bool present, string[] cwes, string tag, string reason, int options,
        CallEvidence entry, CallEvidence sink)
    {
        string rule = invariant == "absolute" ? "native-libarchive-absolute-path-control" : "native-libarchive-" + invariant + "-control";
        var guard = present ? Observe(options, rule, "guard", "path_containment_check",
            cwes, ["native", "libarchive", tag], ArchiveEngine, [("control", options)], [sink.Id]) : null;
        Relationship(entry, sink, cwes, ArchivePathEngine, reason, guard, keySuffix: $"\0{cwes[0]}\0{invariant}");
    }
}
