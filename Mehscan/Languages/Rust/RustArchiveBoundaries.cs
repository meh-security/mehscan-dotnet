namespace Mehscan;

internal sealed partial class RustDocument
{
    private bool ZipEntry(int node) => Type(node) is "zip::read::ZipFile" or "zip::ZipFile";

    private bool SameBinding(int left, int right)
    {
        int a = Unwrap(left), b = Unwrap(right);
        return Kind(a) == "identifier" && Kind(b) == "identifier" && Lookup(a, Text(a)) is {} binding &&
            Lookup(b, Text(b)) == binding;
    }

    private bool ZipTargetAllocation(Call allocation, int function)
    {
        int statement = Ancestor(allocation.Node, "let_declaration"), name = Field(statement, "pattern");
        if (Kind(name) != "identifier" || Site(ValueOrigin(allocation.Arg(0))) is not { Method: "size", Receiver: >= 0 } size ||
            !ZipEntry(size.Receiver) || Site(PeelValueWrappers(size.Receiver)).Method is not ("by_index" or "by_name" or "by_index_raw")) return false;
        int branch = Ancestor(statement, "if_expression");
        var test = Site(Unwrap(Field(branch, "condition")));
        int consequence = Field(branch, "consequence");
        if (test.Method != "is_symlink" || consequence < 0 || !SameValue(test.Receiver, size.Receiver) || !Inside(statement, consequence)) return false;
        var read = CallsIn(function).FirstOrDefault(call => call.Node > allocation.Node && Inside(call.Node, consequence) &&
            call.Method == "read_to_end" && SameValue(call.Receiver, size.Receiver) && Kind(Unwrap(call.Arg(0))) == "identifier" &&
            Lookup(Unwrap(call.Arg(0)), Text(Unwrap(call.Arg(0))))?.Name == name);
        if (read.Arguments == null) return false;
        Marker(allocation.Node, "rust-zip-symlink-target-allocation-review", Allocation,
            Operands(("allocation_operation", allocation.Node), ("declared_size", size.Node), ("archive_entry", size.Receiver),
                ("symlink_branch", test.Node), ("entry_payload_read", read.Node), ("definition", function)), ["CWE-789"], "zip-declared-entry-size");
        return true;
    }

    private void CollectArchivePermissions(Call effect, string canonical, int function)
    {
        if (canonical != "std::fs::set_permissions" || effect.Arguments.Length != 2) return;
        CollectDirectoryPermissions(effect, function);
        var permissions = Site(PeelValueWrappers(effect.Arg(1)));
        if (CallPath(permissions) != "std::fs::Permissions::from_mode") return;
        var mode = Site(PeelValueWrappers(permissions.Arg(0)));
        int modeValue = Unwrap(permissions.Arg(0));
        if (mode.Method != "unix_mode" && Kind(modeValue) == "identifier" &&
            Lookup(modeValue, Text(modeValue)) is {} binding && Kind(binding.Site) == "let_condition" && Stable(binding, modeValue))
            mode = Site(PeelValueWrappers(Field(binding.Site, "value")));
        var destination = Site(ValueOrigin(effect.Arg(0)));
        int implementation = Ancestor(function, "impl_item"), trait = Field(implementation, "trait");
        bool stream = Type(mode.Receiver) == "zip::unstable::stream::ZipStreamFileMetadata" &&
            Canonical(trait, Text(trait), localValue: false) == "zip::unstable::stream::ZipStreamVisitor";
        if (mode.Method == "unix_mode" && (ZipEntry(mode.Receiver) || stream) && destination.Method == "join" &&
            (PathType(Type(destination.Receiver)) || stream && Kind(destination.Receiver) == "field_expression" &&
                Named(destination.Receiver, "value") == "self" && Named(destination.Receiver, "field") == "0") &&
            Site(PeelValueWrappers(destination.Arg(0))) is { Method: "enclosed_name" } name &&
            SameValue(name.Receiver, mode.Receiver))
        {
            Marker(effect.Node, "rust-zip-stream-metadata-permissions-review", Archive,
                Operands(("permission_effect", effect.Node), ("metadata_mode", mode.Node), ("destination", effect.Arg(0)),
                    ("archive_entry_name", name.Node), ("definition", function)), ["CWE-59"], "zip-stream-metadata-path");
        }

    }

    private void CollectDirectoryPermissions(Call effect, int function)
    {
        foreach (var call in CallsIn(function))
        {
            if (call.Node >= effect.Node) break;
            if (Scope(call.Node) != Scope(effect.Node) || !SameValue(call.Arg(0), effect.Arg(0))) continue;
            if (CallPath(call) is "std::fs::create_dir" or "std::fs::create_dir_all")
            {
                Marker(effect.Node, "rust-directory-symlink-permissions-review", Archive,
                    Operands(("directory_creator", call.Node), ("permission_effect", effect.Node),
                        ("destination", effect.Arg(0)), ("definition", function)), ["CWE-59"], "rust-filesystem-link-boundary");
                return;
            }
            if (Ancestor(call.Node, "try_expression") < 0 || CallDefinition(call) is not {} helper || helper.Document != this) continue;
            var create = CallsIn(helper.Node).FirstOrDefault(c => CallPath(c) == "std::fs::create_dir" &&
                ParameterOrigin(c.Arg(0), helper.Node, 0) is >= 0 and var p &&
                Children(Field(helper.Node, "parameters")).FirstOrDefault(-1) == p);
            if (create.Arguments == null) continue;
            int body = Field(helper.Node, "body");
            int alreadyExists = Within(body, "scoped_identifier").FirstOrDefault(n =>
                Canonical(n, Text(n)) == "std::io::ErrorKind::AlreadyExists", -1);
            int metadata = Within(body, "call_expression").Select(Site).Where(c => CallPath(c) == "std::fs::metadata" &&
                SameBinding(c.Arg(0), create.Arg(0))).Select(c => c.Node).FirstOrDefault(-1);
            if (alreadyExists < 0 || metadata < 0) continue;
            Marker(create.Node, "rust-directory-symlink-permissions-review", Archive,
                Operands(("directory_creator", create.Node), ("permission_effect", effect.Node), ("directory_helper_call", call.Node),
                    ("existing_directory_check", metadata), ("already_exists_branch", alreadyExists), ("definition", helper.Node)),
                ["CWE-59"], "rust-filesystem-link-boundary");
            return;
        }
    }

    private void CollectArchiveLinkWrite(Call effect, int function)
    {
        if (!observations.TryGetValue(("rust-archive-entry-write-review", effect.Node), out var archive) ||
            !archive.Operands.TryGetValue("destination", out int destination))
        {
            if (effect.Arguments.Length > 1) CollectArchiveLinkHelper(effect, function);
            return;
        }
        var path = Site(ValueOrigin(destination));
        if (path.Method != "join" || !PathType(Type(path.Receiver))) return;
        var link = CallsIn(function).FirstOrDefault(call => call.Node < effect.Node &&
            CallPath(call) is "std::os::unix::fs::symlink" or "std::os::windows::fs::symlink_dir" &&
            Site(ValueOrigin(call.Arg(1))) is { Method: "join", Receiver: >= 0 } linkPath &&
            SameValue(linkPath.Receiver, path.Receiver) && ArchiveName(linkPath.Arg(0), 0) >= 0);
        if (link.Arguments == null) return;
        Marker(effect.Node, "rust-archive-parent-symlink-write-review", Archive,
            Operands(("symlink_effect", link.Node), ("archive_write", effect.Node), ("destination", destination),
                ("archive_root", path.Receiver), ("definition", function)), ["CWE-59"], "rust-filesystem-link-boundary");
    }

    private void CollectArchiveLinkHelper(Call effect, int function)
    {
        int output = effect.Arg(0), entry = effect.Arg(1);
        if (!PathType(Type(output)) || Type(entry) != "tar::Entry" ||
            Site(ValueOrigin(output)) is not { Method: "join", Receiver: >= 0 } path ||
            Site(PeelValueWrappers(path.Arg(0))) is not { Method: "path" } name ||
            !SameBinding(name.Receiver, entry)) return;
        int arm = Ancestor(effect.Node, "match_arm"), dispatch = Ancestor(arm, "match_expression");
        if (dispatch < 0 || Canonical(arm, Text(Field(arm, "pattern"))) != "tar::EntryType::Regular") return;
        var link = CallsIn(function).FirstOrDefault(c => Inside(c.Node, dispatch) &&
            Canonical(arm, Text(Field(Ancestor(c.Node, "match_arm"), "pattern"))) == "tar::EntryType::Symlink" &&
            CallPath(c) == "std::os::unix::fs::symlink" && SameValue(c.Arg(1), output) &&
            Site(PeelValueWrappers(c.Arg(0))) is { Method: "link_name" } target && SameBinding(target.Receiver, entry));
        if (link.Arguments == null || CallDefinition(effect) is not {} helper) return;
        var doc = helper.Document;
        int parameter = doc.Children(doc.Field(helper.Node, "parameters")).FirstOrDefault(-1);
        if (parameter < 0) return;
        var writer = doc.CallsIn(helper.Node).FirstOrDefault(c => doc.ArchiveWriteOpen(c, helper.Node, parameter));
        if (writer.Arguments == null) return;
        AddEvidence(effect.Node, "rust-archive-parent-symlink-write-review", "sensitive_operation", Archive,
            Operands(("archive_write", effect.Node), ("symlink_effect", link.Node), ("archive_entry_name", name.Node),
                ("destination", output), ("archive_root", path.Receiver), ("definition", function)), ["CWE-59"],
            ["review-admission-marker", "rust-filesystem-link-boundary"], "medium", "mehscan bounded Rust review 1", 1, null,
            new() { ["writer_definition"] = doc.Match(helper.Node), ["writer_open"] = doc.Match(writer.Node) });
    }

    private bool ArchiveWriteOpen(Call call, int function, int parameter)
    {
        if (call.Method != "open" || ParameterOrigin(call.Arg(0), function, 0) != parameter) return false;
        var flags = new Dictionary<string, bool?>(StringComparer.Ordinal);
        return OpenFlags(call.Receiver, flags, 0) && (flags.GetValueOrDefault("write") == true || flags.GetValueOrDefault("append") == true);
    }
}
