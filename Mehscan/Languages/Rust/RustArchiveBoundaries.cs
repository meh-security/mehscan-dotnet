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
        var permissions = Site(PeelValueWrappers(effect.Arg(1)));
        if (CallPath(permissions) != "std::fs::Permissions::from_mode") return;
        var mode = Site(PeelValueWrappers(permissions.Arg(0)));
        var destination = Site(ValueOrigin(effect.Arg(0)));
        if (mode.Method == "unix_mode" && ZipEntry(mode.Receiver) && destination.Method == "join" &&
            PathType(Type(destination.Receiver)) && Site(PeelValueWrappers(destination.Arg(0))) is { Method: "enclosed_name" } name &&
            SameValue(name.Receiver, mode.Receiver))
        {
            Marker(effect.Node, "rust-zip-stream-metadata-permissions-review", Archive,
                Operands(("permission_effect", effect.Node), ("metadata_mode", mode.Node), ("destination", effect.Arg(0)),
                    ("archive_entry_name", name.Node), ("definition", function)), ["CWE-59"], "zip-stream-metadata-path");
        }

        int directory = CallsIn(function).Where(call => call.Node < effect.Node && Scope(call.Node) == Scope(effect.Node) &&
            CallPath(call) is "std::fs::create_dir" or "std::fs::create_dir_all" && SameValue(call.Arg(0), effect.Arg(0)))
            .Select(call => call.Node).LastOrDefault(-1);
        if (directory < 0) return;
        Marker(effect.Node, "rust-directory-symlink-permissions-review", Archive,
            Operands(("directory_creator", directory), ("permission_effect", effect.Node), ("destination", effect.Arg(0)), ("definition", function)),
            ["CWE-59"], "rust-filesystem-link-boundary");
    }

    private void CollectArchiveLinkWrite(Call effect, int function)
    {
        if (!observations.TryGetValue(("rust-archive-entry-write-review", effect.Node), out var archive) ||
            !archive.Operands.TryGetValue("destination", out int destination)) return;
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
}
