namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string UploadEngine = "mehscan java-upload-storage-summary 1";

    private void CollectUploadPolicy()
    {
        foreach (int n in operations)
        {
            if (!Valid(n) || Kind(n) != "method_invocation") continue;
            string method = Operation(n);
            if (method == "cleanPath" && StaticCall(n, "org.springframework.util.StringUtils") && Args(n) is [int filename])
            {
                Upload(n, "spring-uploaded-filename-normalization-control", "validation", "uploaded_filename_validation",
                    new() { ["value"] = filename }, ["upload", "filename", "spring-clean-path"]);
            }
            else if (method == "contains" && Args(n) is [int criterion] && Literal(criterion).Value is StringLiteral { Value: ".." } &&
                NormalizationOrigin(Receiver(n)) >= 0)
            {
                int branch = Ancestor(n, k => k == "if_statement");
                if (branch < 0 || Unwrap(Field(branch, "condition")) != n) continue;
                bool rejects = Exits(Field(branch, "consequence"));
                Upload(branch, rejects ? "uploaded-filename-traversal-rejection-control" : "uploaded-filename-check-without-rejection",
                    rejects ? "validation" : "security_configuration", "uploaded_filename_validation", [],
                    ["upload", "filename", "traversal", rejects ? "rejects" : "log-only-check"]);
            }
            else if (Args(n) is [int member] && Operation(member) is "getOriginalFilename" or "getBytes" && Instance(Receiver(member), MultipartType) &&
                method.StartsWith("set", StringComparison.Ordinal) && Lookup(Receiver(n)) is {} model && RepositorySaveAfter(n, model))
            {
                bool storesName = Operation(member) == "getOriginalFilename";
                Upload(n, storesName ? "uploaded-original-filename-persistence" : "multipart-blob-persistence", "sensitive_operation",
                    storesName ? "uploaded_file_path" : "file_upload", new() { ["value"] = member },
                    storesName ? ["upload", "original-filename", "database-persistence"] : ["upload", "content", "database-blob"]);
                if (!storesName) MultipartChecks(n, Receiver(member));
            }
        }
    }

    private void MultipartChecks(int sink, int file)
    {
        int owner = Method(sink);
        bool type = false, size = false, signature = false;
        foreach (int call in operations)
        {
            if (call >= sink) break;
            if (!Contains(owner, call) || !Valid(call)) continue;
            string method = Operation(call);
            if (method is "getContentType" or "getSize" && SameValue(Receiver(call), file))
            {
                int check = Ancestor(call, kind => kind == "if_statement");
                if (check < 0 || !Contains(Field(check, "condition"), call) || !Exits(Field(check, "consequence")) ||
                    !Contains(tree[check].Parent, sink)) continue;
                type |= method == "getContentType";
                size |= method == "getSize";
            }
            if (method == "read" && StaticCall(call, "javax.imageio.ImageIO") && Args(call) is [int input] &&
                Instance(input, "java.io.ByteArrayInputStream") && Args(input) is [int bytes] && Operation(bytes) == "getBytes" &&
                SameValue(Receiver(bytes), file) && !Guarded(call)) signature = true;
        }
        var checks = new List<string> { "upload", "database-blob", "review-context" };
        AddCheck(type, "content-type");
        AddCheck(size, "size");
        AddCheck(signature, "content-signature");
        Upload(owner, "multipart-blob-validation-context", "security_configuration", "file_upload", [], [.. checks]);

        void AddCheck(bool present, string label)
        {
            checks.Add(label + (present ? "-check-observed" : "-check-not-observed"));
            if (present) Upload(owner, "multipart-" + label + "-validation-control", "validation", "file_upload", [], ["upload", label, "validation"]);
        }
    }

    private int NormalizationOrigin(int n)
    {
        if (Lookup(n) is {} binding && Stable(binding, n)) n = binding.Value;
        return Operation(n) == "cleanPath" && StaticCall(n, "org.springframework.util.StringUtils") ? n : -1;
    }

    private bool RepositorySaveAfter(int input, Binding model)
    {
        int owner = Method(input);
        return owner >= 0 && operations.Any(call => call > input && Contains(owner, call) && Operation(call) == "save" &&
            Lookup(Receiver(call)) is {} repository && project.Find(TypeReference(Text(repository.Type))) is { RepositoryEntity: not null } &&
            Args(call) is [int value] && Lookup(value) == model);
    }

    private void Upload(int n, string rule, string kind, string capability, Dictionary<string, int> captures, string[] tags) =>
        Add(n, "java-" + rule, kind, capability, captures, ["CWE-434"], tags, "high", UploadEngine);
}
