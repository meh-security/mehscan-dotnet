namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string FilesEngine = "mehscan java-filesystem-archive-policy 1";
    private const string NioFiles = "java.nio.file.Files";
    private const string NioPath = "java.nio.file.Path";
    private static readonly string[] FileReads = ["readString", "readAllBytes", "readAllLines", "lines", "newInputStream", "newBufferedReader", "list", "walk", "find", "newDirectoryStream"];
    private static readonly string[] FileWrites = ["write", "writeString", "newOutputStream", "newBufferedWriter", "delete", "deleteIfExists", "createFile", "createDirectory", "createDirectories",
        "setAttribute", "setLastModifiedTime", "setOwner", "setPosixFilePermissions"];
    private static readonly (string Type, string Rule, string Capability)[] Streams =
    [
        ("java.io.FileInputStream", "file-stream-read", "filesystem_read"),
        ("java.io.FileReader", "file-reader-read", "filesystem_read"),
        ("java.io.FileOutputStream", "file-stream-write", "filesystem_write"),
        ("java.io.FileWriter", "file-writer-write", "filesystem_write"),
        ("org.springframework.core.io.FileSystemResource", "spring-filesystem-resource", "filesystem_read")
    ];
    private static readonly (string Type, string Family)[] Archives =
    [
        ("java.util.zip.ZipEntry", "zip"), ("java.util.jar.JarEntry", "jar"),
        ("org.apache.commons.compress.archivers.zip.ZipArchiveEntry", "commons-zip"),
        ("org.apache.commons.compress.archivers.tar.TarArchiveEntry", "tar")
    ];

    private void CollectFiles()
    {
        foreach (int n in operations)
        {
            if (!Valid(n)) continue;
            if (Kind(n) == "object_creation_expression")
            {
                FileConstructors(n);
                continue;
            }
            string operation = Operation(n);
            if (FileReads.Contains(operation) || FileWrites.Contains(operation) ||
                operation is "copy" or "move" or "isSymbolicLink")
            {
                if (!StaticCall(n, NioFiles)) continue;
                int[] args = Args(n);
                if (args.Length == 0) continue;
                if (operation is "copy" or "move")
                {
                    if (args.Length < 2) continue;
                    if (FilePath(args[0])) FileOperation(n, args[0], false, operation, "destination", args[1]);
                    if (FilePath(args[1])) FileOperation(n, args[1], true, operation, "content", args[0]);
                    if (args.Skip(2).Any(a => IsConstant(a, "java.nio.file.StandardCopyOption", "REPLACE_EXISTING")))
                        Add(n, "java-filesystem-overwrite-enabled", "security_configuration", "filesystem_write", [], [],
                            ["filesystem", "overwrite", "explicit"], "high", FilesEngine);
                }
                else if (operation == "isSymbolicLink")
                    Add(n, "java-symbolic-link-check-control", "validation", "path_containment_check", new() { ["path"] = args[0] }, ["CWE-22"],
                        ["filesystem", "path", "symbolic-link"], "high", FilesEngine);
                else
                {
                    FileOperation(n, args[0], FileWrites.Contains(operation), operation);
                    if (args.Skip(1).Any(a => IsConstant(a, "java.nio.file.LinkOption", "NOFOLLOW_LINKS")))
                        Add(n, "java-no-follow-links-control", "validation", "path_containment_check", [], ["CWE-22"],
                            ["filesystem", "path", "no-follow-links"], "high", FilesEngine);
                }
                continue;
            }
            FileControl(n, operation);
        }
    }

    private bool IsConstant(int n, string canonical, string member) =>
        Kind(n) == "field_access" && FieldText(n, "field") == member && TypeMatches(FieldText(n, "object"), canonical) ||
        Kind(n) == "identifier" && Lookup(n) == null && Text(n) == member && (staticImports.Contains(canonical + "." + member) || staticImports.Contains(canonical + ".*"));

    private bool FilePath(int n) => Instance(n, NioPath) || SnippetType(n, "Path");

    private void FileOperation(int n, int path, bool write, string method, string? additionalRole = null, int additional = -1)
    {
        string direction = write ? "write" : "read";
        var existing = observations.GetValueOrDefault(("java-filesystem-" + direction, n));
        if (existing != null) return;
        var operands = new Dictionary<string, int> { ["path"] = path };
        if (additionalRole != null) operands[additionalRole] = additional;
        Add(n, "java-filesystem-" + direction, "sink", "filesystem_" + direction, operands, ["CWE-22"],
            ["filesystem", "path", "java-nio", method], "high", FilesEngine, Symbol(n, NioFiles));
    }

    private void FileConstructors(int n)
    {
        string type = FieldText(n, "type");
        foreach (var stream in Streams)
        {
            if (!TypeMatches(type, stream.Type, n)) continue;
            int[] args = Args(n);
            if (args.Length > 0)
                Add(n, "java-" + stream.Rule, "sink", stream.Capability, new() { ["path"] = args[0] }, ["CWE-22"],
                    ["filesystem", "path", ShortName(stream.Type)], "high", FilesEngine);
            return;
        }
        if (!TypeMatches(type, "java.io.RandomAccessFile", n) || Args(n) is not [int path, int mode, ..]) return;
        bool write = Literal(mode).Value is not StringLiteral { Value: "r" };
        Add(n, write ? "java-random-access-file-write" : "java-random-access-file-read", "sink", write ? "filesystem_write" : "filesystem_read",
            new() { ["path"] = path, ["mode"] = mode }, ["CWE-22"], ["filesystem", "path", "RandomAccessFile"], "high", FilesEngine);
    }

    private void FileControl(int n, string operation)
    {
        int receiver = Receiver(n);
        if (operation is "normalize" or "toRealPath" or "getCanonicalFile" or "getCanonicalPath")
        {
            bool path = operation is "normalize" or "toRealPath";
            if (!(path ? FilePath(receiver) : Instance(receiver, "java.io.File"))) return;
            Add(n, "java-path-canonicalization", "sanitizer", "path_canonicalization", new() { ["value"] = receiver }, ["CWE-22"],
                ["filesystem", "path", operation == "normalize" ? "lexical-normalization" : "real-path"], "high", FilesEngine);
            if (Args(n).Any(a => IsConstant(a, "java.nio.file.LinkOption", "NOFOLLOW_LINKS")))
                Add(n, "java-no-follow-links-control", "validation", "path_containment_check", [], ["CWE-22"],
                    ["filesystem", "path", "no-follow-links"], "high", FilesEngine);
        }
        else if (operation == "startsWith" && FilePath(receiver) && Args(n) is [int root])
            Add(n, "java-path-containment-check", "validation", "path_containment_check", new() { ["path"] = receiver, ["base"] = root }, ["CWE-22"],
                ["filesystem", "path", "containment", "lexical"], "high", FilesEngine);
        else if (operation == "getName")
        {
            foreach (var (type, family) in Archives)
                if (Instance(receiver, type))
                {
                    Add(n, "java-" + family + "-entry-name", "source", "archive_entry_path", new() { ["path"] = n }, ["CWE-22"],
                        ["archive", family, "entry-path", "attacker-controlled"], "high", FilesEngine);
                    break;
                }
        }
        else if (operation == "transferTo" && Instance(receiver, MultipartType) && Args(n) is [int destination])
        {
            Add(n, "java-spring-multipart-file-storage", "sink", "file_upload", new() { ["content"] = receiver, ["destination"] = destination },
                ["CWE-434"], ["filesystem", "upload", "spring-multipart", "storage"], "high", FilesEngine);
            Add(n, "java-spring-multipart-transfer-to-filesystem", "sink", "filesystem_write", new() { ["content"] = receiver, ["path"] = destination },
                ["CWE-22", "CWE-434"], ["filesystem", "upload", "spring-multipart", "destination"], "high", FilesEngine);
        }
        else if (operation is "getOriginalFilename" or "getInputStream" or "getBytes" && Instance(receiver, MultipartType))
        {
            bool fileName = operation == "getOriginalFilename";
            Add(n, fileName ? "java-uploaded-file-path" : "java-uploaded-file-content", "source", fileName ? "uploaded_file_path" : "uploaded_file_content",
                [], ["CWE-434"], ["http", "upload", fileName ? "filename" : "content", "attacker-controlled", "java", "spring-multipart"],
                "medium", FilesEngine);
        }
    }
}
