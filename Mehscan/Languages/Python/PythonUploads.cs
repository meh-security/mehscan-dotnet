namespace Mehscan;

internal sealed partial class PythonDocument
{
    private const string UploadField = "python-file-upload-source";
    private const string UploadPath = "python-uploaded-file-path";
    private const string UploadContent = "python-uploaded-file-content";
    private static readonly RuleDefinition SourceFileWrite = new("python-source-file-content-write", "sink", "filesystem_write",
        "medium", 1, ["CWE-94"], ["python", "source-file-content", "review:source-flow-required"], []);

    internal static bool SupportsUpload(string id) => id is UploadField or UploadPath or UploadContent;
    private sealed record UploadValue(string Framework, int Origin, int Field, bool Async);

    private void AddUploadInputs(IReadOnlyDictionary<string, RuleDefinition> definitions, Dictionary<int, PythonEvidence> ingress)
    {
        if (ingress.Count == 0 && parameterTypes.Count == 0) return;
        Dictionary<int, UploadValue> uploads = [];
        foreach (var (node, evidence) in ingress)
        {
            if (evidence.RuleId != "python-http-request-data") continue;
            int collection, field;
            if (Kind(node) == "subscript")
            {
                collection = Field(node, "value");
                field = Field(node, "subscript");
            }
            else if (Kind(node) == "call" && Name(Field(node, "function"), "attribute") == "get")
            {
                collection = Field(Field(node, "function"), "object");
                field = Args(node).Operand(0, null);
            }
            else continue;
            if (field < 0 || Kind(collection) != "attribute") continue;
            string? framework = Name(collection, "attribute") switch
            {
                "FILES" when RequestOwner(Field(collection, "object"), bindingModules) is "django.http.HttpRequest" or
                    "django.http.request.HttpRequest" or "rest_framework.request.Request" => "django",
                "files" when RequestOwner(Field(collection, "object"), bindingModules) == "flask.request" => "flask",
                _ => null
            };
            if (framework != null) uploads.Add(node, new(framework, node, field, false));
        }
        foreach (var (node, upload) in uploads)
            AddInput(UploadField, node, upload);

        foreach (var ((handler, name), annotation) in parameterTypes)
        {
            if (!routedHandlers.TryGetValue(handler, out var registrations) || !registrations.Any(registration => registration.Framework == "fastapi") ||
                Resolve(annotation, bindingModules)?.Canonical is not ("fastapi.UploadFile" or "fastapi.datastructures.UploadFile" or "starlette.datastructures.UploadFile") ||
                !flowParameters.TryGetValue((handler, name), out int declaration)) continue;
            var upload = new UploadValue("asgi", declaration, declaration, true);
            uploads[declaration] = upload;
            AddInput(UploadField, declaration, upload);
        }
        if (uploads.Count == 0) return;

        for (int node = 1; node < tree.Count; node++)
        {
            if (Kind(node) == "attribute" && Name(node, "attribute") is ("name" or "filename") && !MemberWritten(node) && !IsWriteTarget(node))
            {
                if (UploadAt(Field(node, "object")) is {} upload &&
                    Name(node, "attribute") == (upload.Framework == "django" ? "name" : "filename"))
                    AddInput(UploadPath, node, upload);
            }
            else if (Kind(node) == "call")
            {
                int function = Field(node, "function");
                if (Kind(function) == "attribute" && Name(function, "attribute") == "read" && !MemberWritten(function) &&
                    UploadAt(Field(function, "object")) is {} upload && (!upload.Async || Awaited(node)))
                    AddInput(UploadContent, node, upload);
            }
        }

        UploadValue? UploadAt(int expression, int depth = 3)
        {
            if (depth == 0) return null;
            int value = StableValue(expression);
            if (uploads.TryGetValue(value, out var direct)) return direct;
            if (Kind(value) == "identifier")
            {
                string name = Text(value);
                foreach (int scope in LookupScopes(value))
                {
                    if (!names.ContainsKey((scope, name))) continue;
                    return flowParameters.TryGetValue((scope, name), out int parameter) ? uploads.GetValueOrDefault(parameter) : null;
                }
            }
            if (Kind(value) == "attribute" && !MemberWritten(value) && Name(value, "attribute") is "file" or "stream" &&
                UploadAt(Field(value, "object"), depth - 1) is {} owner && owner.Framework != "django")
                return owner with { Async = false };
            return null;
        }

        void AddInput(string id, int node, UploadValue upload)
        {
            if (!Valid(node)) return;
            var definition = definitions[id];
            var capture = new Dictionary<string, int> { ["field"] = upload.Field };
            if (node != upload.Origin) capture["upload"] = upload.Origin;
            ingress[node] = Observe(definition, node, Locate(node), capture, [.. definition.Tags, "framework:" + upload.Framework], null, null);
        }
    }

    private void AddSourceContentWrites(List<PythonEvidence> evidence, Dictionary<int, PythonEvidence> ingress, List<DirectPath> paths)
    {
        if (source.Bytes.AsSpan().IndexOf(".py"u8) < 0) return;
        foreach (int call in calls)
        {
            int function = Field(call, "function");
            if (Kind(function) != "attribute" || MemberWritten(function)) continue;
            string method = Name(function, "attribute");
            if (method is not ("write" or "write_text" or "write_bytes")) continue;
            int receiver = Field(function, "object");
            int path = method == "write" ? OpenedWritePath(receiver, call) : PathObject(receiver)?.Path ?? -1;
            int content = Args(call).Operand(0, method == "write" ? null : "data");
            if (path < 0 || content < 0 || !PythonDestination(path, 5) || String(StableValue(content)) != null || !Valid(call)) continue;
            var operands = new Dictionary<string, int> { ["path"] = path, ["content"] = content };
            var item = Observe(SourceFileWrite, call, Locate(call), operands, SourceFileWrite.Tags, null, null);
            evidence.Add(item);
            if (ingress.Count != 0) LinkDirectInputs(item, operands, ingress, paths, composition: true);
            AddForwardedSink(call, item, operands, followComposition: true);
        }
    }

    private int OpenedWritePath(int receiver, int write)
    {
        int open = StableValue(receiver);
        if (Kind(open) != "call") return -1;
        int function = Field(open, "function");
        var args = Args(open);
        string? binding = Resolve(function, bindingModules)?.Canonical;
        if (binding == "aiofiles.open" && !Awaited(write)) return -1;
        if (binding is "open" or "io.open" or "codecs.open" or "aiofiles.open")
            return TryFileMode(args.Operand(1, "mode"), out _, out bool writes) && writes
                ? args.Operand(0, binding is "codecs.open" or "aiofiles.open" ? "filename" : "file") : -1;
        if (Kind(function) == "attribute" && Name(function, "attribute") == "open" && !MemberWritten(function) &&
            PathObject(Field(function, "object")) is {} path && TryFileMode(args.Operand(0, "mode"), out _, out bool pathWrites) && pathWrites)
            return path.Path;
        return -1;
    }

    private bool PythonDestination(int path, int depth)
    {
        if (depth == 0) return false;
        path = StableValue(path);
        if (String(path) is {} name) return name.EndsWith(".py", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".pyw", StringComparison.OrdinalIgnoreCase);
        if (Kind(path) != "call") return false;
        string? canonical = Resolve(Field(path, "function"), bindingModules)?.Canonical;
        var args = Args(path);
        if (canonical is "os.path.join" or "posixpath.join" or "ntpath.join" or "pathlib.Path" &&
            args.FixedPositionalCount && args.PositionalCount > 0 && !args.OpaqueKeywords)
            return PythonDestination(args.Operand(args.PositionalCount - 1, null), depth - 1);
        return false;
    }
}
