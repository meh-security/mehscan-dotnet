using YamlDotNet.RepresentationModel;

namespace Mehscan;

internal sealed partial class PythonDocument
{
    private static readonly RuleDefinition OpenApiHandler = new("python-connexion-openapi-handler-entrypoint", "entrypoint",
        "http_request_handling", "medium", 1, [], ["connexion", "openapi", "declared-operation"], []);
    private readonly HashSet<int> objectBodyParameters = [];

    internal bool UsesConnexion => names.Values.Any(import => import != null && Head(import.Canonical) == "connexion");

    internal void IndexOpenApi(PythonProject project, SourceFile[] contractFiles)
    {
        foreach (var file in contractFiles)
        {
            foreach (var operation in OpenApiOperations(file))
            {
                if (project.ExportedFunction(this, operation.Handler, 8) is not {} target) continue;
                var route = new PythonHttpRoute(operation.Method, operation.Route, "unknown", []);
                target.Document.RegisterHandler(target.Function, "connexion", operation.Route, operation.Site, [route], [],
                    declaredParameters: operation.Parameters, objectBodies: operation.ObjectBodies);
            }
        }
    }

    private sealed record OpenApiOperation(string Handler, string Method, string Route, Location Site, string[] Parameters, string[] ObjectBodies);

    internal static bool OpenApiFile(SourceFile file)
    {
        string basename = System.IO.Path.GetFileNameWithoutExtension(file.Relative);
        return basename is ("openapi" or "swagger") && System.IO.Path.GetExtension(file.Relative) is (".yml" or ".yaml" or ".json");
    }

    private static List<OpenApiOperation> OpenApiOperations(SourceFile file)
    {
        try
        {
            if (new FileInfo(file.FullPath).Length > 512 * 1024) return [];
            var source = new SourceText(file);
            var yaml = new YamlStream();
            using var reader = new StringReader(System.Text.Encoding.UTF8.GetString(source.Bytes));
            yaml.Load(reader);
            if (yaml.Documents.Count != 1 || yaml.Documents[0].RootNode is not YamlMappingNode root ||
                Scalar(root, "openapi") == null && Scalar(root, "swagger") == null || Child(root, "paths") is not YamlMappingNode paths) return [];
            string prefix = BasePath(root);
            List<OpenApiOperation> result = [];
            foreach (var (route, path) in paths.Children)
            {
                if ((route as YamlScalarNode)?.Value is not { Length: > 0 and <= 1024 } template || !template.StartsWith('/') ||
                    path is not YamlMappingNode operations) continue;
                foreach (var (verb, specification) in operations.Children)
                {
                    if ((verb as YamlScalarNode)?.Value is not {} method || !HttpMethods.Contains(method) ||
                        specification is not YamlMappingNode operation || Scalar(operation, "operationId") is not {} handler ||
                        handler.Length > 256 || !handler.Contains('.') || !handler.Split('.').All(Identifier)) continue;
                    HashSet<string> parameters = new(StringComparer.Ordinal), bodies = new(StringComparer.Ordinal);
                    ReadParameters(Child(operations, "parameters"), parameters, bodies);
                    ReadParameters(Child(operation, "parameters"), parameters, bodies);
                    ReadBody(Child(operation, "requestBody"), parameters, bodies);
                    int line = Math.Max(1, (int)operation.Start.Line);
                    var site = source.Slice(line, Math.Min(line + 20, Math.Max(line, (int)operation.End.Line)), out _).Location;
                    result.Add(new(handler, method.ToUpperInvariant(), PythonProject.Join(prefix, template), site, [.. parameters], [.. bodies]));
                    if (result.Count == 512) return result;
                }
            }
            return result;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or
            ArgumentException or YamlDotNet.Core.YamlException)
        {
            return [];
        }
    }

    private static bool Identifier(string name) => name.Length > 0 && (char.IsAsciiLetter(name[0]) || name[0] == '_') &&
        name.All(c => char.IsAsciiLetterOrDigit(c) || c == '_');

    private static string BasePath(YamlMappingNode root)
    {
        if (Scalar(root, "basePath") is { } swagger && swagger.StartsWith('/')) return swagger;
        return Child(root, "servers") is YamlSequenceNode { Children.Count: 1 } servers &&
            Scalar(servers.Children[0], "url") is { } server && server.StartsWith('/') && !server.StartsWith("//", StringComparison.Ordinal) ? server : "";
    }

    private static void ReadParameters(YamlNode? declaration, HashSet<string> parameters, HashSet<string> bodies)
    {
        if (declaration is not YamlSequenceNode sequence) return;
        foreach (var parameter in sequence.Children.Take(64))
        {
            if (Scalar(parameter, "name") is not {} name || !Identifier(name)) continue;
            if (Scalar(parameter, "in") is "path" or "query" or "header" or "cookie" or "body") parameters.Add(name);
            if (Scalar(parameter, "in") == "body" && Scalar(Child(parameter, "schema"), "type") is null or "object") bodies.Add(name);
        }
    }

    private static void ReadBody(YamlNode? declaration, HashSet<string> parameters, HashSet<string> bodies)
    {
        var schema = Child(Child(Child(declaration, "content"), "application/json"), "schema");
        if (schema is not YamlMappingNode || Child(schema, "$ref") != null) return;
        string name = Scalar(declaration, "x-body-name") ?? Scalar(schema, "x-body-name") ?? "body";
        if (!Identifier(name)) return;
        parameters.Add(name);
        if (Scalar(schema, "type") is null or "object") bodies.Add(name);
    }

    private static YamlNode? Child(YamlNode? node, string key) =>
        node is YamlMappingNode mapping && mapping.Children.TryGetValue(new YamlScalarNode(key), out var value) ? value : null;

    private static string? Scalar(YamlNode? node, string key) => (Child(node, key) as YamlScalarNode)?.Value;
}
