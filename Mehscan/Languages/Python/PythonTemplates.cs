using System.Collections.Concurrent;
using System.Text;

namespace Mehscan;

internal sealed record PythonTemplateBinding(string Variable, string Context, Location Site);

internal sealed class PythonTemplates(List<SourceFile> files)
{
    private readonly Lazy<Dictionary<string, SourceFile?>> index = new(() => Index(files));
    private readonly ConcurrentDictionary<string, PythonTemplateBinding[]> parsed = new(StringComparer.Ordinal);

    internal PythonTemplateBinding[] Bindings(string name) =>
        index.Value.GetValueOrDefault(name) is {} file ? parsed.GetOrAdd(file.Relative, _ => Parse(file)) : [];

    private static Dictionary<string, SourceFile?> Index(List<SourceFile> files)
    {
        Dictionary<string, SourceFile?> result = new(StringComparer.Ordinal);
        foreach (var file in files)
        {
            if (Path.GetExtension(file.Relative) is not (".html" or ".htm" or ".jinja" or ".jinja2" or ".j2")) continue;
            const string folder = "templates/";
            int separator = file.Relative.IndexOf("/" + folder, StringComparison.Ordinal);
            string? name = separator >= 0 ? file.Relative[(separator + folder.Length + 1)..] :
                file.Relative.StartsWith(folder, StringComparison.Ordinal) ? file.Relative[folder.Length..] : null;
            if (name != null && !result.TryAdd(name, file)) result[name] = null;
        }
        return result;
    }

    private static PythonTemplateBinding[] Parse(SourceFile file)
    {
        try
        {
            if (new FileInfo(file.FullPath).Length > 256 * 1024) return [];
            var source = new SourceText(file);
            string text = Encoding.UTF8.GetString(source.Bytes);
            List<PythonTemplateBinding> result = [];
            Stack<bool> escapes = new();
            bool autoescape = true, script = false;
            for (int offset = 0; offset < text.Length;)
            {
                var remaining = text.AsSpan(offset);
                if (remaining.StartsWith("<!--", StringComparison.Ordinal))
                {
                    offset = EndAfter(text, offset + 4, "-->");
                    continue;
                }
                if (remaining.StartsWith("{#", StringComparison.Ordinal))
                {
                    offset = EndAfter(text, offset + 2, "#}");
                    continue;
                }
                if (remaining.Length > 7 && remaining.StartsWith("<script", StringComparison.OrdinalIgnoreCase) &&
                    (char.IsWhiteSpace(remaining[7]) || remaining[7] == '>'))
                {
                    int close = remaining.IndexOf('>');
                    if (close < 0) break;
                    var tag = remaining[7..close].Trim();
                    script = tag.IsEmpty || tag.Equals("type=\"text/javascript\"", StringComparison.OrdinalIgnoreCase) ||
                        tag.Equals("type='text/javascript'", StringComparison.OrdinalIgnoreCase);
                    offset += close + 1;
                    continue;
                }
                if (remaining.StartsWith("</script", StringComparison.OrdinalIgnoreCase))
                {
                    script = false;
                    offset = EndAfter(text, offset + 8, ">");
                    continue;
                }
                if (remaining.StartsWith("{%", StringComparison.Ordinal))
                {
                    int end = EndAfter(text, offset + 2, "%}");
                    if (end == text.Length && !text.EndsWith("%}", StringComparison.Ordinal)) break;
                    string[] tokens = text[(offset + 2)..(end - 2)].Trim('-').Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                    if (tokens is ["autoescape", "off" or "false" or "on" or "true"])
                    {
                        escapes.Push(autoescape);
                        autoescape = tokens[1] is "on" or "true";
                    }
                    else if (tokens is ["endautoescape"] && escapes.TryPop(out bool previous)) autoescape = previous;
                    else if (tokens is ["raw" or "verbatim" or "comment"])
                    {
                        offset = SkipLiteralBlock(text, end, "end" + tokens[0]);
                        continue;
                    }
                    offset = end;
                    continue;
                }
                if (!remaining.StartsWith("{{", StringComparison.Ordinal))
                {
                    offset++;
                    continue;
                }
                int boundary = EndAfter(text, offset + 2, "}}");
                if (boundary == text.Length && !text.EndsWith("}}", StringComparison.Ordinal)) break;
                if (boundary - offset <= 256)
                {
                    string[] expression = text[(offset + 2)..(boundary - 2)].Trim().Trim('-').Split('|', StringSplitOptions.TrimEntries);
                    string variable = expression[0].Split('.', 2)[0];
                    string? context = expression.Length > 1 && expression[^1] == "safe" ? "explicit safe filter" :
                        expression.Length == 1 && !autoescape ? "autoescape disabled" :
                        script && !expression.Skip(1).Any(filter => filter is "escapejs" or "tojson") ? "inline script interpolation" : null;
                    if (context != null && variable.Length > 0 && (char.IsAsciiLetter(variable[0]) || variable[0] == '_') &&
                        variable.All(c => char.IsAsciiLetterOrDigit(c) || c == '_'))
                    {
                        int start = Encoding.UTF8.GetByteCount(text.AsSpan(0, offset));
                        int end = start + Encoding.UTF8.GetByteCount(text.AsSpan(offset, boundary - offset));
                        result.Add(new(variable, context, source.Locate(start, end)));
                        if (result.Count == 64) break;
                    }
                }
                offset = boundary;
            }
            return [.. result];
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    private static int EndAfter(string text, int start, string value)
    {
        int end = text.IndexOf(value, start, StringComparison.Ordinal);
        return end < 0 ? text.Length : end + value.Length;
    }

    private static int SkipLiteralBlock(string text, int start, string terminator)
    {
        while (start < text.Length)
        {
            int tag = text.IndexOf("{%", start, StringComparison.Ordinal);
            if (tag < 0) break;
            int end = text.IndexOf("%}", tag + 2, StringComparison.Ordinal);
            if (end < 0) break;
            if (text.AsSpan(tag + 2, end - tag - 2).Trim().Trim('-').Trim().SequenceEqual(terminator.AsSpan())) return end + 2;
            start = end + 2;
        }
        return text.Length;
    }
}

internal sealed partial class PythonDocument
{
    internal const string TemplateContextResearch = "python-template-context";
    private static readonly RuleDefinition DjangoTemplate = new("python-django-template-unsafe-output", "sink", "html_output", "medium", 1,
        ["CWE-79"], ["html", TemplateContextResearch, "django"], []);
    private static readonly RuleDefinition FlaskTemplate = DjangoTemplate with { Id = "python-flask-template-unsafe-output", Tags = ["html", TemplateContextResearch, "flask"] };

    private void AddTemplateOutput(int call, ResolvedSymbol symbol, PythonTemplates templates, List<PythonEvidence> evidence,
        Dictionary<int, PythonEvidence> ingress, List<DirectPath> paths)
    {
        bool flask = symbol.Canonical is "flask.render_template" or "flask.templating.render_template";
        if (!flask && symbol.Canonical is not ("django.shortcuts.render" or "django.template.response.TemplateResponse")) return;
        var args = Args(call);
        int template = flask ? args.Operand(0, "template_name_or_list") : args.Operand(1,
            symbol.Canonical == "django.shortcuts.render" ? "template_name" : "template");
        string? name = String(StableValue(template));
        if (name is not { Length: > 0 and <= 1024 } || name.StartsWith('/') || name.Contains('\0') || !Valid(call)) return;
        var bindings = templates.Bindings(name);
        if (bindings.Length == 0) return;
        if (flask && args.OpaqueKeywords) return;
        var context = flask ? null : DictionaryItems(args.Operand(2, "context"));
        if (!flask && context == null) return;
        var definition = flask ? FlaskTemplate : DjangoTemplate;
        foreach (var group in bindings.GroupBy(binding => binding.Variable, StringComparer.Ordinal))
        {
            int value = flask ? args.Keyword(group.Key) : context!.GetValueOrDefault(group.Key, -1);
            if (value < 0) continue;
            OperandFact[] facts = [.. group.Take(4).Select(binding => new OperandFact("html_template_binding", "semantic_definition",
                binding.Site, binding.Context, ["effective_template_loader", "application_context"]))];
            var operands = new Dictionary<string, int> { ["template"] = template, ["content"] = value };
            var item = Observe(definition, call, Locate(value), operands, definition.Tags, facts, symbol);
            evidence.Add(item);
            AddForwardedSink(call, item, operands, followComposition: true);
            if (ingress.Count != 0) LinkDirectInputs(item, operands, ingress, paths, composition: true);
        }
    }
}
