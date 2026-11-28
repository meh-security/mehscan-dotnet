namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private void CollectFileOperations()
    {
        foreach (int call in calls)
        {
            string observed = Member(Callee(call));
            string head = observed.Split('.')[0];
            if (Lookup(head, call) is not { Target: not null } binding ||
                writes.TryGetValue(head, out var sites) && sites.Any(n => binding.Declaration < n && n < call && Lookup(head, n) == binding)) continue;
            string? name = Resolve(observed, call).Name;
            if (name == null) continue;
            int split = name.LastIndexOf('.');
            if (split < 0 || name[..split] is not ("fs" or "fs.promises" or "fs/promises")) continue;
            string api = name[(split + 1)..];
            bool read = api is "readFile" or "readFileSync" or "createReadStream";
            bool open = api is "open" or "openSync";
            if (!read && !open && api is not ("writeFile" or "writeFileSync" or "appendFile" or "appendFileSync" or "createWriteStream")) continue;
            var args = Children(Field(call, "arguments")).ToArray();
            if (args.Length == 0 || !ValidSite(call)) continue;
            int mode = -1;
            bool? write = !read;
            if (open)
            {
                mode = args.Length > 1 ? args[1] : -1;
                write = WriteMode(mode);
            }
            else
            {
                int optionsIndex = read || api == "createWriteStream" ? 1 : 2;
                if (args.Length > optionsIndex)
                {
                    int options = args[optionsIndex];
                    string key = api is "createReadStream" or "createWriteStream" ? "flags" : "flag";
                    if (Kind(options) == "object")
                    {
                        foreach (int entry in Children(options))
                        {
                            if (Kind(entry) != "pair") { mode = options; break; }
                            if (Text(Field(entry, "key")).Trim('"', '\'') == key) mode = Field(entry, "value");
                        }
                    }
                    else if (Literal(options).Value is not StringLiteral && Kind(options) is not ("arrow_function" or "function_expression")) mode = options;
                    if (mode >= 0 && read) write = WriteMode(mode);
                }
            }
            string label = write switch { true => "write", false => "read", null => "unresolved" };
            string family = write == true ? "filesystem-write" : "filesystem-read";
            Dictionary<string, int> operands = new() { ["path"] = args[0] };
            if (mode >= 0) operands["mode"] = mode;
            Procedural(call, family, "sink", write == true ? "filesystem_write" : "filesystem_read", operands, ["CWE-22"],
                ["filesystem", "path", "sdk-owned-open", "filesystem-mode:" + label], "high", "mehscan filesystem-api-modes 1");
            var keySite = (Label + "-" + family, call);
            var e = observations[keySite];
            OperandFact fact = new("filesystem_mode", "local_operand_origin", e.Location, mode < 0 ? "default:" + label : label + ":" + Text(mode),
                write == null ? ["effective_mode_and_successful_open"] : []);
            observations[keySite] = e with { Provenance = e.Provenance with { RuleVersion = 3 }, Context = e.Context with
                { Literals = operands.ToDictionary(p => p.Key, p => Literal(p.Value)), OperandFacts = [fact] } };
        }
    }

    private bool? WriteMode(int n)
    {
        if (Literal(n).Value is not StringLiteral { Value: { Length: > 0 } value } ||
            value[0] is not ('r' or 'w' or 'a' or 'x' or 'c') || value.Any(c => !"rwaxc+bte".Contains(c))) return null;
        return value[0] != 'r' || value.Contains('+');
    }
}
