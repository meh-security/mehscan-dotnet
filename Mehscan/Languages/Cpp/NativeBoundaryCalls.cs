namespace Mehscan;

internal sealed partial class NativeDocument
{
    private void CollectCallRelationships()
    {
        bool xml = HasText("XML_PARSE_"u8), archive = HasText("archive_write"u8) || HasText("archive_read_extract"u8);
        bool metadata = HasText("access"u8) || HasText("stat"u8), heap = HasText("free"u8);
        bool curl = Evidence.Any(e => e.RuleId.EndsWith("-libcurl-request-dispatch", StringComparison.Ordinal));
        bool sql = Evidence.Any(e => e.Capability == "database_query");
        bool region = HasText("freerdp_image_copy_no_overlap"u8);
        bool remaining = MightCopy() || HasText("CopyFrom"u8) || HasText("ReadBuffer"u8) || HasText("AddNameToString"u8);
        bool signed = MightCopy() || HasText("malloc"u8) || HasText("calloc"u8) || HasText("realloc"u8) || HasText("memset"u8) || HasText("bcopy"u8);
        bool filesystem = HasText("open"u8);
        bool serialized = MightCopy() && HasText("sizeof"u8);
        bool domain = remaining && HasText("?"u8);
        bool architecture = HasText("size_t"u8) && HasText("#define"u8) && HasText("alloc"u8) && HasText("&"u8);
        bool multiply = HasText("*="u8) && HasText("uint32_t"u8);
        if (!(xml || archive || metadata || heap || curl || sql || region || remaining || signed || filesystem || serialized || multiply || architecture)) return;

        foreach (var (scope, sites) in Scopes())
        {
            if (xml) CollectXml(sites);
            if (archive) CollectArchive(sites);
            if (metadata) CollectPathChecks(sites);
            if (heap) CollectHeapLifetime(sites);
            if (curl) ConnectCurlDispatch(sites);
            if (sql) CloseSqlLiterals(sites);
            if (region) CollectDestinationRegions(scope, sites);
            if (remaining) CollectRemainingInput(scope, sites);
            if (domain) CollectDomainLimits(scope, sites);
            if (signed) CollectSignedSizes(scope, sites);
            if (filesystem) CollectFilesystemOpens(sites);
            if (serialized) CollectSerializedExtents(scope, sites);
            if (multiply) CollectFixedWidthMultiplication(scope, sites);
            if (architecture) CollectArchitectureExtents(sites);
        }
    }

    private void CollectFilesystemOpens(FunctionSites sites)
    {
        string label = tree.Language == AstGrep.Language.C ? "c-" : "cpp-";
        foreach (var call in sites.Calls)
        {
            if (tree.Language == AstGrep.Language.Cpp && call.Name.EndsWith("open", StringComparison.Ordinal) && CollectCppStreamOpen(call)) continue;
            string name = UnqualifiedCallName(call);
            if (name is not ("fopen" or "freopen" or "open" or "openat") ||
                call.Args.Length < (name is "openat" or "freopen" ? 3 : 2) ||
                !CStreamApi(call, name, inStd: name is "fopen" or "freopen")) continue;
            int slot = name == "openat" ? 1 : 0;
            int mode = call.Arg(slot + 1), effective = ResolveOptions(sites, mode);
            bool? write;
            if (name is "open" or "openat")
                write = PositiveFlag(effective, "O_WRONLY"u8) || PositiveFlag(effective, "O_RDWR"u8) ||
                    PositiveFlag(effective, "O_CREAT"u8) || PositiveFlag(effective, "O_TRUNC"u8) || PositiveFlag(effective, "O_APPEND"u8)
                    ? true : PositiveFlag(effective, "O_RDONLY"u8) ? false : null;
            else write = StdioWriteMode(effective);

            string rule = label + (write == true ? "filesystem-write" : "filesystem-read");
            if (AtSite(call.Node, rule) is >= 0 and var existing)
            {
                Evidence[existing].Captures.TryAdd("mode", Match(mode));
                Evidence[existing].Literals.TryAdd("mode", Literals.Evaluate(effective));
                continue;
            }
            string[] tags = write == null ? ["filesystem", "path", "native", "filesystem-mode:unresolved"] : ["filesystem", "path", "native"];
            Observe(call.Node, rule, "sink", write == true ? "filesystem_write" : "filesystem_read", TraversalCwe,
                tags, "tree-sitter native filesystem open modes", [("path", call.Arg(slot)), ("mode", mode)],
                confidence: write == null ? "medium" : "high");
        }
    }

    private bool? StdioWriteMode(int operand) =>
        Literals.Evaluate(operand).Value is StringLiteral { Value: { Length: > 0 } text } && text[0] is 'r' or 'w' or 'a'
            ? text[0] != 'r' || text.Contains('+') : null;

    private static string UnqualifiedCallName(Call call)
    {
        int split = call.Name.LastIndexOf("::", StringComparison.Ordinal);
        return split < 0 ? call.Name : call.Name[(split + 2)..];
    }

    private bool CStreamApi(Call call, string name, bool inStd) => GlobalApi(call) == name ||
        inStd && tree.Language == AstGrep.Language.Cpp && Names.StandardApi(call.Callee, name);

    private const string XmlEngine = "tree-sitter c-family libxml2 parser-options relationship";
    private static readonly string[] XmlCwe = ["CWE-611"];

    private void CollectXml(FunctionSites sites)
    {
        foreach (var call in sites.Calls)
        {
            int slot = call.Name.TrimStart(':') switch
            {
                "xmlReadMemory" or "xmlReaderForMemory" or "xmlCtxtReadFd" or "xmlCtxtReadDoc" => 4,
                "xmlReadFile" or "xmlReaderForFile" => 2,
                "xmlReadFd" or "xmlReaderForFd" or "xmlReadDoc" or "xmlReaderForDoc" or "xmlCtxtReadFile" => 3,
                "xmlCtxtReadMemory" or "xmlReaderForIO" => 5,
                _ => -1
            };
            if (slot < 0 || call.Args.Length != slot + 1 || GlobalApi(call).Length == 0 || !Applicable(call.Node)) continue;
            int options = ResolveOptions(sites, call.Arg(slot));
            if (!Applicable(options) || !Covers(options, call.Node) ||
                !(Flag(options, "XML_PARSE_NOENT"u8) || Flag(options, "XML_PARSE_DTDLOAD"u8) ||
                  Flag(options, "XML_PARSE_DTDATTR"u8) || Flag(options, "XML_PARSE_DTDVALID"u8))) continue;

            const string capability = "xml_parsing";
            var configured = Observe(options, "native-libxml2-external-entity-enablement", "security_configuration", capability, XmlCwe,
                ["native", "libxml2", "external-entity-enablement"], XmlEngine,
                [("parser_api", call.Callee), ("entity_enabling_flags", options), ("options", options)]);
            var parse = Observe(call.Node, "native-libxml2-xml-parse", "sink", capability, XmlCwe,
                ["native", "libxml2", "xml-parse"], XmlEngine, [("parse_call", call.Node), ("parser_api", call.Callee)], [configured.Id]);
            var control = PositiveFlag(options, "XML_PARSE_NO_XXE"u8) ?
                Observe(options, "native-libxml2-no-xxe-control", "guard", capability, XmlCwe,
                    ["native", "libxml2", "external-entity-disabled"], XmlEngine, [("control", options)], [parse.Id]) : null;
            var network = Flag(options, "XML_PARSE_NONET"u8) ?
                Observe(options, "native-libxml2-network-only-control", "security_configuration", capability, XmlCwe,
                    ["native", "libxml2", "network-only-not-xxe-proof"], XmlEngine, [("partial_control", options)], [parse.Id]) : null;
            Relationship(configured, parse, XmlCwe, "mehscan c-family libxml2 parser-options relationship 1",
                "external_entity_loading_enabled_without_exact_no_xxe_control", control,
                network == null ? null : [Step("ineffective_protection", network)]);
        }
    }

    private const string MetadataEngine = "tree-sitter c-family same-path check-use relationship";
    private static readonly string[] RaceCwe = ["CWE-367"];
    private static readonly string[] LinkCwe = ["CWE-59"];

    private void CollectPathChecks(FunctionSites sites)
    {
        for (int i = 0; i < sites.Calls.Count; i++)
        {
            var check = sites.Calls[i];
            if (check.Name.TrimStart(':') is not ("access" or "stat" or "lstat") || check.Args.Length != 2 ||
                Kind(check.Arg(0)) != "identifier" || GlobalApi(check).Length == 0 || !Applicable(check.Node)) continue;
            for (int j = i + 1; j < sites.Calls.Count; j++)
            {
                var operation = sites.Calls[j];
                if (operation.Name.TrimStart(':') is not ("open" or "fopen" or "unlink" or "remove" or "chmod" or "chown") ||
                    !SameLocal(check.Arg(0), operation.Arg(0)) || GlobalApi(operation).Length == 0 ||
                    Inside(operation.Node, check.Node) || !Applicable(operation.Node)) continue;
                if (Available(check.Node).State == Available(operation.Node).State && Covers(check.Node, operation.Node) &&
                    Unchanged(sites, operation.Arg(0), check.Node, operation.Node))
                    EmitPathCheck(check, operation);
                break;
            }
        }
    }

    private void EmitPathCheck(Call check, Call operation)
    {
        var metadata = Observe(check.Node, "native-same-path-metadata-check", "source", "filesystem_read", RaceCwe,
            ["native", "filesystem", "metadata-precheck"], MetadataEngine, [("checked_path", check.Arg(0)), ("check", check.Node)]);
        string capability = FileOperationCapability(operation);
        var use = Observe(operation.Node, "native-same-path-filesystem-use", "sink", capability, RaceCwe,
            ["native", "filesystem", "post-check-use"], MetadataEngine, [("used_path", operation.Arg(0)), ("operation", operation.Node)], [metadata.Id]);

        bool open = operation.Name.TrimStart(':') == "open";
        int flags = operation.Arg(1);
        CallEvidence? atomic = null;
        if (open && PositiveFlag(flags, "O_CREAT"u8) && PositiveFlag(flags, "O_EXCL"u8) && ChecksForAbsence(check, operation.Node))
            atomic = Observe(operation.Node, "native-atomic-exclusive-create", "guard", "filesystem_write", RaceCwe,
                ["native", "filesystem", "atomic-exclusive-create"], MetadataEngine, [("atomic_operation", operation.Node)], [use.Id]);
        Relationship(metadata, use, RaceCwe, "mehscan c-family same-path check-use relationship 1",
            "same_path_metadata_check_and_filesystem_use_are_not_atomic", atomic, keySuffix: "\0CWE-367");

        if (!open || check.Name.TrimStart(':') != "lstat") return;
        var nofollow = PositiveFlag(flags, "O_NOFOLLOW"u8) ? Observe(operation.Node, "native-open-nofollow-control", "guard", capability, LinkCwe,
            ["native", "filesystem", "open-nofollow-final-component"], MetadataEngine, [("open_flags", flags)], [use.Id]) : null;
        Relationship(metadata, use, LinkCwe, "mehscan c-family same-path check-use relationship 1",
            "lstat_then_open_final_component_symlink_restriction_unproven", nofollow, keySuffix: "\0CWE-59");
    }

    private bool ChecksForAbsence(Call check, int operation)
    {
        if (check.Name.TrimStart(':') != "access" || !(Is(check.Arg(1), "F_OK"u8) || Is(check.Arg(1), "0"u8))) return false;
        int branch = Ancestor(check.Node, "if_statement");
        if (branch < 0 || !Inside(operation, Field(branch, "consequence"))) return false;
        int condition = Unwrap(Field(branch, "condition"));
        return Kind(condition) == "binary_expression" && Unwrap(Field(condition, "left")) == check.Node &&
            ((Is(Field(condition, "operator"), "!="u8) && Is(Unwrap(Field(condition, "right")), "0"u8)) ||
             (Is(Field(condition, "operator"), "=="u8) && Is(Unwrap(Field(condition, "right")), "-1"u8)));
    }

    private string FileOperationCapability(Call call)
    {
        int mode = call.Arg(1);
        bool write = call.Name.TrimStart(':') switch
        {
            "open" => Flag(mode, "O_WRONLY"u8) || Flag(mode, "O_RDWR"u8) || Flag(mode, "O_CREAT"u8) ||
                Flag(mode, "O_TRUNC"u8) || Flag(mode, "O_APPEND"u8),
            "fopen" => Literals.Evaluate(mode).Value is StringLiteral { Value: var text } && text.AsSpan().IndexOfAny('w', 'a', '+') >= 0,
            "unlink" or "remove" or "chmod" or "chown" => true,
            _ => false
        };
        return write ? "filesystem_write" : "filesystem_read";
    }
}
