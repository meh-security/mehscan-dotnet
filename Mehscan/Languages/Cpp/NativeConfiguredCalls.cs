namespace Mehscan;

internal sealed partial class NativeDocument
{
    private void CloseSqlLiterals(FunctionSites sites)
    {
        foreach (var call in sites.Calls)
        {
            if (call.Name.TrimStart(':') is not ("sqlite3_exec" or "sqlite3_prepare" or "sqlite3_prepare_v2" or "sqlite3_prepare_v3" or
                "sqlite3_prepare16" or "sqlite3_prepare16_v2" or "sqlite3_prepare16_v3" or "PQexec" or "PQexecParams" or
                "PQprepare" or "mysql_query" or "mysql_real_query" or "mysql_stmt_prepare")) continue;
            string api = call.Name.TrimStart(':');
            int node = call.Arg(api == "PQprepare" ? 2 : 1);
            if (Kind(node) != "identifier" || !Applicable(call.Node) || LocalInitializer(sites, node) is not (>= 0 and var binding)) continue;
            int value = Field(binding, "value");
            if (Literals.Evaluate(value).Value is not StringLiteral literal) continue;
            int declaration = Parent(binding);
            int type = Field(declaration, "type"), declarator = Field(binding, "declarator");
            if (!(Is(type, "char"u8) && Kind(declarator) == "pointer_declarator" ||
                  Is(type, "auto"u8) && Kind(declarator) == "identifier") ||
                Flag(declaration, "static"u8) || Flag(declaration, "extern"u8) || Flag(declaration, "thread_local"u8) ||
                Available(binding).State != "always" || Available(node).State != "always") continue;

            bool used = false;
            for (int n = tree[binding].Next; n < node; n++)
                if (SameLocal(n, node)) { used = true; break; }
            if (used) continue;
            string label = tree.Language == AstGrep.Language.C ? "c-" : "cpp-";
            string rule = label + (api.StartsWith("sqlite3_", StringComparison.Ordinal) ? "sqlite-query" : "client-database-query");
            if (AtSite(call.Node, rule) is not (>= 0 and var index)) continue;
            var item = Evidence[index];
            item.Literals["query"] = new("known", literal, References: [Text(node)]);
            item.Captures["query_origin"] = Match(value);
            Evidence[index] = item with { Tags = [..item.Tags, "query-closure:native-local-literal"] };
        }
    }

    private int AtSite(int node, string rule)
    {
        var span = tree[node];
        return evidenceIndices.GetValueOrDefault(EvidenceId.For(file.Relative, rule, span.Start, span.End), -1);
    }

    private void ConnectCurlDispatch(FunctionSites sites)
    {
        string prefix = tree.Language == AstGrep.Language.C ? "c-" : "cpp-";
        string dispatch = prefix + "libcurl-request-dispatch", configure = prefix + "libcurl-outbound-request";
        foreach (var call in sites.Calls)
        {
            if (call.Name.TrimStart(':') is not ("curl_easy_perform" or "curl_multi_perform" or "curl_multi_socket_action" or "curl_multi_socket_all") ||
                AtSite(call.Node, dispatch) is not (>= 0 and var index) || !Applicable(call.Node)) continue;
            var template = Evidence[index];
            if (call.Name.TrimStart(':') == "curl_easy_perform")
            {
                Evidence[index] = CurlEndpoint(sites, call, call.Arg(0), configure, template, false);
                continue;
            }

            List<int> handles = [];
            foreach (var add in sites.Calls)
            {
                if (add.Node >= call.Node) break;
                if (add.Name.TrimStart(':') != "curl_multi_add_handle" || add.Args.Length != 2 ||
                    !SameLocal(add.Arg(0), call.Arg(0)) || GlobalApi(add).Length == 0 || !Applicable(add.Node) ||
                    !Covers(add.Node, call.Node) || !Unchanged(sites, call.Arg(0), add.Node, call.Node)) continue;
                int easy = add.Arg(1);
                if (handles.Any(h => SameLocal(h, easy)) || sites.Calls.Any(remove => remove.Node > add.Node && remove.Node < call.Node &&
                    remove.Name.TrimStart(':') == "curl_multi_remove_handle" && SameLocal(remove.Arg(0), call.Arg(0)) &&
                    SameLocal(remove.Arg(1), easy) && GlobalApi(remove).Length != 0 && Applicable(remove.Node))) continue;
                handles.Add(easy);
            }
            if (handles.Count == 0)
            {
                Evidence[index] = template with { Tags = [..template.Tags, "outbound-request:unresolved-producer"] };
                continue;
            }
            for (int i = 0; i < handles.Count; i++)
            {
                var item = CurlEndpoint(sites, call, handles[i], configure, template, true);
                if (i == 0) Evidence[index] = item;
                else Record(item with { Id = $"{item.Id}:handle:{tree[handles[i]].Start}" });
            }
        }
    }

    private CallEvidence CurlEndpoint(FunctionSites sites, Call dispatch, int handle, string rule, CallEvidence template, bool multi)
    {
        var item = template with { Captures = new(template.Captures, StringComparer.Ordinal), Literals = new(template.Literals, StringComparer.Ordinal) };
        item.Captures["client"] = Match(handle);
        if (multi) item.Captures["multi"] = Match(dispatch.Arg(0));
        var configs = sites.Calls.Where(c => c.Node < dispatch.Node && c.Name.TrimStart(':') == "curl_easy_setopt" &&
            c.Args.Length == 3 && SameLocal(c.Arg(0), handle) && Applicable(c.Node) && Covers(c.Node, dispatch.Node))
            .Select(c => (Call: c, Index: AtSite(c.Node, rule))).Where(c => c.Index >= 0).ToArray();
        var (setup, index) = configs.LastOrDefault();
        if (configs.Length > 0)
        {
            var producer = Evidence[index];
            if (Dominates(setup.Node, dispatch.Node) && Unchanged(sites, handle, setup.Node, dispatch.Node) &&
                CurlHandleStable(sites, setup, dispatch, handle) && producer.Captures.TryGetValue("endpoint", out var endpoint))
            {
                item.Captures["endpoint"] = endpoint;
                if (producer.Literals.TryGetValue("endpoint", out var literal)) item.Literals["endpoint"] = literal;
                return item with { RelatedEvidence = [producer.Id] };
            }
        }
        return item with { Tags = [..item.Tags, "outbound-request:unresolved-producer"],
            RelatedEvidence = configs.Length == 0 ? null : configs.Select(c => Evidence[c.Index].Id).Distinct(StringComparer.Ordinal).ToArray() };
    }

    private bool CurlHandleStable(FunctionSites sites, Call setup, Call dispatch, int handle)
    {
        int position = Names.BindingPosition(handle, Text(handle));
        foreach (var call in sites.Calls)
        {
            if (call.Node >= dispatch.Node) break;
            if (tree[call.Node].Start <= position || call.Node == setup.Node || !Applicable(call.Node)) continue;
            foreach (int operand in call.Args)
            {
                if (!SameLocal(operand, handle) && !Within(operand, "identifier").Any(n => SameLocal(n, handle))) continue;
                bool known = call.Name.TrimStart(':') switch
                {
                    "curl_easy_setopt" => SameLocal(call.Arg(0), operand) && Text(call.Arg(1)) is
                        "CURLOPT_URL" or "CURLOPT_TIMEOUT" or "CURLOPT_TIMEOUT_MS" or "CURLOPT_CONNECTTIMEOUT" or
                        "CURLOPT_CONNECTTIMEOUT_MS" or "CURLOPT_WRITEFUNCTION" or "CURLOPT_WRITEDATA" or "CURLOPT_READFUNCTION" or
                        "CURLOPT_READDATA" or "CURLOPT_POST" or "CURLOPT_POSTFIELDS" or "CURLOPT_POSTFIELDSIZE" or
                        "CURLOPT_HTTPHEADER" or "CURLOPT_NOBODY" or "CURLOPT_FOLLOWLOCATION" or "CURLOPT_SSL_VERIFYPEER" or "CURLOPT_SSL_VERIFYHOST",
                    "curl_easy_perform" or "curl_easy_getinfo" => operand == call.Arg(0),
                    "curl_multi_add_handle" => operand == call.Arg(1),
                    _ => false
                };
                if (!known || GlobalApi(call).Length == 0) return false;
            }
        }
        return true;
    }
}
