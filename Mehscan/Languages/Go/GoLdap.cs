namespace Mehscan;

internal sealed partial class GoDocument
{
    private void CollectLdap(Call call)
    {
        if (IsLdap(call.Module))
        {
            switch (call.Method)
            {
                case "NewSearchRequest" when call.Arg(6) >= 0:
                    Synthetic(call.Node, "go-ldap-search-request-filter", "sink", "ldap_query", Cwes("CWE-90"),
                        ["ldap", "filter", "query"], Operands(("filter", call.Arg(6))), LdapEngine);
                    break;
                case "EscapeFilter" or "EscapeDN" when call.Arg(0) >= 0:
                    bool filter = call.Method == "EscapeFilter";
                    Synthetic(call.Node, filter ? "go-ldap-filter-encoding-control" : "go-ldap-distinguished-name-encoding-control", "sanitizer",
                        filter ? "ldap_filter_encoding" : "ldap_distinguished_name_encoding", Cwes("CWE-90"),
                        ["ldap", "encoding", "control"], Operands(("value", call.Arg(0))), LdapEngine, "high");
                    break;
                case "Dial" when String(call.Arg(0)) == "tcp" && call.Arg(1) >= 0:
                case "DialURL" when String(call.Arg(0))?.StartsWith("ldap://", StringComparison.OrdinalIgnoreCase) == true:
                    Synthetic(call.Node, "go-ldap-plaintext-transport-review", "security_configuration", "tls_configuration", Cwes("CWE-319"),
                        ["ldap", "transport", "plaintext"], Operands(("endpoint", call.Arg(call.Method == "Dial" ? 1 : 0))), LdapEngine, "high");
                    break;
                case "DialTLS" when call.Arg(1) >= 0:
                case "DialURL" when String(call.Arg(0))?.StartsWith("ldaps://", StringComparison.OrdinalIgnoreCase) == true:
                    Synthetic(call.Node, "go-ldap-tls-transport-control", "validation", "tls_configuration", Cwes("CWE-319"),
                        ["ldap", "transport", "tls", "control"], Operands(("endpoint", call.Arg(call.Method == "DialTLS" ? 1 : 0))), LdapEngine, "high");
                    break;
            }
        }
        if (call.Canonical == "fmt.Fprintf" && Type(call.Arg(0)) == "net/http.ResponseWriter")
            foreach (int value in call.Args.Skip(2))
                if (Kind(value) == "selector_expression" && IsLdap(Type(Field(value, "operand"))))
                    Synthetic(value, "go-ldap-result-value-source", "source", "stored_user_content", Cwes("CWE-79"),
                        ["ldap", "result", "stored-content"], Operands(("content", value)), LdapEngine);
        if (call.Arg(0) < 0 || call.Method is not ("Debug" or "Debugf" or "Printf" or "Println" or "Info" or "Log") || !imports.Values.Any(IsLdap)) return;
        if (call.Args.Any(a => Subtree(a).Any(n => Kind(n) == "selector_expression" && Name(n, "field") == "BindPassword")))
            Synthetic(call.Node, "go-ldap-bind-password-logging-review", "sink", "logging", Cwes("CWE-532"),
                ["ldap", "credential", "logging", "review-origin:decision-critical"], Operands(("message", call.Arg(0))), LdapEngine);
    }
}
