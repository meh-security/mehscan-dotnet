using AstGrep;
using System.Collections.Frozen;

namespace Mehscan;

internal sealed partial class JavaDocument
{
    internal const string OperandResearchTag = "java-query:unresolved-operand-origin";

    private void CollectDeclarative(PatternSet<RulePattern> catalog)
    {
        foreach (var hit in Scanner.Matches(tree, source, catalog, true, null))
        {
            int n = hit.Node;
            var definition = hit.Rule.Definition;
            if (!Valid(n) || !Accept(n, definition.Id)) continue;
            var operands = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var (role, variable) in hit.Rule.Captures)
                if (hit.Matcher.Capture(variable) is {} range && At(range.Start, range.End) is int capture && capture >= 0)
                    operands[role] = capture;
            AddRule(n, definition, operands);
        }
    }

    private void AddRule(int n, RuleDefinition rule, Dictionary<string, int> operands)
    {
        if (rule.Id == "java-tls-hostname-verifier" && LinkHostnameVerifier(n, rule, operands)) return;
        List<string> tags = [.. rule.Tags];
        OperandFact[]? operandFacts = null;
        if (rule.Capability == "process_execution")
        {
            tags.Add("process-invocation:executable-selection");
            if (Kind(n) == "object_creation_expression")
            {
                int[] args = Args(n);
                for (int i = 1; i < args.Length; i++) operands[$"process_argument_{i - 1}"] = args[i];
                if (args.Length == 2) operands["arguments"] = args[1];
            }
        }
        if (rule.Kind == "sink")
        {
            if (rule.Capability == "database_query" && operands.TryGetValue("query", out int query))
                operandFacts = AnnotateSql(n, query, operands, tags);
            else if (rule.Capability == "database_query" && operands.TryGetValue("nosql_query", out int filter) && Literal(filter).State != "known")
            {
                operands["dynamic_operand"] = filter;
                tags.AddRange(["dynamic-nosql-structure", "nosql-structure:unknown-document-structure", "review-origin:decision-critical", "review-language:java", OperandResearchTag]);
            }
            else if ((rule.Capability is "dynamic_code_execution" or "redirect") &&
                operands.Values.Any(value => Literal(value).State != "known"))
                tags.AddRange(["review-origin:decision-critical", "review-language:java"]);
        }
        Add(n, rule.Id, rule.Kind, rule.Capability, operands, rule.Cwe, [.. tags], rule.Confidence,
            AstGrepEngine, version: rule.Version, operandFacts: operandFacts);
    }

    private bool Accept(int n, string rule)
    {
        int receiver = Receiver(n);
        string operation = Operation(n);
        return rule switch
        {
            "java-database-query" when operation is "prepareStatement" or "prepareCall" => Jdbc(receiver, "Connection"),
            "java-database-query" when operation == "createNativeQuery" => false, // The typed JPA pass records this operation.
            "java-database-query" => Jdbc(receiver, "Statement") || Instance(receiver, "java.sql.PreparedStatement") || Instance(receiver, "java.sql.CallableStatement"),
            "java-sql-parameterization" when operation == "prepareStatement" => Jdbc(receiver, "Connection"),
            "java-sql-parameterization" => Jdbc(receiver, "PreparedStatement") || Instance(receiver, "java.sql.CallableStatement"),
            "java-extended-sql-query" => InstanceAny(receiver, ExtendedSql),
            "java-extended-nosql-query" => InstanceAny(receiver, MongoReceivers),
            "java-extended-nosql-json" => TypeAny(Kind(n) == "object_creation_expression" ? FieldText(n, "type") : Text(receiver), MongoJson, n),
            "java-extended-ldap-query" => InstanceAny(receiver, Ldap),
            "java-extended-script-engine" => Instance(receiver, "javax.script.ScriptEngine"),
            "java-extended-dynamic-expression" => InstanceAny(receiver, operation switch
            {
                "evaluate" or "parse" => GroovyShell,
                "parseClass" => GroovyLoader,
                "parseExpression" => ExpressionParsers,
                "createValueExpression" or "createMethodExpression" => ExpressionFactories,
                _ => []
            }),
            "java-http-request-data" => ServletReceiver(receiver, "HttpServletRequest"),
            "java-http-redirect" => ServletReceiver(receiver, "HttpServletResponse"),
            "java-file-upload-source" => MultipartAccessor(receiver, operation),
            "java-uploaded-file-path" or "java-uploaded-file-content" => MultipartReceiver(receiver),
            "java-uploaded-filename-validation" => Args(n) is [int compared] &&
                (BasenameComparison(receiver, compared) || BasenameComparison(compared, receiver)),
            "java-http-entrypoint" => IsSpringRoute(n),
            "java-method-authorization" => AnnotationIs(n, "org.springframework.security.access.prepost.PreAuthorize") ||
                AnnotationIs(n, "org.springframework.security.access.annotation.Secured"),
            "java-http-basic-authentication" => HttpSecurityBuilder(receiver),
            "java-process-execution" => Kind(n) == "object_creation_expression" ? TypeMatches(FieldText(n, "type"), "java.lang.ProcessBuilder", n) : Instance(receiver, "java.lang.Runtime"),
            "java-process-argument-separation" => TypeMatches(FieldText(n, "type"), "java.lang.ProcessBuilder", n),
            "java-dynamic-code" or "java-dynamic-code-restriction" => operation == "eval" && Operation(receiver) == "getEngineByName" &&
                NamedConstruction(Receiver(receiver), "javax.script.ScriptEngineManager"),
            "java-tls-hostname-verifier" => Instance(receiver, OkHttpBuilderType) || Instance(receiver, "com.squareup.okhttp.OkHttpClient"),
            "java-url-parsing" => UriCreation(n) || NamedConstruction(n, "java.net.URL"),
            "java-redirect-destination-validation" => UriCreation(Receiver(Unwrap(Field(n, "operand")))),
            _ => false
        };
    }

    private static readonly string[] EntityManagers = ["jakarta.persistence.EntityManager", "javax.persistence.EntityManager"];
    private static readonly string[] ExtendedSql = ["org.hibernate.Session", "javax.jdo.Query", "io.vertx.sqlclient.SqlConnection", "io.vertx.sqlclient.Pool", "io.vertx.ext.sql.SQLConnection"];
    private static readonly string[] MongoReceivers = ["com.mongodb.client.MongoCollection", "org.springframework.data.mongodb.core.MongoOperations", "org.springframework.data.mongodb.core.MongoTemplate"];
    private static readonly string[] MongoJson = ["org.bson.Document", "com.mongodb.BasicDBObject", "org.springframework.data.mongodb.core.query.BasicQuery"];
    private static readonly string[] Ldap = ["javax.naming.directory.DirContext", "javax.naming.directory.InitialDirContext", "javax.naming.ldap.LdapContext", "javax.naming.ldap.InitialLdapContext"];
    private static readonly string[] GroovyShell = ["groovy.lang.GroovyShell"];
    private static readonly string[] GroovyLoader = ["groovy.lang.GroovyClassLoader"];
    private static readonly string[] ExpressionParsers = ["org.springframework.expression.ExpressionParser", "org.springframework.expression.spel.standard.SpelExpressionParser"];
    private static readonly string[] ExpressionFactories = ["jakarta.el.ExpressionFactory", "javax.el.ExpressionFactory"];
    private bool InstanceAny(int receiver, ReadOnlySpan<string> canonical)
    {
        foreach (string type in canonical)
            if (Instance(receiver, type)) return true;
        return false;
    }

    private bool TypeAny(string observed, ReadOnlySpan<string> canonical, int use = -1, FrozenSet<(string Package, string Name)>? names = null)
    {
        foreach (string type in canonical)
            if (TypeMatches(observed, type, use, names)) return true;
        return false;
    }

    // Snippets can omit imports. A declared SDK type still needs to be unambiguous locally.
    private bool SnippetType(int receiver, string type) => Package.Length == 0 && Lookup(receiver) is {} binding &&
        Text(binding.Type) == type && UnambiguousSnippetName(receiver, type);

    private bool NamedConstruction(int n, string canonical) => Instance(n, canonical) || Kind(n) == "object_creation_expression" &&
        FieldText(n, "type") == ShortName(canonical) && UnambiguousSnippetName(n, ShortName(canonical));

    private bool UnambiguousSnippetName(int n, string type) => Package.Length == 0 && !DeclaresAt(type, n) && !project.ContainsType(Package, type) &&
        !imports.Any(import => ShortName(import) == type);

    private bool Jdbc(int receiver, string type, int depth = 0) => Instance(receiver, "java.sql." + type, depth) || SnippetType(receiver, type) ||
        type == "Connection" && (Instance(receiver, "liquibase.database.jvm.JdbcConnection", depth) || JdbcCallbackConnection(receiver));
    private bool ServletReceiver(int receiver, string type) => Servlet(receiver, type) || SnippetType(receiver, type);

    private bool MultipartReceiver(int node) => ServletReceiver(node, "Part") || Instance(node, "org.springframework.web.multipart.MultipartFile") ||
        Kind(node) == "method_invocation" && Operation(node) == "getPart" && ServletReceiver(Receiver(node), "HttpServletRequest");

    private bool MultipartAccessor(int receiver, string operation) => operation is "getPart" or "getParts" ?
        ServletReceiver(receiver, "HttpServletRequest") : MultipartReceiver(receiver);

    private bool BasenameComparison(int expression, int original)
    {
        int basename = Receiver(expression);
        int path = Receiver(basename);
        return Operation(expression) == "toString" && Operation(basename) == "getFileName" && Operation(path) == "get" &&
            StaticCall(path, "java.nio.file.Paths") && Args(path) is [int value] && SameValue(value, original);
    }
}
