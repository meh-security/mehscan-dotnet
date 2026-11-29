namespace Mehscan;

internal sealed partial class GoDocument
{
    private static bool GormQuery(string method) => method is "Where" or "Or" or "Not" or "Raw" or "Exec" or "Order" or "Select" or
        "Group" or "Having" or "Joins" or "InnerJoins" or "Table";

    private static bool GormChain(string method) => GormQuery(method) || method is "WithContext" or "Session" or "Debug" or "Model" or
        "Scopes" or "Limit" or "Offset" or "Distinct" or "Omit" or "Clauses" or "Preload" or "Unscoped" or "Set" or "InstanceSet" or
        "Attrs" or "Assign" or "First" or "Take" or "Last" or "Find" or "FindInBatches" or "FirstOrInit" or "FirstOrCreate" or
        "Create" or "CreateInBatches" or "Save" or "Update" or "Updates" or "UpdateColumn" or "UpdateColumns" or "Delete" or
        "Count" or "Pluck" or "Scan" or "Begin" or "Commit" or "Rollback" or "SavePoint" or "RollbackTo";

    private static bool XormQuery(string receiver, string method) => method is "Exec" or "Query" or "QueryString" or "QueryInterface" or
        "SQL" or "Sql" or "Where" or "Having" or "OrderBy" or "Select" or "GroupBy" or "Join" or "Table" ||
        receiver == "xorm.io/xorm.Session" && method is "And" or "Or";

    private static bool XormChain(string receiver, string method) =>
        method is "Context" or "ID" or "In" or "NotIn" or "Cols" or "Distinct" or "Limit" or "Alias" or "NoCache" or "UseBool" or
            "Asc" or "Desc" or "Omit" or "Unscoped" or "AllCols" or "MustCols" or "Where" or "Having" or "OrderBy" or "Select" or
            "GroupBy" or "Join" or "Table" or "Sql" or "SQL" ||
        (receiver == "xorm.io/xorm.Engine" ? method == "NewSession" : method is "And" or "Or");

    internal static bool ModeledMethod(string owner, string name) => owner switch
    {
        "gorm.io/gorm.DB" => GormChain(name) || name == "DB",
        "xorm.io/xorm.Engine" or "xorm.io/xorm.Session" => XormQuery(owner, name) || XormChain(owner, name),
        "database/sql.DB" or "database/sql.Tx" or "database/sql.Conn" => name is "Query" or "QueryContext" or "QueryRow" or "QueryRowContext" or
            "Exec" or "ExecContext" or "Prepare" or "PrepareContext" or "Begin" or "BeginTx" or "Conn",
        "database/sql.Stmt" => name is "Query" or "QueryContext" or "QueryRow" or "QueryRowContext" or "Exec" or "ExecContext",
        "net/http.Request" => name is "FormValue" or "PostFormValue" or "PathValue" or "Cookie" or "FormFile",
        "net/http.Client" => name == "Do",
        "net/http.ServeMux" => name == "HandleFunc",
        "net/http.ResponseWriter" => name == "Header",
        "net/url.URL" => name is "Query" or "IsAbs" or "String",
        "encoding/gob.Decoder" => name == "Decode",
        GoApi.Otto + ".Otto" => name == "Run",
        _ => false
    };

    private void CollectGorm(Call call)
    {
        if (!GormQuery(call.Method) || call.Arg(0) < 0) return;
        bool structured = call.Method is "Where" or "Or" or "Not" && StructuredCondition(call.Arg(0));
        bool bindsValues = call.Method is "Where" or "Or" or "Not" or "Raw" or "Exec" or "Having" or "Joins" or "InnerJoins" or "Select";
        CollectOrmQuery(call, "gorm", 0, structured, bindsValues);
    }

    private void CollectXorm(Call call, string receiver)
    {
        if (!XormQuery(receiver, call.Method)) return;
        int slot = call.Method == "Join" ? 2 : 0;
        if (call.Arg(slot) < 0) return;
        bool canUseObject = call.Method is "Where" or "And" or "Or" or "SQL" or "Table" or "Join" or "Exec" or "Query" or "QueryString" or "QueryInterface" or "OrderBy";
        bool bindsValues = call.Method is "Where" or "And" or "Or" or "SQL" or "Sql" or "Join" or "Exec" or "Query" or "QueryString" or "QueryInterface";
        bool structured = canUseObject && StructuredCondition(call.Arg(slot));
        CollectOrmQuery(call, "xorm", slot, structured, bindsValues);
    }

    private void CollectOrmQuery(Call call, string orm, int slot, bool structured, bool bindsValues)
    {
        int query = call.Arg(slot);
        int parameter = bindsValues ? call.Arg(slot + 1) : -1;
        List<string> tags = ["database", orm, call.Method];
        if (structured) tags.AddRange(["query-role:structured-filter", "query-structure:" + orm + "-condition-object"]);
        var operands = Operands(("query", query), ("structured_filter", structured ? query : -1), ("parameters", parameter));
        if (parameter >= 0)
            for (int i = slot + 2; i < call.Args.Length; i++) operands.Add("bound_argument_" + (i - slot - 1), call.Args[i]);
        Synthetic(call.Node, "go-" + orm + "-query", "sink", "database_query", Cwes("CWE-89"), [.. tags], operands);
        if (!structured && parameter >= 0 && FixedQuery(query, 0))
            Catalog(call.Node, "go-sql-parameterization", Operands(("parameter", parameter), ("query", query)));
    }

    private bool StructuredCondition(int n)
    {
        string? type = Type(n);
        if (type == null) return false;
        if (type.StartsWith("map[", StringComparison.Ordinal) || type.StartsWith("struct{", StringComparison.Ordinal)) return true;
        return localTypes.TryGetValue(type, out int declaration) ? declaration >= 0 && Contains(Scope(declaration), n) &&
            Kind(Field(declaration, "type")) == "struct_type" : projectContext?.IsStruct(this, type) == true;
    }
}
