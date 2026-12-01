namespace Mehscan;

internal sealed partial class PythonDocument
{
    private const string MongoQuery = "python-extended-nosql-query";
    private const string DynamoQuery = "python-extended-nosql-expression";
    internal const string NoSqlResearch = "python-nosql:unresolved-query-shape";
    internal static bool SupportsNoSql(string id) => id is MongoQuery or DynamoQuery;

    private enum NoSqlType { Unknown, MongoClient, MongoDatabase, MongoCollection, AsyncMongoClient, AsyncMongoDatabase, AsyncMongoCollection,
        BotoSession, DynamoClient, DynamoResource, DynamoTable }

    private void AddNoSql(PythonProject project, IReadOnlyDictionary<string, RuleDefinition> definitions, List<PythonEvidence> evidence,
        Dictionary<int, PythonEvidence> ingress, List<DirectPath> paths)
    {
        if (!names.Values.Any(import => import != null && Head(import.Canonical) is "pymongo" or "motor" or "boto3" or "botocore")) return;
        foreach (int call in calls)
        {
            int function = Field(call, "function");
            if (Kind(function) != "attribute" || MemberWritten(function)) continue;
            string operation = Name(function, "attribute");
            bool mongo = operation is "find" or "find_one" or "count_documents" or "delete_one" or "delete_many" or "update_one" or "update_many" or
                "replace_one" or "find_one_and_update" or "find_one_and_delete" or "find_one_and_replace" or "aggregate";
            bool dynamo = operation is "query" or "scan" or "execute_statement" or "update_item" or "delete_item" or "put_item";
            if (!mongo && !dynamo) continue;
            int receiver = Field(function, "object");
            var type = NoSqlReceiver(receiver, project.LocalModules, 10);
            bool asyncMongo = type == NoSqlType.AsyncMongoCollection;
            if (!Valid(call)) continue;
            if (mongo && type is NoSqlType.MongoCollection or NoSqlType.AsyncMongoCollection)
            {
                if (asyncMongo && operation is not ("find" or "aggregate") && !Awaited(call)) continue;
                bool pipeline = operation == "aggregate";
                var args = Args(call);
                int query = args.Operand(0, pipeline ? "pipeline" : "filter");
                if (query < 0) continue;
                if (MongoWrite(operation, args))
                    AddWrite(call, "MongoDB Collection." + operation);
                int budget = 96;
                Add(MongoQuery, call, receiver, query, !pipeline && Kind(StableContainer(query)) == "dictionary" && FixedMongo(query, 8, ref budget));
            }
            else if (dynamo && type is NoSqlType.DynamoClient or NoSqlType.DynamoTable)
            {
                var args = Args(call);
                string[] keywords = operation switch
                {
                    "query" => ["KeyConditionExpression", "FilterExpression", "QueryFilter"],
                    "scan" => ["FilterExpression", "ScanFilter"],
                    "execute_statement" => ["Statement"],
                    _ => ["ConditionExpression"]
                };
                if ((type == NoSqlType.DynamoTable || args.Keyword("TableName") >= 0) && DynamoWrite(operation, args))
                    AddWrite(call, "DynamoDB." + operation);
                foreach (string keyword in keywords)
                {
                    int query = args.Keyword(keyword);
                    if (query < 0) continue;
                    int budget = 48;
                    bool fixedQuery = FixedSqlText(query, ref budget) || FixedDynamoCondition(query, 8);
                    Add(DynamoQuery, call, receiver, query, fixedQuery, anchor: query);
                }
            }
        }

        void AddWrite(int call, string effect)
        {
            if (mutations != null && Kind(scopes[call]) == "function_definition" && MutationBodyCall(call)) mutations.Effects[call] = effect;
        }

        void Add(string id, int call, int receiver, int query, bool fixedQuery, int anchor = -1)
        {
            var definition = definitions[id];
            var operands = new Dictionary<string, int> { ["database"] = receiver, ["nosql_query"] = query };
            int budget = 96;
            if (!fixedQuery && id == MongoQuery && ingress.Count > 0 &&
                MongoStructureInput(query, ingress, 6, ref budget) is >= 0 and var nested && nested != query)
                operands.Add("nosql_expression", nested);
            string[] tags = fixedQuery ? [.. definition.Tags, "query-role:structured-filter"] : [.. definition.Tags, NoSqlResearch];
            var item = Observe(definition, call, Locate(anchor >= 0 ? anchor : call), operands, tags, null, null);
            evidence.Add(item);
            if (!fixedQuery)
            {
                if (ingress.Count != 0) LinkDirectInputs(item, operands, ingress, paths, composition: true);
                AddForwardedSink(call, item, operands, followComposition: true);
            }
        }
    }

    private static bool MongoWrite(string operation, PythonArguments args) => operation switch
    {
        "delete_one" or "delete_many" or "find_one_and_delete" => true,
        "update_one" or "update_many" or "find_one_and_update" => args.Operand(1, "update") >= 0,
        "replace_one" or "find_one_and_replace" => args.Operand(1, "replacement") >= 0,
        _ => false
    };

    private static bool DynamoWrite(string operation, PythonArguments args) => operation switch
    {
        "put_item" => args.Keyword("Item") >= 0,
        "delete_item" => args.Keyword("Key") >= 0,
        "update_item" => args.Keyword("Key") >= 0 && (args.Keyword("UpdateExpression") >= 0 || args.Keyword("AttributeUpdates") >= 0),
        _ => false
    };

    private int MongoStructureInput(int node, Dictionary<int, PythonEvidence> ingress, int depth, ref int budget)
    {
        if (depth == 0 || --budget < 0) return -1;
        node = StableContainer(node);
        int traceBudget = 24;
        if (LocalOrigins(node, ingress, composition: true, depth: 5, ref traceBudget).Count > 0) return node;
        if (Kind(node) == "dictionary")
        {
            foreach (int pair in Children(node).Take(16))
            {
                if (Kind(pair) == "dictionary_splat" &&
                    MongoStructureInput(Children(pair).FirstOrDefault(-1), ingress, depth - 1, ref budget) is >= 0 and var spread) return spread;
                if (Kind(pair) != "pair") continue;
                if (MongoStructureInput(Field(pair, "key"), ingress, depth - 1, ref budget) is >= 0 and var key) return key;
                if (MongoStructureInput(Field(pair, "value"), ingress, depth - 1, ref budget) is >= 0 and var value) return value;
            }
        }
        else if (Kind(node) is "list" or "tuple")
        {
            foreach (int value in Children(node).Take(16))
                if (MongoStructureInput(value, ingress, depth - 1, ref budget) is >= 0 and var input) return input;
        }
        return -1;
    }

    private NoSqlType NoSqlReceiver(int node, IReadOnlySet<string> localModules, int depth)
    {
        if (depth == 0) return NoSqlType.Unknown;
        node = StableValue(node);
        if (Kind(node) == "identifier" && parameterTypes.TryGetValue((scopes[node], Text(node)), out int annotation))
            return NoSqlAnnotation(Resolve(annotation, localModules)?.Canonical);
        if (Kind(node) == "subscript")
        {
            if (Field(node, "subscript") < 0) return NoSqlType.Unknown;
            return NoSqlReceiver(Field(node, "value"), localModules, depth - 1) switch
            {
                NoSqlType.MongoClient => NoSqlType.MongoDatabase,
                NoSqlType.MongoDatabase => NoSqlType.MongoCollection,
                NoSqlType.AsyncMongoClient => NoSqlType.AsyncMongoDatabase,
                NoSqlType.AsyncMongoDatabase => NoSqlType.AsyncMongoCollection,
                _ => NoSqlType.Unknown
            };
        }
        if (Kind(node) != "call") return NoSqlType.Unknown;
        int function = Field(node, "function");
        string? canonical = Resolve(function, localModules)?.Canonical;
        var direct = NoSqlAnnotation(canonical);
        if (direct != NoSqlType.Unknown) return direct;
        if (canonical is "boto3.client" or "boto3.resource")
            return DynamoFactory(node, canonical == "boto3.client");
        if (Kind(function) != "attribute" || MemberWritten(function)) return NoSqlType.Unknown;
        string method = Name(function, "attribute");
        if (method is not ("client" or "resource" or "get_database" or "get_default_database" or "get_collection" or "Table"))
            return NoSqlType.Unknown;
        var owner = NoSqlReceiver(Field(function, "object"), localModules, depth - 1);
        return (method, owner) switch
        {
            ("client" or "resource", NoSqlType.BotoSession) => DynamoFactory(node, method == "client"),
            ("get_database" or "get_default_database", NoSqlType.MongoClient) => NoSqlType.MongoDatabase,
            ("get_database" or "get_default_database", NoSqlType.AsyncMongoClient) => NoSqlType.AsyncMongoDatabase,
            ("get_collection", NoSqlType.MongoDatabase) => NoSqlType.MongoCollection,
            ("get_collection", NoSqlType.AsyncMongoDatabase) => NoSqlType.AsyncMongoCollection,
            ("Table", NoSqlType.DynamoResource) => NoSqlType.DynamoTable,
            _ => NoSqlType.Unknown
        };
    }

    private NoSqlType DynamoFactory(int call, bool client) => String(StableValue(Args(call).Operand(0, "service_name"))) == "dynamodb"
        ? client ? NoSqlType.DynamoClient : NoSqlType.DynamoResource : NoSqlType.Unknown;

    private static NoSqlType NoSqlAnnotation(string? canonical) => canonical switch
    {
        "pymongo.MongoClient" or "pymongo.mongo_client.MongoClient" or "pymongo.synchronous.mongo_client.MongoClient" => NoSqlType.MongoClient,
        "pymongo.database.Database" or "pymongo.synchronous.database.Database" => NoSqlType.MongoDatabase,
        "pymongo.collection.Collection" or "pymongo.synchronous.collection.Collection" => NoSqlType.MongoCollection,
        "pymongo.AsyncMongoClient" or "pymongo.asynchronous.mongo_client.AsyncMongoClient" or "motor.motor_asyncio.AsyncIOMotorClient" => NoSqlType.AsyncMongoClient,
        "pymongo.asynchronous.database.AsyncDatabase" or "motor.motor_asyncio.AsyncIOMotorDatabase" => NoSqlType.AsyncMongoDatabase,
        "pymongo.asynchronous.collection.AsyncCollection" or "motor.motor_asyncio.AsyncIOMotorCollection" => NoSqlType.AsyncMongoCollection,
        "boto3.Session" or "boto3.session.Session" => NoSqlType.BotoSession,
        _ => NoSqlType.Unknown
    };

    private bool FixedMongo(int query, int depth, ref int budget)
    {
        if (depth == 0 || --budget < 0) return false;
        query = StableContainer(query);
        switch (Kind(query))
        {
            case "integer" or "float" or "true" or "false" or "none":
                return true;
            case "string":
                return Children(query).Any(child => Kind(child) == "interpolation") || String(query) != null;
            case "dictionary":
                if (DictionaryItems(query) is not {} fields) return false;
                foreach (var field in fields)
                    if (field.Key.StartsWith('$') || !FixedMongo(field.Value, depth - 1, ref budget)) return false;
                return true;
            case "tuple" or "list":
                foreach (int value in Children(query))
                    if (!FixedMongo(value, depth - 1, ref budget)) return false;
                return true;
            case "call":
                return Resolve(Field(query, "function"), bindingModules, scalarBuiltins: true)?.Canonical is "str" or "int" or "bool" or "float";
            default:
                return false;
        }
    }

    private bool FixedDynamoCondition(int node, int depth)
    {
        if (depth == 0) return false;
        node = StableValue(node);
        if (Kind(node) == "binary_operator" && Name(node, "operator") is "&" or "|")
            return FixedDynamoCondition(Field(node, "left"), depth - 1) && FixedDynamoCondition(Field(node, "right"), depth - 1);
        if (Kind(node) != "call") return false;
        int function = Field(node, "function");
        if (Kind(function) != "attribute" || MemberWritten(function) || Name(function, "attribute") is not
            ("eq" or "ne" or "lt" or "lte" or "gt" or "gte" or "begins_with" or "between" or "contains" or "exists" or "not_exists" or "is_in"))
            return false;
        int attributes = StableValue(Field(function, "object"));
        return Kind(attributes) == "call" && Resolve(Field(attributes, "function"), bindingModules)?.Canonical is
            ("boto3.dynamodb.conditions.Key" or "boto3.dynamodb.conditions.Attr") &&
            String(StableValue(Args(attributes).Operand(0, "name"))) != null;
    }
}
