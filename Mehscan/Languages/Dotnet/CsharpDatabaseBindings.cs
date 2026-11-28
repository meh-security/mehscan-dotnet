namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private sealed class DatabaseBindings
    {
        public readonly Dictionary<(int Scope, string Name), List<int>> Events = [];
        public readonly Dictionary<(int Type, string Name), List<int>> Members = [];
        public readonly Dictionary<string, List<int>> Types = new(StringComparer.Ordinal);
        public readonly Dictionary<int, string> Qualified = [];
        public readonly Dictionary<string, List<int>> Identifiers = new(StringComparer.Ordinal);
        public readonly HashSet<string> ImplicitParameters = new(StringComparer.Ordinal);
        public readonly Dictionary<(int Type, string Name, ReceiverType Expected), bool> FieldTypes = [];
    }

    private DatabaseBindings? databaseBindings;
    private DatabaseBindings DatabaseIndex()
    {
        if (databaseBindings != null) return databaseBindings;
        var index = new DatabaseBindings();
        for (int n = 0; n < tree.Count; n++)
        {
            string kind = Kind(n);
            switch (kind)
            {
                case "identifier": Put(index.Identifiers, Text(n), n); break;
                case "implicit_parameter": index.ImplicitParameters.Add(Text(n)); break;
                case "struct_declaration" or "record_declaration" or "class_declaration":
                    string qualified = string.Join('.', tree.Ancestors(n).Where(i => DbTypeNode(i) || Kind(i) is "namespace_declaration" or "file_scoped_namespace_declaration")
                        .Reverse().Select(i => Compact(Name(i))).Append(Name(n)));
                    if (!qualified.Contains('.') && Children(0, "file_scoped_namespace_declaration").FirstOrDefault(-1) is int ns && ns >= 0)
                        qualified = Compact(Name(ns)) + "." + qualified;
                    Put(index.Types, qualified, n); index.Qualified[n] = qualified; break;
                case "variable_declarator" when Kind(tree[tree[n].Parent].Parent) == "field_declaration":
                    Put(index.Members, (DbOwner(n), Name(n)), tree[tree[n].Parent].Parent); break;
                case "property_declaration" or "event_declaration" or "method_declaration":
                    Put(index.Members, (DbOwner(n), Name(n)), n); break;
                case "parameter" or "variable_declarator" or "assignment_expression":
                    string name = kind == "assignment_expression" ? Text(tree.Field(n, "left")).Trim() : Name(n);
                    if (Identifier(name)) Put(index.Events, (FlowScope(n), name), n);
                    break;
            }
        }
        return databaseBindings = index;

        static void Put<TKey>(Dictionary<TKey, List<int>> map, TKey key, int value) where TKey : notnull
        {
            if (!map.TryGetValue(key, out var values)) map.Add(key, values = []);
            values.Add(value);
        }
    }

    private bool DbTypeNode(int n) => Kind(n) is "class_declaration" or "struct_declaration" or "record_declaration";
    private int DbOwner(int n) => tree.Ancestors(n).FirstOrDefault(DbTypeNode, -1);
    private enum ReceiverType { Command, Connection, HttpClient, WebClient, HttpRequestMessage }

    private static bool DbType(string type, bool command) => MatchesReceiverType(type, command ? ReceiverType.Command : ReceiverType.Connection);
    private static bool MatchesReceiverType(string type, ReceiverType expected) => Terminal(type.Trim().TrimEnd('?')) switch
    {
        "SqlCommand" or "DbCommand" or "IDbCommand" or "NpgsqlCommand" or "MySqlCommand" or "SqliteCommand" or "SQLiteCommand" or
            "OracleCommand" or "OleDbCommand" or "OdbcCommand" or "SqlBatchCommand" or "NpgsqlBatchCommand" or "MySqlBatchCommand" => expected == ReceiverType.Command,
        "IDbConnection" or "DbConnection" or "SqlConnection" or "NpgsqlConnection" or "MySqlConnection" or "MySqlConnector" or
            "SQLiteConnection" or "SqliteConnection" or "OracleConnection" => expected == ReceiverType.Connection,
        "HttpClient" => expected == ReceiverType.HttpClient,
        "WebClient" => expected == ReceiverType.WebClient,
        "HttpRequestMessage" => expected == ReceiverType.HttpRequestMessage,
        _ => false
    };

    private bool DatabaseReceiver(int site, string name, bool command) => TypedReceiver(site, name, command ? ReceiverType.Command : ReceiverType.Connection);
    private bool TypedReceiver(int site, string name, ReceiverType expected, int depth = 0)
    {
        var index = DatabaseIndex();
        if (index.Events.TryGetValue((FlowScope(site), name), out var events))
        {
            int end = events.BinarySearch(site);
            if (end < 0) end = ~end;
            for (int k = end - 1; k >= 0; k--)
            {
                int n = events[k];
                if (tree[n].Start >= tree[site].Start) continue;
                if (Kind(n) == "parameter") return MatchesReceiverType(Text(tree.Field(n, "type")), expected);
                bool decl = Kind(n) == "variable_declarator";
                if (decl && !DatabaseLocalVisible(n, site)) continue;
                string type = decl ? Text(tree.Field(tree[n].Parent, "type")).Trim() : "";
                if (MatchesReceiverType(type, expected)) return true;
                int value = decl ? Initializer(n) : tree.Field(n, "right");
                if (value < 0) return false;
                for (int i = value; i < tree[value].Next; i++)
                    if (Kind(i) == "object_creation_expression") return MatchesReceiverType(Text(tree.Field(i, "type")), expected);
                string alias = Text(value).Trim();
                return depth < 4 && type == "var" && alias != name && Identifier(alias) && TypedReceiver(n, alias, expected, depth + 1);
            }
        }
        int owner = DbOwner(site);
        if (owner < 0) return false;
        if (Children(Children(owner, "parameter_list").FirstOrDefault(-1), "parameter").Any(p => Name(p) == name && MatchesReceiverType(Text(tree.Field(p, "type")), expected))) return true;
        if (!index.FieldTypes.TryGetValue((owner, name, expected), out bool bound))
        {
            bound = FieldType();
            index.FieldTypes.Add((owner, name, expected), bound);
        }
        return bound;

        bool FieldType()
        {
            HashSet<int> level = [owner], seen = [];
            for (int step = 0; level.Count > 0 && step < 8; step++)
            {
                level.ExceptWith(seen); seen.UnionWith(level);
                var members = level.Where(t => index.Members.ContainsKey((t, name))).ToArray();
                if (members.Length > 0)
                    return members.Length == 1 && HasMemberType(index.Members[(members[0], name)], step > 0, false);
                level = level.SelectMany(LocalBases).ToHashSet();
            }
            foreach (int outer in tree.Ancestors(owner).Where(DbTypeNode))
                if (index.Members.TryGetValue((outer, name), out var fields)) return HasMemberType(fields, false, true);
            return false;
        }
        bool HasMemberType(List<int> members, bool inherited, bool outer)
        {
            if (members.Count != 1) return false;
            int field = members[0];
            if (Kind(field) is not ("field_declaration" or "property_declaration")) return false;
            if (outer && !Modifier(field, "static") || inherited && !Children(field, "modifier").Any(m => Text(m) is "protected" or "public" or "internal")) return false;
            return MatchesReceiverType(Text(tree.Field(Kind(field) == "property_declaration" ? field : Children(field, "variable_declaration").FirstOrDefault(-1), "type")), expected);
        }
        IEnumerable<int> LocalBases(int type)
        {
            foreach (int n in Bases(type))
            {
                string spelling = Compact(Text(n));
                if (spelling.Contains('<') || spelling.Contains("::", StringComparison.Ordinal) && !spelling.StartsWith("global::", StringComparison.Ordinal)) continue;
                bool global = spelling.StartsWith("global::", StringComparison.Ordinal);
                if (global) spelling = spelling[8..];
                string prefix = global ? "" : index.Qualified[type];
                while (true)
                {
                    int dot = prefix.LastIndexOf('.');
                    prefix = dot < 0 ? "" : prefix[..dot];
                    if (index.Types.TryGetValue(prefix.Length == 0 ? spelling : prefix + "." + spelling, out var types))
                    {
                        if (types.Count == 1) yield return types[0];
                        break;
                    }
                    if (prefix.Length == 0) break;
                }
            }
        }
    }

    private bool DatabaseLocalVisible(int n, int site)
    {
        int block = tree.Ancestors(n).FirstOrDefault(i => Kind(i) is "block" or "for_statement" or "foreach_statement" or "using_statement" or "fixed_statement" or "switch_section", -1);
        return block >= 0 && site < tree[block].Next;
    }

    private bool DatabaseConnection(int site, string name) => DatabaseReceiver(site, name, false) ||
        PriorDatabaseDeclarations(site, name).Any(n =>
        {
            string decl = Compact(Text(n));
            return decl.Contains(".CreateConnection(", StringComparison.Ordinal) || decl.Contains(".OpenConnection(", StringComparison.Ordinal) ||
                decl.Contains(".CreateConnectionAsync(", StringComparison.Ordinal) || decl.Contains(".OpenConnectionAsync(", StringComparison.Ordinal);
        });

    private IEnumerable<int> PriorDatabaseDeclarations(int site, string name)
    {
        int scope = FlowScope(site);
        return ReceiverDeclarations(name).Where(n => Kind(n) == "variable_declarator" && n >= scope && tree[n].Start < tree[site].Start);
    }
}
