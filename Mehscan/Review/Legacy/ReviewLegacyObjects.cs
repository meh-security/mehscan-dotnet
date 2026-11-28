using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static partial class LegacyMemory
    {
        private sealed class LegacyObjects(List<string> directories, SqliteConnection? pack, bool hasCodec) : IDisposable
        {
            public void Dispose() => pack?.Dispose();

            internal static LegacyObjects Open(SqliteCommand source, string archive, string destination, string? explicitPack)
            {
                var directories = new List<string> { archive + ".artifacts" };
                string parent = Path.GetDirectoryName(archive)!;
                string? path = explicitPack;
                if (Exists(source, "artifact_storage"))
                    foreach (var row in Query(source, "SELECT kind,path FROM artifact_storage ORDER BY kind,path"))
                    {
                        string location = Path.Combine(parent, (string)row[1]);
                        if ((string)row[0] == "legacy") directories.Add(location);
                        else if ((string)row[0] == "objects") path ??= location;
                    }
                path ??= Path.Combine(parent, ".mehscan-objects.sqlite");
                if (!File.Exists(path))
                {
                    Require(explicitPack == null, "Specified legacy object pack is unavailable");
                    return new(directories, null, false);
                }
                path = ChangedPaths.Resolve(Path.GetFullPath(path));
                Require(ChangedPaths.Kind(path) == PathKind.File, "Expected a regular legacy object pack");
                Distinct(path, destination);
                var db = LegacyMemory.Open(path, SqliteOpenMode.ReadOnly);
                try
                {
                    using var cmd = db.CreateCommand();
                    bool codec = Query(cmd, "PRAGMA table_info(objects)").Any(r => (string)r[1] == "codec");
                    return new(directories, db, codec);
                }
                catch { db.Dispose(); throw; }
            }

            private JsonNode? Read(string id)
            {
                Require(id.Length == 64 && id.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f'), "Invalid legacy artifact identity");
                byte[]? bytes = null;
                if (pack != null)
                {
                    using var cmd = pack.CreateCommand();
                    string codec = hasCodec ? "codec" : "'raw'";
                    var row = Query(cmd, $"SELECT body,{codec} FROM objects WHERE hash=$p0", id).FirstOrDefault();
                    if (row != null)
                    {
                        if (row[0] is not byte[] body) throw new InvalidDataException("Invalid legacy object body");
                        if (row[1] is "raw") bytes = body;
                        else if (row[1] is "zlib")
                        {
                            using var input = new CompressedObject(body);
                            using var inflater = new ZLibStream(input, CompressionMode.Decompress);
                            using var output = new MemoryStream();
                            byte[] chunk = new byte[16384];
                            int length;
                            while ((length = inflater.Read(chunk)) != 0) output.Write(chunk, 0, length);
                            bytes = output.ToArray();
                        }
                        else throw new InvalidDataException("Unsupported legacy artifact codec");
                    }
                }
                if (bytes == null)
                    foreach (string dir in directories)
                    {
                        string file = Path.Combine(dir, id);
                        if (ChangedPaths.Kind(file) == PathKind.Missing) continue;
                        Require(ChangedPaths.Kind(file) == PathKind.File, "Legacy artifact must be a regular file");
                        bytes = File.ReadAllBytes(file);
                        break;
                    }
                if (bytes == null) throw new InvalidDataException($"Missing legacy artifact {id}");
                Require(Convert.ToHexStringLower(SHA256.HashData(bytes)) == id, $"Legacy artifact checksum differs for {id}");
                return Parse(bytes);
            }

            // ZLibStream otherwise accepts EOF before the checksum trailer.
            // A complete zlib member finishes without requesting more input.
            private sealed class CompressedObject(byte[] data) : MemoryStream(data, writable: false)
            {
                public override int Read(Span<byte> buffer) => Complete(base.Read(buffer), buffer.Length);
                public override int Read(byte[] buffer, int offset, int count) => Complete(base.Read(buffer, offset, count), count);
                private static int Complete(int read, int requested) => read != 0 || requested == 0 ? read :
                    throw new InvalidDataException("Truncated compressed legacy artifact");
            }

            internal (JsonObject, Dictionary<string,string>) ReadCase(string id)
            {
                var payload = Read(id) as JsonObject ?? throw new InvalidDataException("Expected a legacy case artifact");
                Dictionary<string,string> refs = [];
                if (!payload.TryGetPropertyValue("case_artifact_version", out var version) || Integer(version) == 1) return (payload, refs);
                Require(Integer(version) == 2, "Unsupported legacy case artifact format");
                if (payload["case_parts"] is not JsonObject parts || payload["result"] is not JsonObject result)
                    throw new InvalidDataException("Invalid split legacy case");
                foreach (var (field, value) in parts)
                {
                    Require(field is "facts" or "inspected" or "proofs" or "proposals" or "prior_research" or "prior_inspected", "Invalid legacy case part");
                    Require(!result.ContainsKey(field), "Duplicate legacy case part");
                    string part = AsText(value) ?? throw new InvalidDataException("Invalid legacy case part reference");
                    result[field] = Read(part);
                    refs.Add(field, part);
                }
                if (payload.TryGetPropertyValue("question_artifact", out var q))
                {
                    Require(!payload.ContainsKey("questions"), "Ambiguous legacy question reference");
                    string part = AsText(q) ?? throw new InvalidDataException("Invalid legacy question reference");
                    payload["questions"] = Read(part);
                    refs.Add("questions", part);
                }
                return (payload, refs);
            }
        }
    }
}
