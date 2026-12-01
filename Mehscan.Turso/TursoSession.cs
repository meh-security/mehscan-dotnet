using System.Globalization;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan.Turso;

// Hrana v2 is supported by both the standalone sync server and hosted Turso.
// Keep each transaction in one request. A write commits only when every preceding step succeeded.
internal sealed partial class TursoSession : IDisposable
{
    internal sealed record Statement(string Sql, params object?[] Arguments);
    private static readonly HttpClient SharedClient = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) })
        { Timeout = Timeout.InfiniteTimeSpan };
    private readonly HttpClient client;
    private readonly Uri endpoint;
    private readonly string? token;
    private readonly CancellationTokenSource deadline;
    internal long Sent { get; private set; }
    internal long Received { get; private set; }
    internal string? Revision { get; private set; }
    internal CancellationToken Cancellation => deadline.Token;

    internal TursoSession(string remote, string? authenticationToken, TimeSpan? timeout = null, HttpClient? client = null)
    {
        this.client = client ?? SharedClient;
        deadline = new CancellationTokenSource(timeout ?? Timeout.InfiniteTimeSpan);
        string address = remote.StartsWith("turso://", StringComparison.Ordinal) ? "https://" + remote[8..] : remote;
        endpoint = new Uri(address.TrimEnd('/') + "/", UriKind.Absolute);
        if (endpoint.Scheme == "https") token = authenticationToken;
    }

    internal List<JsonElement> Query(IReadOnlyList<Statement> statements) => Batch(statements, write: false);

    internal void Commit(IReadOnlyList<Statement> statements) => Batch(statements, write: true);

    private List<JsonElement> Batch(IReadOnlyList<Statement> statements, bool write)
    {
        var steps = new JsonArray();
        static JsonObject Ok(int index) => new() { ["type"] = "ok", ["step"] = index };
        static JsonObject Argument(object? value) => value switch {
            null => new() { ["type"] = "null" },
            string s => new() { ["type"] = "text", ["value"] = s },
            long n => new() { ["type"] = "integer", ["value"] = n.ToString(CultureInfo.InvariantCulture) },
            _ => throw new InvalidDataException("Invalid Turso statement argument")
        };
        void Step(Statement query, JsonObject? condition)
        {
            var args = new JsonArray(query.Arguments.Select(v => (JsonNode)Argument(v)).ToArray());
            var stmt = new JsonObject { ["sql"] = query.Sql, ["args"] = args, ["want_rows"] = !write };
            var step = new JsonObject { ["stmt"] = stmt };
            if (condition != null) step["condition"] = condition;
            steps.Add((JsonNode)step);
        }
        Step(new(write ? "BEGIN IMMEDIATE" : "BEGIN"), null);
        foreach (var query in statements) Step(query, Ok(steps.Count - 1));
        if (write)
        {
            Step(new("COMMIT"), Ok(steps.Count - 1));
            Step(new("ROLLBACK"), new() { ["type"] = "and", ["conds"] = new JsonArray((JsonNode)Ok(0),
                (JsonNode)new JsonObject { ["type"] = "not", ["cond"] = Ok(steps.Count - 1) }) });
        }
        else Step(new("ROLLBACK"), Ok(0));
        var body = new JsonObject { ["requests"] = new JsonArray((JsonNode)new JsonObject { ["type"] = "batch", ["batch"] = new JsonObject { ["steps"] = steps } }) };
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(body, TursoJsonContext.Default.JsonObject);
        using var req = new HttpRequestMessage(HttpMethod.Post, new Uri(endpoint, "v2/pipeline")) { Content = new ByteArrayContent(bytes) };
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        if (!string.IsNullOrEmpty(token)) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        Sent += bytes.Length;
        using var reply = client.Send(req, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        reply.EnsureSuccessStatusCode();
        using var input = reply.Content.ReadAsStream(deadline.Token);
        using var counted = new CountingStream(input);
        using var doc = JsonDocument.ParseAsync(counted, new JsonDocumentOptions { MaxDepth = 128 }, deadline.Token).GetAwaiter().GetResult();
        Received += counted.Count;
        var result = doc.RootElement.GetProperty("results")[0];
        if (result.GetProperty("type").GetString() != "ok") throw new InvalidDataException("Turso rejected the publication batch");
        var batch = result.GetProperty("response").GetProperty("result");
        if (!batch.TryGetProperty("step_results", out var output) || output.ValueKind != JsonValueKind.Array ||
            !batch.TryGetProperty("step_errors", out var errors) || errors.ValueKind != JsonValueKind.Array ||
            output.GetArrayLength() != steps.Count || errors.GetArrayLength() != steps.Count)
            throw new InvalidDataException("Incomplete Turso batch response");
        int step = 0;
        foreach (var error in errors.EnumerateArray())
        {
            if (error.ValueKind != JsonValueKind.Null) throw new InvalidDataException($"Turso rejected publication query step {step}");
            step++;
        }
        // The final rollback step of a write only runs on failure. The
        // transaction, its statements, and its successful end must all have results.
        for (int i = 0; i <= statements.Count + 1; i++)
            if (output[i].ValueKind != JsonValueKind.Object)
                throw new InvalidDataException("Incomplete Turso batch response");
        static string? ReplicationIndex(JsonElement result) => result.TryGetProperty("replication_index", out var index) &&
            index.ValueKind is JsonValueKind.String or JsonValueKind.Number ? index.ToString() : null;
        if (write) return [];
        Revision = ReplicationIndex(batch) ?? ReplicationIndex(output[statements.Count]);
        return Enumerable.Range(1, statements.Count).Select(i => output[i].GetProperty("rows").Clone()).ToList();
    }

    internal static object Value(JsonElement cell) => cell.GetProperty("type").GetString() switch
    {
        "null" => DBNull.Value,
        "integer" => long.Parse(cell.GetProperty("value").GetString()!, CultureInfo.InvariantCulture),
        "text" => cell.GetProperty("value").GetString() ?? throw new InvalidDataException("Missing Turso text value"),
        _ => throw new InvalidDataException("Unexpected value in a publication record")
    };

    public void Dispose() => deadline.Dispose();

    private sealed class CountingStream(Stream source) : Stream
    {
        public long Count { get; private set; }
        public override bool CanRead => true;
        public override bool CanWrite => false;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => Count; set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = source.Read(buffer, offset, count);
            Count += read;
            return read;
        }
        public override int ReadByte()
        {
            int value = source.ReadByte();
            if (value >= 0) Count++;
            return value;
        }
        public override int Read(Span<byte> buffer)
        {
            int read = source.Read(buffer);
            Count += read;
            return read;
        }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancel = default)
        {
            int read = await source.ReadAsync(buffer, cancel).ConfigureAwait(false);
            Count += read;
            return read;
        }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
