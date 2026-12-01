using System.Net;
using System.Text;
using System.Text.Json;

namespace Mehscan.Turso.Tests;

public sealed class TursoSessionTests
{
    [Fact]
    public void DownloadSnapshotSendsThePreviousRevisionAndSkipsAnUnchangedImage()
    {
        using var files = new TestDirectory();
        string destination = Path.Combine(files.Root, "replica.db");
        const string revision = "r1";
        byte[] reply = Convert.FromHexString("080A02723110011A00");
        using var client = new HttpClient(new Handler(request =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal(new Uri("https://sync.example.test/project/pull-updates"), request.RequestUri);
            Assert.Equal("fixture-token", request.Headers.Authorization?.Parameter);
            Assert.Equal("application/protobuf", request.Content?.Headers.ContentType?.MediaType);
            using var body = new MemoryStream();
            request.Content!.ReadAsStream().CopyTo(body);
            Assert.Equal<byte>([0x1A, 0x02, (byte)'r', (byte)'1'], body.ToArray());
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(reply) };
        }));
        using var session = new TursoSession("turso://sync.example.test/project", "fixture-token", client: client);

        Assert.Null(session.DownloadSnapshot(destination, revision, _ =>
            throw new InvalidOperationException("An unchanged replica needs no page image")));
        Assert.False(File.Exists(destination));
        Assert.Equal(4L, session.Sent);
        Assert.Equal(reply.Length, session.Received);
    }

    [Fact]
    public void QueryUsesOneReadTransactionAndDecodesTheExactValues()
    {
        const string reply = """
            {"results":[{"type":"ok","response":{"result":{
              "step_results":[{},{"rows":[[{"type":"integer","value":"-9223372036854775808"},
                {"type":"text","value":"café"},{"type":"null"}]],"replication_index":41},{}],
              "step_errors":[null,null,null],"replication_index":"r42"
            }}}]}
            """;
        using var client = new HttpClient(new Handler(request =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal(new Uri("https://sync.example.test/project/v2/pipeline"), request.RequestUri);
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.Equal("fixture-token", request.Headers.Authorization?.Parameter);
            Assert.Equal("application/json", request.Content?.Headers.ContentType?.MediaType);
            var steps = Steps(request);
            Assert.Equal(["BEGIN", "SELECT ?1,?2,?3", "ROLLBACK"], Statements(steps));
            Assert.All(steps.EnumerateArray(), step => Assert.True(step.GetProperty("stmt").GetProperty("want_rows").GetBoolean()));
            AssertOk(steps[1].GetProperty("condition"), 0);
            AssertOk(steps[2].GetProperty("condition"), 0);
            var args = steps[1].GetProperty("stmt").GetProperty("args");
            Assert.Equal("integer", args[0].GetProperty("type").GetString());
            Assert.Equal("-9223372036854775808", args[0].GetProperty("value").GetString());
            Assert.Equal("text", args[1].GetProperty("type").GetString());
            Assert.Equal("café", args[1].GetProperty("value").GetString());
            Assert.Equal("null", args[2].GetProperty("type").GetString());
            return Response(reply);
        }));
        using var session = new TursoSession("turso://sync.example.test/project", "fixture-token", client: client);

        var row = Assert.Single(session.Query([new("SELECT ?1,?2,?3", long.MinValue, "café", null)]))[0];
        Assert.Equal(long.MinValue, TursoSession.Value(row[0]));
        Assert.Equal("café", TursoSession.Value(row[1]));
        Assert.Same(DBNull.Value, TursoSession.Value(row[2]));
        Assert.Equal("r42", session.Revision);
        Assert.True(session.Sent > 0);
        Assert.Equal(Encoding.UTF8.GetByteCount(reply), session.Received);
    }

    [Fact]
    public void CommitRunsOnlyAfterAllWritesAndRollsBackOnFailure()
    {
        const string reply = """
            {"results":[{"type":"ok","response":{"result":{
              "step_results":[{},{},{},{},null],"step_errors":[null,null,null,null,null]
            }}}]}
            """;
        using var client = new HttpClient(new Handler(request =>
        {
            Assert.Null(request.Headers.Authorization);
            var steps = Steps(request);
            Assert.Equal(["BEGIN IMMEDIATE", "INSERT INTO messages VALUES (?1)", "UPDATE cursor SET id=?1", "COMMIT", "ROLLBACK"],
                Statements(steps));
            Assert.False(steps[0].TryGetProperty("condition", out _));
            AssertOk(steps[1].GetProperty("condition"), 0);
            AssertOk(steps[2].GetProperty("condition"), 1);
            AssertOk(steps[3].GetProperty("condition"), 2);
            var rollback = steps[4].GetProperty("condition");
            Assert.Equal("and", rollback.GetProperty("type").GetString());
            var conditions = rollback.GetProperty("conds");
            Assert.Equal(2, conditions.GetArrayLength());
            AssertOk(conditions[0], 0);
            Assert.Equal("not", conditions[1].GetProperty("type").GetString());
            AssertOk(conditions[1].GetProperty("cond"), 3);
            Assert.All(steps.EnumerateArray(), step => Assert.False(step.GetProperty("stmt").GetProperty("want_rows").GetBoolean()));
            return Response(reply);
        }));
        using var session = new TursoSession("http://127.0.0.1", "fixture-token", client: client);

        session.Commit([new("INSERT INTO messages VALUES (?1)", "message"), new("UPDATE cursor SET id=?1", 7L)]);
    }

    [Fact]
    public void StatementErrorRejectsBatchEvenAfterSuccessfulRollback()
    {
        const string reply = """
            {"results":[{"type":"ok","response":{"result":{
              "step_results":[{},null,null,{}],
              "step_errors":[null,{"code":"SQLITE_CONSTRAINT","message":"constraint failed"},null,null]
            }}}]}
            """;
        using var client = new HttpClient(new Handler(_ => Response(reply)));
        using var session = new TursoSession("http://127.0.0.1", null, client: client);

        var error = Assert.Throws<InvalidDataException>(() => session.Commit([new("INSERT INTO messages VALUES ('sample')")]));
        Assert.Equal("Turso rejected publication query step 1", error.Message);
    }

    [Theory]
    [InlineData("""{"step_results":[{},{},{},null],"step_errors":[]}""")]
    [InlineData("""{"step_results":[{},{},null,null],"step_errors":[null,null,null,null]}""")]
    [InlineData("""{"step_results":[{},{},{},null]}""")]
    public void CommitRejectsIncompleteAcknowledgements(string batch)
    {
        string reply = """
            {"results":[{"type":"ok","response":{"result":
            """ + batch + "}}]}";
        using var client = new HttpClient(new Handler(_ => Response(reply)));
        using var session = new TursoSession("http://127.0.0.1", null, client: client);

        var error = Assert.Throws<InvalidDataException>(() => session.Commit([new("INSERT INTO messages VALUES ('sample')")]));
        Assert.Equal("Incomplete Turso batch response", error.Message);
    }

    private static HttpResponseMessage Response(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static JsonElement Steps(HttpRequestMessage request)
    {
        using var document = JsonDocument.Parse(request.Content!.ReadAsStream());
        return document.RootElement.GetProperty("requests")[0].GetProperty("batch").GetProperty("steps").Clone();
    }

    private static IEnumerable<string?> Statements(JsonElement steps) =>
        steps.EnumerateArray().Select(step => step.GetProperty("stmt").GetProperty("sql").GetString());

    private static void AssertOk(JsonElement condition, int step)
    {
        Assert.Equal("ok", condition.GetProperty("type").GetString());
        Assert.Equal(step, condition.GetProperty("step").GetInt32());
    }

    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) => respond(request);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }
}
