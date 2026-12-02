using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace Mehscan.Turso.Tests;

public sealed class TursoChangeLogTests
{
    [Theory]
    [InlineData(0L, "0208")]
    [InlineData(1L, "0209")]
    [InlineData(-128L, "020180")]
    [InlineData(128L, "02020080")]
    [InlineData(8_388_607L, "02037FFFFF")]
    [InlineData(8_388_608L, "020400800000")]
    [InlineData(2_147_483_648L, "0205000080000000")]
    [InlineData(long.MinValue, "02068000000000000000")]
    public void IntegersUseTheSqliteRecordSerialTypeAndByteOrder(long value, string expectedHex)
    {
        using var db = CreateDatabase("CREATE TABLE messages(value INTEGER)");
        using var cmd = db.CreateCommand();
        using var transaction = db.BeginTransaction();
        cmd.Transaction = transaction;
        var changes = new TursoChangeLog(cmd);

        Assert.True(changes.Insert("messages", value));
        changes.Finish();

        Assert.Equal(Convert.FromHexString(expectedHex), RecordedBytes(cmd));
    }

    [Fact]
    public void RecordsEncodeUtf8NullsAndMultiByteSerialTypes()
    {
        using var db = CreateDatabase("CREATE TABLE messages(label TEXT, body TEXT, note TEXT)");
        using var cmd = db.CreateCommand();
        using var transaction = db.BeginTransaction();
        cmd.Transaction = transaction;
        var changes = new TursoChangeLog(cmd);

        Assert.True(changes.Insert("messages", "k", "é🌱", null));
        Assert.True(changes.Insert("messages", "k", new string('x', 64), null));
        changes.Finish();

        Assert.Equal(Convert.FromHexString("040F19006BC3A9F09F8CB1"), RecordedBytes(cmd));
        var second = RecordedBytes(cmd, 2);
        Assert.Equal<byte>([5, 15, 0x81, 0x0D, 0, (byte)'k'], second[..6]);
        Assert.Equal(Enumerable.Repeat((byte)'x', 64), second[6..]);
    }

    [Fact]
    public void DuplicateOnlyTransactionCreatesNoChangeOrCommitRecord()
    {
        using var db = CreateDatabase("CREATE TABLE messages(id TEXT PRIMARY KEY, body TEXT)");
        using var cmd = db.CreateCommand();
        using (var transaction = db.BeginTransaction())
        {
            cmd.Transaction = transaction;
            var changes = new TursoChangeLog(cmd);
            Assert.True(changes.Insert("messages", "one", "first"));
            Assert.True(changes.Insert("messages", "two", "second"));
            changes.Finish();
            transaction.Commit();
        }
        using (var transaction = db.BeginTransaction())
        {
            cmd.Transaction = transaction;
            var changes = new TursoChangeLog(cmd);
            Assert.False(changes.Insert("messages", "one", "replacement"));
            changes.Finish();
            transaction.Commit();
        }
        cmd.Transaction = null;
        cmd.Parameters.Clear();
        cmd.CommandText = "SELECT body FROM messages WHERE id='one'";
        Assert.Equal("first", cmd.ExecuteScalar());
        cmd.CommandText = "SELECT change_txn_id,change_type,id FROM turso_cdc ORDER BY change_id";
        using var rows = cmd.ExecuteReader();
        var log = new List<(long Transaction, long Type, long? RowId)>();
        while (rows.Read())
            log.Add((rows.GetInt64(0), rows.GetInt64(1), rows.IsDBNull(2) ? null : rows.GetInt64(2)));
        Assert.Equal([(1L, 1L, (long?)1), (1L, 1L, (long?)2), (1L, 2L, (long?)null)], log);
    }

    [Fact]
    public void RollingBackTheCallerTransactionRemovesRowsAndChangeRecords()
    {
        using var db = CreateDatabase("CREATE TABLE messages(body TEXT)");
        using var cmd = db.CreateCommand();
        using (var transaction = db.BeginTransaction())
        {
            cmd.Transaction = transaction;
            var changes = new TursoChangeLog(cmd);
            Assert.True(changes.Insert("messages", "pending"));
            changes.Finish();
            transaction.Rollback();
        }
        cmd.Transaction = null;
        cmd.Parameters.Clear();
        cmd.CommandText = "SELECT count(*) FROM messages";
        Assert.Equal(0L, cmd.ExecuteScalar());
        cmd.CommandText = "SELECT count(*) FROM turso_cdc";
        Assert.Equal(0L, cmd.ExecuteScalar());
    }

    [Fact]
    public void PendingChangesRespectAcknowledgementAndSkipSyncBookkeeping()
    {
        using var db = CreateDatabase("CREATE TABLE messages(body TEXT)");
        using var cmd = db.CreateCommand();
        cmd.CommandText = """
            INSERT INTO turso_cdc(change_id, change_txn_id, change_type, table_name)
            VALUES (1,1,1,'messages'), (2,1,2,NULL), (3,2,1,'messages'),
                   (4,2,1,'sqlite_schema'), (5,2,1,'turso_sync_last_change_id'),
                   (6,2,1,'turso_cdc'), (7,2,1,'turso_cdc_version'),
                   (8,2,1,'sqlite_sequence'), (9,2,1,'__turso_internal_metadata'), (10,2,2,NULL);
            """;
        cmd.ExecuteNonQuery();
        using var initial = JsonDocument.Parse("""{"last_pushed_change_id_hint":0,"client_unique_id":"client"}""");
        Assert.Equal(3L, TursoReplica.PendingChanges(cmd, initial.RootElement));

        var metadata = TursoReplica.WithPushAcknowledgement(initial.RootElement, generation: 3, floor: 0, last: 1);
        using var acknowledged = JsonDocument.Parse(metadata.ToJsonString());
        Assert.Equal("client", acknowledged.RootElement.GetProperty("client_unique_id").GetString());
        Assert.Equal(3L, acknowledged.RootElement.GetProperty("last_pushed_pull_gen_hint").GetInt64());
        Assert.Equal(2L, TursoReplica.PendingChanges(cmd, acknowledged.RootElement));

        metadata = TursoReplica.WithPushAcknowledgement(acknowledged.RootElement, generation: 3, floor: 1, last: 4);
        using var complete = JsonDocument.Parse(metadata.ToJsonString());
        Assert.Equal(1L, complete.RootElement.GetProperty("last_pushed_replay_floor_change_id_hint").GetInt64());
        Assert.Equal(0L, TursoReplica.PendingChanges(cmd, complete.RootElement));
    }

    private static SqliteConnection CreateDatabase(string schema)
    {
        var db = new SqliteConnection("Data Source=:memory:;Pooling=False");
        db.Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = schema;
        cmd.ExecuteNonQuery();
        Assert.Equal(0L, TursoReplica.InitializeChangeLog(cmd));
        return db;
    }

    private static byte[] RecordedBytes(SqliteCommand cmd, long id = 1)
    {
        cmd.CommandText = """SELECT "after" FROM turso_cdc WHERE change_id=$id""";
        cmd.Parameters.Clear();
        cmd.Parameters.AddWithValue("$id", id);
        return Assert.IsType<byte[]>(cmd.ExecuteScalar());
    }
}
