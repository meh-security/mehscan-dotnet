using System.Buffers;
using System.Text;
using Microsoft.Data.Sqlite;

namespace Mehscan.Turso;

// Turso sync v2 records the inserted row as a SQLite record. Insert the row and its change
// into the same transaction so SDK clients can replay it, including after a failed push.
internal sealed class TursoChangeLog(SqliteCommand command)
{
    private long? transactionId;
    private long time;

    internal bool Insert(string table, params object?[] values)
    {
        command.Parameters.Clear();
        string[] names = new string[values.Length];
        for (int i = 0; i < values.Length; i++)
        {
            names[i] = "$v" + i;
            command.Parameters.AddWithValue(names[i], values[i] ?? DBNull.Value);
        }
        command.CommandText = $"INSERT INTO {table} VALUES ({string.Join(',', names)}) ON CONFLICT DO NOTHING RETURNING rowid";
        if (command.ExecuteScalar() is not long rowId) return false;
        if (transactionId == null)
        {
            command.CommandText = "SELECT COALESCE(MAX(change_txn_id),0)+1 FROM turso_cdc";
            transactionId = (long)command.ExecuteScalar()!;
            time = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        }
        command.CommandText = """
            INSERT INTO turso_cdc(change_time,change_txn_id,change_type,table_name,id,"after")
            VALUES ($time,$txn,1,$table,$row,$record)
            """;
        command.Parameters.Clear();
        command.Parameters.AddWithValue("$time", time);
        command.Parameters.AddWithValue("$txn", transactionId);
        command.Parameters.AddWithValue("$table", table);
        command.Parameters.AddWithValue("$row", rowId);
        command.Parameters.AddWithValue("$record", Encode(values));
        command.ExecuteNonQuery();
        return true;
    }

    internal void Finish()
    {
        if (transactionId == null) return;
        command.CommandText = "INSERT INTO turso_cdc(change_time,change_txn_id,change_type) VALUES ($time,$txn,2)";
        command.Parameters.Clear();
        command.Parameters.AddWithValue("$time", time);
        command.Parameters.AddWithValue("$txn", transactionId);
        command.ExecuteNonQuery();
    }

    private static byte[] Encode(object?[] values)
    {
        var types = new ArrayBufferWriter<byte>();
        var payload = new ArrayBufferWriter<byte>();
        foreach (object? value in values)
        {
            switch (value)
            {
                case null: Varint(types, 0); break;
                case string text:
                    int length = Encoding.UTF8.GetByteCount(text);
                    Varint(types, 13 + 2L * length);
                    payload.Advance(Encoding.UTF8.GetBytes(text, payload.GetSpan(length)));
                    break;
                case long number:
                    if (number is 0 or 1) { Varint(types, 8 + number); break; }
                    int type = number is >= sbyte.MinValue and <= sbyte.MaxValue ? 1 :
                        number is >= short.MinValue and <= short.MaxValue ? 2 :
                        number is >= -8388608 and <= 8388607 ? 3 :
                        number is >= int.MinValue and <= int.MaxValue ? 4 :
                        number is >= -140737488355328L and <= 140737488355327L ? 5 : 6;
                    Varint(types, type);
                    int width = type switch { 5 => 6, 6 => 8, _ => type };
                    var field = payload.GetSpan(width);
                    for (int i = width - 1; i >= 0; i--) { field[i] = (byte)number; number >>= 8; }
                    payload.Advance(width);
                    break;
                default: throw new InvalidDataException("Unexpected publication field type");
            }
        }
        // Publication rows have at most nine fields, even with five-byte text length varints.
        int header = types.WrittenCount + 1;
        if (header >= 128) throw new InvalidDataException("Unexpected publication record header");
        byte[] record = new byte[checked(header + payload.WrittenCount)];
        record[0] = (byte)header;
        types.WrittenSpan.CopyTo(record.AsSpan(1));
        payload.WrittenSpan.CopyTo(record.AsSpan(header));
        return record;
    }

    private static void Varint(ArrayBufferWriter<byte> writer, long n)
    {
        Span<byte> bytes = stackalloc byte[10];
        int i = bytes.Length;
        bytes[--i] = (byte)(n & 127);
        while ((n >>= 7) != 0) bytes[--i] = (byte)((n & 127) | 128);
        writer.Write(bytes[i..]);
    }
}
