using System.Net.Http.Headers;
using System.Text;

namespace Mehscan.Turso;

internal sealed partial class TursoSession
{
    // Turso /pull-updates uses length-delimited protobuf messages. An empty request
    // asks for all pages. A client revision requests pages changed since that revision.
    internal string? DownloadSnapshot(string destination, string? previous = null, Action<string>? restore = null)
    {
        byte[] request = [];
        if (previous != null)
        {
            using var message = new MemoryStream();
            using var writer = new BinaryWriter(message, Encoding.UTF8, true);
            writer.Write((byte)26);
            writer.Write(previous); // BinaryWriter strings use a varint UTF-8 byte count.
            request = message.ToArray();
        }
        Sent += request.Length;
        using var req = new HttpRequestMessage(HttpMethod.Post, new Uri(endpoint, "pull-updates")) { Content = new ByteArrayContent(request) };
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/protobuf");
        if (!string.IsNullOrEmpty(token)) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var reply = client.Send(req, HttpCompletionOption.ResponseHeadersRead, Cancellation);
        reply.EnsureSuccessStatusCode();
        using var input = new BufferedStream(reply.Content.ReadAsStream(Cancellation));
        using var counted = new CountingStream(input);
        try { return ReadPageSnapshot(counted, destination, previous, restore); }
        finally { Received += counted.Count; }
    }

    internal static string? ReadPageSnapshot(Stream input, string destination, string? previous, Action<string>? restore)
    {
        byte[] buffer = new byte[64 * 1024];
        ReadOnlySpan<byte> header = Message(input, buffer);
        string? revision = null;
        long size = 0;
        bool raw = false;
        bool replace = false;
        while (!header.IsEmpty)
        {
            var field = ProtoField(ref header, out long number, out var data);
            switch (field)
            {
                case 10: revision = Encoding.UTF8.GetString(data); break;
                case 16: size = number; break;
                case 26: raw = true; break;
                case 34: throw new InvalidDataException("Expected raw Turso snapshot pages");
                case 40 when number != 0:
                case 64 when number > 1: throw new InvalidDataException("This replica uses Turso logical synchronization");
                case 48:
                    if (number > 1) throw new InvalidDataException("Unknown Turso page update mode");
                    replace = number == 1;
                    break;
            }
        }
        if (string.IsNullOrEmpty(revision) || !raw || size is < 0 or > 0xfffffffeL) throw new InvalidDataException("Invalid Turso page snapshot header");
        if (!replace && revision == previous) return null;

        bool incremental = previous != null && !replace;
        if (incremental)
        {
            if (restore == null) throw new InvalidDataException("A Turso page update requires its previous page image");
            restore(destination);
        }
        using var file = new FileStream(destination, incremental ? FileMode.Open : FileMode.CreateNew, FileAccess.Write, FileShare.None);
        if (file.Length % TursoReplica.PageSize != 0) throw new InvalidDataException("Invalid previous Turso page image");
        long existingPages = file.Length / TursoReplica.PageSize;
        long appended = 0;
        var seen = new HashSet<long>();
        while (true)
        {
            ReadOnlySpan<byte> message = Message(input, buffer);
            if (message.IsEmpty) break;
            long index = 0;
            int length = message.Length, pageStart = -1;
            while (!message.IsEmpty)
            {
                var field = ProtoField(ref message, out long number, out var data);
                if (field == 8) index = number;
                if (field == 18)
                {
                    if (data.Length != TursoReplica.PageSize) throw new InvalidDataException("Invalid Turso page size");
                    pageStart = length - message.Length - data.Length;
                }
            }
            if (pageStart < 0 || index < 0 || index >= size || !seen.Add(index)) throw new InvalidDataException("Invalid or duplicate Turso snapshot page");
            if (index >= existingPages) appended++;
            file.Position = index * TursoReplica.PageSize;
            file.Write(buffer.AsSpan(pageStart, TursoReplica.PageSize));
        }
        if (appended != Math.Max(0, size - existingPages) || incremental && seen.Count == 0)
            throw new InvalidDataException("Incomplete Turso snapshot");
        file.SetLength(size * TursoReplica.PageSize);
        file.Flush(flushToDisk: true);
        return revision;
    }

    private static Span<byte> Message(Stream input, byte[] buffer)
    {
        int value = input.ReadByte();
        if (value == -1) return [];
        int length = value & 127;
        for (int shift = 7; (value & 128) != 0; shift += 7)
        {
            value = input.ReadByte();
            if (value < 0 || shift > 21) throw new InvalidDataException("Invalid Turso message size");
            length |= (value & 127) << shift;
        }
        if (length < 1 || length > buffer.Length) throw new InvalidDataException("Invalid Turso page message");
        var message = buffer.AsSpan(0, length);
        input.ReadExactly(message);
        return message;
    }

    private static int ProtoField(ref ReadOnlySpan<byte> message, out long number, out ReadOnlySpan<byte> data)
    {
        long rawTag = Varint(ref message);
        if (rawTag is < 8 or > int.MaxValue) throw new InvalidDataException("Invalid Turso protobuf tag");
        int tag = (int)rawTag;
        number = 0;
        data = default;
        int length;
        switch (tag & 7)
        {
            case 0: number = Varint(ref message); return tag;
            case 1: length = 8; break;
            case 2:
                long size = Varint(ref message);
                if (size > message.Length) throw new InvalidDataException("Truncated Turso protobuf field");
                length = (int)size;
                break;
            case 5: length = 4; break;
            default: throw new InvalidDataException("Invalid Turso protobuf field");
        }
        if ((uint)length > (uint)message.Length) throw new InvalidDataException("Truncated Turso message");
        data = message[..length];
        message = message[length..];
        return tag;
    }

    private static long Varint(ref ReadOnlySpan<byte> message)
    {
        long result = 0;
        for (int shift = 0; !message.IsEmpty && shift < 63; shift += 7)
        {
            int next = message[0];
            message = message[1..];
            result |= (long)(next & 127) << shift;
            if ((next & 128) == 0) return result;
        }
        throw new InvalidDataException("Invalid Turso protobuf integer");
    }
}
