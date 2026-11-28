using System.Net.Http.Headers;
using System.Text;

namespace Mehscan;

internal sealed partial class TursoSession
{
    // Turso /pull-updates uses length-delimited protobuf messages. An empty request
    // asks for a complete page snapshot at a single server revision, with raw encoding.
    internal string DownloadSnapshot(string? destination, string? previous = null)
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
        using var reply = Client.Send(req, HttpCompletionOption.ResponseHeadersRead, Cancellation);
        reply.EnsureSuccessStatusCode();
        using var input = new BufferedStream(reply.Content.ReadAsStream(Cancellation));
        using var counted = new CountingStream(input);
        byte[] buffer = new byte[64 * 1024];
        ReadOnlySpan<byte> header = Message(counted, buffer);
        string? revision = null;
        long size = 0;
        bool raw = false;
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
            }
        }
        if (string.IsNullOrEmpty(revision) || !raw || size is < 0 or > 0xfffffffeL) throw new InvalidDataException("Invalid Turso page snapshot header");
        if (destination == null) { Received += counted.Count; return revision; }
        using var file = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        var seen = new HashSet<long>();
        while (true)
        {
            ReadOnlySpan<byte> message = Message(counted, buffer);
            if (message.IsEmpty) break;
            long index = 0;
            int length = message.Length, pageStart = -1;
            while (!message.IsEmpty)
            {
                var field = ProtoField(ref message, out long number, out var data);
                if (field == 8) index = number;
                if (field == 18)
                {
                    if (data.Length != 4096) throw new InvalidDataException("Invalid Turso page size");
                    pageStart = length - message.Length - data.Length;
                }
            }
            if (pageStart < 0 || index < 0 || index >= size || !seen.Add(index)) throw new InvalidDataException("Invalid or duplicate Turso snapshot page");
            file.Position = index * 4096;
            file.Write(buffer.AsSpan(pageStart, 4096));
        }
        if (seen.Count != size) throw new InvalidDataException("Incomplete Turso snapshot");
        file.Flush(flushToDisk: true);
        Received += counted.Count;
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
