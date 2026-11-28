using Microsoft.Win32.SafeHandles;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Mehscan;

internal sealed record JournalRecord(string Operation, string Root, Dictionary<string, string> Arguments,
    long ElapsedMs, string Status,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] JsonElement? Output,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? Error);

internal sealed partial class QueryJournal(string path, string operation, string root, Dictionary<string, string> arguments)
{
    private readonly long started = Stopwatch.GetTimestamp();

    public void Append(JsonElement? output, string? error)
    {
        var record = new JournalRecord(operation, root, arguments, (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds,
            error == null ? "ok" : "error", output, error);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(record, JournalContext.Default.JournalRecord);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        using var stream = OpenShared();
        // Rust fs2 uses flock on Unix and a mandatory byte-range lock on Windows.
        if (OperatingSystem.IsWindows())
        {
            while (true)
            {
                try { stream.Lock(0, long.MaxValue); break; }
                catch (IOException e) when ((e.HResult & 0xffff) == 33) { Thread.Sleep(10); }
            }
        }
        else
        {
            while (flock(stream.SafeFileHandle, 2) != 0)
            {
                int errno = Marshal.GetLastPInvokeError();
                if (errno != 4) throw new IOException($"Could not lock query journal (errno {errno})");
            }
        }
        stream.Seek(0, SeekOrigin.End);
        stream.Write(json);
        stream.WriteByte((byte)'\n');
        // Disposal flushes the record and releases the lock.
    }

    private FileStream OpenShared()
    {
        while (true)
        {
            try { return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite); }
            catch (IOException e) when ((e.HResult & 0xffff) is 11 or 32 or 35)
            {
                // On Unix the runtime can take a shared flock during open.
                // A concurrent Rust or .NET writer can already hold it exclusively.
                Thread.Sleep(10);
            }
        }
    }

    [LibraryImport("libc", SetLastError = true)]
    private static partial int flock(SafeFileHandle file, int operation);
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower)]
[JsonSerializable(typeof(JournalRecord))]
internal partial class JournalContext : JsonSerializerContext;
