using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Buffers.Binary;

namespace TreeSitter.Grammars.Mehscan;

internal sealed class GrammarTableReader(string name) : IDisposable
{
    private readonly GZipStream input = new(typeof(GrammarTableReader).Assembly.GetManifestResourceStream($"grammar/{name}.tables.gz")
        ?? throw new InvalidDataException($"Missing grammar tables for {name}"), CompressionMode.Decompress);

    private T[] Read<T>() where T : unmanaged
    {
        Span<byte> size = stackalloc byte[4];
        input.ReadExactly(size);
        var values = GC.AllocateUninitializedArray<T>(BinaryPrimitives.ReadInt32LittleEndian(size));
        input.ReadExactly(MemoryMarshal.AsBytes(values.AsSpan()));
        return values;
    }

    internal byte[] ReadBytes() => Read<byte>();
    internal ushort[] ReadUInt16s()
    {
        var values = Read<ushort>();
        if (!BitConverter.IsLittleEndian) BinaryPrimitives.ReverseEndianness(values, values);
        return values;
    }
    internal uint[] ReadUInt32s()
    {
        var values = Read<uint>();
        if (!BitConverter.IsLittleEndian) BinaryPrimitives.ReverseEndianness(values, values);
        return values;
    }
    public void Dispose() => input.Dispose();
}
