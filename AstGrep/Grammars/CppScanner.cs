// External tokens for tree-sitter-cpp 0.23.4.
using System.Runtime.InteropServices;

namespace TreeSitter.Grammars.Mehscan;

internal sealed class CppScanner : IExternalScanner
{
    private const ushort Delimiter = 0, Content = 1;
    private readonly int[] delimiter = new int[16];
    private int length;

    public uint Serialize(Span<byte> buffer)
    {
        var state = MemoryMarshal.AsBytes(delimiter.AsSpan(0, length));
        state.CopyTo(buffer);
        return (uint)state.Length;
    }

    public void Deserialize(ReadOnlySpan<byte> buffer)
    {
        var state = MemoryMarshal.Cast<byte, int>(buffer);
        state.CopyTo(delimiter);
        length = state.Length;
    }

    public bool Scan(Lexer lexer, ReadOnlySpan<bool> valid)
    {
        if (valid[Delimiter] == valid[Content]) return false;
        if (valid[Delimiter])
        {
            lexer.ResultSymbol = Delimiter;
            return ScanDelimiter(lexer);
        }
        lexer.ResultSymbol = Content;
        return ScanContent(lexer);
    }

    private bool ScanDelimiter(Lexer lexer)
    {
        if (length != 0)
        {
            for (int i = 0; i < length; i++)
            {
                if (lexer.Lookahead != delimiter[i]) return false;
                lexer.Advance(false);
            }
            length = 0;
            return true;
        }

        while (length < delimiter.Length && !lexer.Eof() && lexer.Lookahead is not ('\\' or ' ' or >= 9 and <= 13))
        {
            if (lexer.Lookahead == '(') return length != 0;
            delimiter[length++] = lexer.Lookahead;
            lexer.Advance(false);
        }
        return false;
    }

    private bool ScanContent(Lexer lexer)
    {
        int progress = -1;
        while (!lexer.Eof())
        {
            int next = lexer.Lookahead;
            if (progress != -1)
            {
                if (progress == length && next == '"') return true;
                progress = progress < length && next == delimiter[progress] ? progress + 1 : -1;
            }
            if (progress == -1 && next == ')')
            {
                lexer.MarkEnd();
                progress = 0;
            }
            lexer.Advance(false);
        }
        lexer.MarkEnd();
        return true;
    }
}
