// External tokens for the pinned tree-sitter-python grammar.
using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace TreeSitter.Grammars.Mehscan;

internal sealed class PythonScanner : IExternalScanner
{
    private const ushort Newline = 0, Indent = 1, Dedent = 2, StringStart = 3, StringContent = 4,
        EscapeInterpolation = 5, StringEnd = 6, CloseParen = 8, CloseBracket = 9, CloseBrace = 10, Except = 11;

    [Flags]
    private enum Delimiter : byte
    {
        SingleQuote = 1, DoubleQuote = 2, BackQuote = 4, Raw = 8, Format = 16, Triple = 32, Bytes = 64
    }

    private readonly List<ushort> indents = [0];
    private readonly List<Delimiter> delimiters = [];
    private bool insideInterpolatedString;

    public uint Serialize(Span<byte> buffer)
    {
        int count = Math.Min(delimiters.Count, byte.MaxValue);
        buffer[0] = insideInterpolatedString ? (byte)1 : (byte)0;
        buffer[1] = (byte)count;
        MemoryMarshal.AsBytes(CollectionsMarshal.AsSpan(delimiters)[..count]).CopyTo(buffer[2..]);
        int offset = count + 2;
        foreach (ushort indent in CollectionsMarshal.AsSpan(indents)[1..])
        {
            if (offset + sizeof(ushort) > buffer.Length) break;
            BinaryPrimitives.WriteUInt16LittleEndian(buffer[offset..], indent);
            offset += sizeof(ushort);
        }
        return (uint)offset;
    }

    public void Deserialize(ReadOnlySpan<byte> buffer)
    {
        delimiters.Clear();
        indents.Clear();
        indents.Add(0);
        insideInterpolatedString = !buffer.IsEmpty && buffer[0] != 0;
        if (buffer.IsEmpty) return;
        int count = buffer[1];
        delimiters.AddRange(MemoryMarshal.Cast<byte, Delimiter>(buffer.Slice(2, count)));
        for (int offset = count + 2; offset + sizeof(ushort) <= buffer.Length; offset += sizeof(ushort))
            indents.Add(BinaryPrimitives.ReadUInt16LittleEndian(buffer[offset..]));
    }

    public bool Scan(Lexer lexer, ReadOnlySpan<bool> valid)
    {
        bool recovering = valid[StringContent] && valid[Indent];
        if (delimiters.Count > 0 && !recovering)
        {
            Delimiter delimiter = delimiters[^1];
            if (valid[EscapeInterpolation] && Has(delimiter, Delimiter.Format) && lexer.Lookahead is '{' or '}')
            {
                lexer.MarkEnd();
                int brace = lexer.Lookahead;
                lexer.Advance(false);
                if (lexer.Lookahead != brace) return false;
                lexer.Advance(false);
                lexer.MarkEnd();
                return Emit(lexer, EscapeInterpolation);
            }
            if (valid[StringContent] && ScanContent(lexer, delimiter) is {} content) return content;
        }

        lexer.MarkEnd();
        bool foundLine = false;
        ushort width = 0;
        int firstCommentIndent = -1;
        bool allowComments = valid[Indent] || valid[Dedent] || valid[Newline] || valid[Except];
        while (true)
        {
            switch (lexer.Lookahead)
            {
                case '\n':
                    foundLine = true;
                    width = 0;
                    break;
                case ' ':
                    width++;
                    break;
                case '\t':
                    width += 8;
                    break;
                case '\r' or '\f':
                    width = 0;
                    break;
                case '#' when allowComments:
                    if (!foundLine) return false;
                    if (firstCommentIndent < 0) firstCommentIndent = width;
                    while (lexer.Lookahead is not (0 or '\n')) lexer.Advance(true);
                    width = 0;
                    break;
                case '\\':
                    lexer.Advance(true);
                    if (lexer.Lookahead == '\r') lexer.Advance(true);
                    if (lexer.Lookahead != '\n' && !lexer.Eof()) return false;
                    break;
                default:
                    if (lexer.Eof())
                    {
                        foundLine = true;
                        width = 0;
                    }
                    return ScanAfterTrivia(lexer, valid, recovering, foundLine, width, firstCommentIndent);
            }
            lexer.Advance(true);
        }
    }

    private bool ScanAfterTrivia(Lexer lexer, ReadOnlySpan<bool> valid, bool recovering, bool foundLine, ushort width, int firstCommentIndent)
    {
        if (foundLine)
        {
            ushort current = indents[^1];
            if (valid[Indent] && width > current)
            {
                indents.Add(width);
                return Emit(lexer, Indent);
            }
            bool withinBrackets = valid[CloseBrace] || valid[CloseParen] || valid[CloseBracket];
            bool startsString = valid[StringStart] && lexer.Lookahead is '\'' or '"' or '\u0060';
            if ((valid[Dedent] || !valid[Newline] && !startsString && !withinBrackets) &&
                width < current && !insideInterpolatedString && firstCommentIndent < current)
            {
                indents.RemoveAt(indents.Count - 1);
                return Emit(lexer, Dedent);
            }
            if (valid[Newline] && !recovering) return Emit(lexer, Newline);
        }
        return firstCommentIndent < 0 && valid[StringStart] && ScanStart(lexer);
    }

    private bool ScanStart(Lexer lexer)
    {
        Delimiter delimiter = 0;
        while (true)
        {
            var flag = lexer.Lookahead switch
            {
                'f' or 'F' or 't' or 'T' => Delimiter.Format,
                'r' or 'R' => Delimiter.Raw,
                'b' or 'B' => Delimiter.Bytes,
                _ => (Delimiter)0
            };
            if (flag == 0 && lexer.Lookahead is not ('u' or 'U')) break;
            delimiter |= flag;
            lexer.Advance(false);
        }
        int quote = lexer.Lookahead;
        var quoteFlag = quote switch
        {
            '\'' => Delimiter.SingleQuote,
            '"' => Delimiter.DoubleQuote,
            '\u0060' => Delimiter.BackQuote,
            _ => (Delimiter)0
        };
        if (quoteFlag == 0) return false;
        delimiter |= quoteFlag;
        lexer.Advance(false);
        lexer.MarkEnd();
        if (quoteFlag != Delimiter.BackQuote && lexer.Lookahead == quote)
        {
            lexer.Advance(false);
            if (lexer.Lookahead == quote)
            {
                lexer.Advance(false);
                lexer.MarkEnd();
                delimiter |= Delimiter.Triple;
            }
        }
        delimiters.Add(delimiter);
        insideInterpolatedString = Has(delimiter, Delimiter.Format);
        return Emit(lexer, StringStart);
    }

    private bool? ScanContent(Lexer lexer, Delimiter delimiter)
    {
        int quote = Has(delimiter, Delimiter.SingleQuote) ? '\'' :
            Has(delimiter, Delimiter.DoubleQuote) ? '"' : '\u0060';
        bool triple = Has(delimiter, Delimiter.Triple);
        bool hasContent = false;
        while (lexer.Lookahead != 0)
        {
            if (Has(delimiter, Delimiter.Format) && lexer.Lookahead is '{' or '}')
                return EndContentBeforeBoundary(lexer, hasContent);

            if (lexer.Lookahead == '\\')
            {
                if (Has(delimiter, Delimiter.Raw))
                {
                    lexer.Advance(false);
                    if (lexer.Lookahead == quote || lexer.Lookahead == '\\') lexer.Advance(false);
                    if (lexer.Lookahead == '\r') lexer.Advance(false);
                    if (lexer.Lookahead == '\n') lexer.Advance(false);
                    continue;
                }
                lexer.MarkEnd();
                if (!Has(delimiter, Delimiter.Bytes)) return hasContent && Emit(lexer, StringContent);
                lexer.Advance(false);
                if (lexer.Lookahead is not ('N' or 'u' or 'U')) return hasContent && Emit(lexer, StringContent);
                lexer.Advance(false);
            }
            else if (lexer.Lookahead == quote)
            {
                if (!triple) return hasContent ? EndContentBeforeBoundary(lexer, true) : ScanEnd(lexer);
                lexer.MarkEnd();
                lexer.Advance(false);
                if (lexer.Lookahead == quote)
                {
                    lexer.Advance(false);
                    if (lexer.Lookahead == quote) return hasContent ? Emit(lexer, StringContent) : ScanEnd(lexer);
                }
                lexer.MarkEnd();
                return Emit(lexer, StringContent);
            }
            else if (lexer.Lookahead == '\n' && hasContent && !triple) return false;
            lexer.Advance(false);
            hasContent = true;
        }
        return null;
    }

    private bool ScanEnd(Lexer lexer)
    {
        lexer.Advance(false);
        lexer.MarkEnd();
        delimiters.RemoveAt(delimiters.Count - 1);
        insideInterpolatedString = false;
        return Emit(lexer, StringEnd);
    }

    private static bool EndContentBeforeBoundary(Lexer lexer, bool hasContent)
    {
        lexer.MarkEnd();
        return hasContent && Emit(lexer, StringContent);
    }

    private static bool Has(Delimiter delimiter, Delimiter flag) => (delimiter & flag) != 0;

    private static bool Emit(Lexer lexer, ushort token)
    {
        lexer.ResultSymbol = token;
        return true;
    }
}
