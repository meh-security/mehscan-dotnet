// External tokens for the pinned tree-sitter-rust grammar (MIT).
using System.Text;

namespace TreeSitter.Grammars.Mehscan;

internal sealed class RustScanner : IExternalScanner
{
    private const ushort StringContent = 0, StringClose = 1, RawStart = 2, RawContent = 3, RawEnd = 4, Float = 5,
        OuterDoc = 6, InnerDoc = 7, BlockContent = 8, LineDoc = 9, Error = 10;

    private byte openingHashes;

    public uint Serialize(Span<byte> buffer)
    {
        buffer[0] = openingHashes;
        return 1;
    }

    public void Deserialize(ReadOnlySpan<byte> buffer) => openingHashes = buffer.Length == 1 ? buffer[0] : (byte)0;

    public bool Scan(Lexer lexer, ReadOnlySpan<bool> valid)
    {
        if (valid[Error]) return false;
        if (valid[BlockContent] || valid[InnerDoc] || valid[OuterDoc]) return BlockComment(lexer, valid);
        if (valid[StringContent] && !valid[Float])
        {
            bool hasContent = false;
            while (lexer.Lookahead is not ('"' or '\\'))
            {
                if (lexer.Eof()) return false;
                hasContent = true;
                lexer.Advance(false);
            }
            if (hasContent) return Emit(lexer, StringContent, mark: true);
        }
        if (valid[StringClose] && lexer.Lookahead == '"')
        {
            lexer.Advance(false);
            return Emit(lexer, StringClose, mark: true);
        }
        if (valid[LineDoc])
        {
            while (!lexer.Eof() && lexer.Lookahead != '\n') lexer.Advance(false);
            if (!lexer.Eof()) lexer.Advance(false);
            return Emit(lexer, LineDoc);
        }

        while (Rune.IsValid(lexer.Lookahead) && Rune.IsWhiteSpace(new Rune(lexer.Lookahead))) lexer.Advance(true);
        if (valid[RawStart] && lexer.Lookahead is 'r' or 'b' or 'c') return ReadRawStart(lexer);
        if (valid[RawContent]) return ReadRawContent(lexer);
        if (valid[RawEnd] && lexer.Lookahead == '"')
        {
            for (int i = 0; i <= openingHashes; i++) lexer.Advance(false);
            return Emit(lexer, RawEnd);
        }
        return valid[Float] && Digit(lexer.Lookahead) && ReadFloat(lexer);
    }

    private bool ReadRawStart(Lexer lexer)
    {
        if (lexer.Lookahead is 'b' or 'c') lexer.Advance(false);
        if (lexer.Lookahead != 'r') return false;
        lexer.Advance(false);
        byte hashes = 0;
        while (lexer.Lookahead == '#')
        {
            lexer.Advance(false);
            hashes++;
        }
        if (lexer.Lookahead != '"') return false;
        lexer.Advance(false);
        openingHashes = hashes;
        return Emit(lexer, RawStart);
    }

    private bool ReadRawContent(Lexer lexer)
    {
        while (!lexer.Eof())
        {
            bool quote = lexer.Lookahead == '"';
            if (quote) lexer.MarkEnd();
            lexer.Advance(false);
            if (!quote) continue;

            int hashes = 0;
            while (lexer.Lookahead == '#' && hashes < openingHashes)
            {
                lexer.Advance(false);
                hashes++;
            }
            if (hashes == openingHashes) return Emit(lexer, RawContent);
        }
        return false;
    }

    private static bool Digit(int c) => c is >= '0' and <= '9' || c > 127 && Rune.IsValid(c) && Rune.IsDigit(new Rune(c));
    private static bool NumberPart(int c) => c == '_' || Digit(c);

    private static bool ReadFloat(Lexer lexer)
    {
        lexer.Advance(false);
        while (NumberPart(lexer.Lookahead)) lexer.Advance(false);
        bool fraction = lexer.Lookahead == '.';
        if (fraction)
        {
            lexer.Advance(false);
            int c = lexer.Lookahead;
            if (c == '.' || Rune.IsValid(c) && Rune.IsLetter(new Rune(c))) return false;
            while (NumberPart(lexer.Lookahead)) lexer.Advance(false);
        }

        lexer.MarkEnd();
        bool exponent = lexer.Lookahead is 'e' or 'E';
        if (exponent)
        {
            lexer.Advance(false);
            if (lexer.Lookahead is '+' or '-') lexer.Advance(false);
            if (!NumberPart(lexer.Lookahead)) return Emit(lexer, Float);
            while (NumberPart(lexer.Lookahead)) lexer.Advance(false);
            lexer.MarkEnd();
        }
        if (!fraction && !exponent) return false;
        if (lexer.Lookahead is 'u' or 'i' or 'f')
        {
            lexer.Advance(false);
            if (Digit(lexer.Lookahead))
            {
                do lexer.Advance(false); while (Digit(lexer.Lookahead));
                lexer.MarkEnd();
            }
        }
        return Emit(lexer, Float);
    }

    private static bool BlockComment(Lexer lexer, ReadOnlySpan<bool> valid)
    {
        int first = lexer.Lookahead;
        lexer.Advance(false);
        if (valid[InnerDoc] && first == '!') return Emit(lexer, InnerDoc);
        if (valid[OuterDoc] && first == '*')
        {
            lexer.MarkEnd();
            if (lexer.Lookahead == '/') return false;
            if (lexer.Lookahead != '*') return Emit(lexer, OuterDoc);
        }
        if (!valid[BlockContent] || first == '*' && lexer.Lookahead == '/') return false;

        // Keep the token end before the outer closing delimiter, including for nested comments.
        int depth = 1;
        int previous = first is '*' or '/' ? first : 0;
        while (!lexer.Eof() && depth != 0)
        {
            int current = lexer.Lookahead;
            if (previous == '/')
            {
                if (current == '*') depth++;
                previous = 0;
            }
            else if (previous == '*')
            {
                if (current == '*') lexer.MarkEnd();
                else
                {
                    if (current == '/') depth--;
                    previous = 0;
                }
            }
            else
            {
                lexer.MarkEnd();
                previous = current is '*' or '/' ? current : 0;
            }
            lexer.Advance(false);
            if (current == '/' && depth != 0) lexer.MarkEnd();
        }
        return Emit(lexer, BlockContent);
    }

    private static bool Emit(Lexer lexer, ushort symbol, bool mark = false)
    {
        lexer.ResultSymbol = symbol;
        if (mark) lexer.MarkEnd();
        return true;
    }
}
