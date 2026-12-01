// External tokens for the pinned tree-sitter-php grammar (MIT).
using System.Buffers.Binary;

namespace TreeSitter.Grammars.Mehscan;

internal sealed class PhpScanner : IExternalScanner
{
    private const ushort Semicolon = 0, StringContent = 1, StringAfterVariable = 2, CommandContent = 3,
        CommandAfterVariable = 4, HeredocContent = 5, HeredocAfterVariable = 6, EofToken = 7,
        HeredocStart = 8, HeredocEnd = 9, NowdocContent = 10, Error = 11;

    private readonly List<int[]> heredocs = [];

    public uint Serialize(Span<byte> buffer)
    {
        if (heredocs.Count == 0) return 0;
        buffer[0] = (byte)heredocs.Count;
        int offset = 1;
        foreach (var word in heredocs)
        {
            int length = word.Length * sizeof(int);
            if (length + 1 > buffer.Length - offset) return 0;
            buffer[offset++] = (byte)word.Length;
            foreach (int letter in word)
            {
                BinaryPrimitives.WriteInt32LittleEndian(buffer[offset..], letter);
                offset += sizeof(int);
            }
        }
        return (uint)offset;
    }

    public void Deserialize(ReadOnlySpan<byte> buffer)
    {
        heredocs.Clear();
        if (buffer.IsEmpty) return;
        int offset = 1;
        for (int i = 0; i < buffer[0]; i++)
        {
            int[] word = new int[buffer[offset++]];
            for (int j = 0; j < word.Length; j++)
            {
                word[j] = BinaryPrimitives.ReadInt32LittleEndian(buffer[offset..]);
                offset += sizeof(int);
            }
            heredocs.Add(word);
        }
    }

    public bool Scan(Lexer lexer, ReadOnlySpan<bool> valid)
    {
        if (valid[Error]) return false;
        lexer.MarkEnd();

        ushort token = StringAfterVariable;
        while (token > 0 && token < EofToken)
        {
            if (valid[token])
            {
                lexer.ResultSymbol = token;
                return ScanContent(lexer, token);
            }
            token = token switch
            {
                StringAfterVariable => StringContent,
                StringContent => CommandAfterVariable,
                CommandAfterVariable => CommandContent,
                CommandContent => HeredocAfterVariable,
                HeredocAfterVariable => HeredocContent,
                _ => EofToken
            };
        }

        if (valid[NowdocContent])
        {
            lexer.ResultSymbol = NowdocContent;
            return ScanContent(lexer, NowdocContent);
        }
        if (valid[HeredocEnd])
        {
            if (heredocs.Count == 0) return false;
            SkipWhitespace(lexer);
            if (!ReadClosingWord(lexer, heredocs[^1])) return false;
            heredocs.RemoveAt(heredocs.Count - 1);
            lexer.MarkEnd();
            lexer.ResultSymbol = HeredocEnd;
            return true;
        }
        if (!SkipComments(lexer)) return false;
        if (valid[EofToken] && lexer.Eof())
        {
            lexer.ResultSymbol = EofToken;
            return true;
        }
        if (valid[HeredocStart])
        {
            SkipWhitespace(lexer);
            List<int> word = [];
            while (NameChar(lexer.Lookahead))
            {
                if (word.Count == byte.MaxValue) return false;
                word.Add(lexer.Lookahead);
                lexer.Advance(false);
            }
            if (word.Count == 0 || heredocs.Count == byte.MaxValue) return false;
            heredocs.Add([.. word]);
            lexer.MarkEnd();
            lexer.ResultSymbol = HeredocStart;
            return true;
        }
        if (!valid[Semicolon] || lexer.Lookahead != '?') return false;
        lexer.Advance(false);
        lexer.ResultSymbol = Semicolon;
        return lexer.Lookahead == '>';
    }

    private bool ScanContent(Lexer lexer, ushort token)
    {
        bool afterVariable = token is StringAfterVariable or CommandAfterVariable or HeredocAfterVariable;
        bool command = token is CommandContent or CommandAfterVariable;
        bool nowdoc = token == NowdocContent;
        bool heredoc = nowdoc || token is HeredocContent or HeredocAfterVariable;
        bool hasContent = false;
        if (heredoc && heredocs.Count > 0)
        {
            while (Space(lexer.Lookahead) && (nowdoc || lexer.Lookahead is not ('\r' or '\n')))
            {
                lexer.Advance(false);
                hasContent = true;
            }
            var word = heredocs[^1];
            int matched = 0;
            while (matched < word.Length && lexer.Lookahead == word[matched])
            {
                lexer.Advance(false);
                matched++;
                hasContent = true;
            }
            if (matched == word.Length && (Space(lexer.Lookahead) || ClosingSeparator(lexer.Lookahead)))
            {
                while (Space(lexer.Lookahead) && lexer.Lookahead is not ('\r' or '\n'))
                {
                    lexer.Advance(false);
                    hasContent = true;
                }
                if (ClosingSeparator(lexer.Lookahead) || lexer.Lookahead is '\r' or '\n') return false;
            }
        }
        else if (nowdoc) return false;

        for (; !lexer.Eof(); hasContent = true, afterVariable = false)
        {
            lexer.MarkEnd();
            if (heredoc && lexer.Lookahead is '\r' or '\n') return hasContent;
            if (nowdoc)
            {
                lexer.Advance(false);
                continue;
            }
            switch (lexer.Lookahead)
            {
                case '"' when !heredoc && !command:
                case '`' when command:
                case '[' when afterVariable:
                    return hasContent;
                case '\\':
                    lexer.Advance(false);
                    if (lexer.Lookahead == '{' || heredoc && lexer.Lookahead == '\\')
                        lexer.Advance(false);
                    else if (command && lexer.Lookahead == '`' || Escapable(lexer))
                        return hasContent;
                    break;
                case '$':
                    lexer.Advance(false);
                    if (lexer.Lookahead == '{' || NameChar(lexer.Lookahead) && !Digit(lexer.Lookahead)) return hasContent;
                    break;
                case '-' when afterVariable:
                    lexer.Advance(false);
                    if (lexer.Lookahead == '>')
                    {
                        lexer.Advance(false);
                        if (NameChar(lexer.Lookahead)) return hasContent;
                    }
                    break;
                case '{':
                    lexer.Advance(false);
                    if (lexer.Lookahead == '$') return hasContent;
                    break;
                default:
                    lexer.Advance(false);
                    break;
            }
        }
        return false;
    }

    private static bool ReadClosingWord(Lexer lexer, int[] word)
    {
        foreach (int letter in word)
        {
            if (lexer.Lookahead != letter) return false;
            lexer.Advance(false);
        }
        return !NameChar(lexer.Lookahead);
    }

    private static bool SkipComments(Lexer lexer)
    {
        while (true)
        {
            while (Space(lexer.Lookahead)) lexer.Advance(false);
            if (lexer.Lookahead != '/') return true;
            lexer.Advance(false);
            if (lexer.Lookahead != '/') return false;
            do lexer.Advance(false); while (!lexer.Eof() && lexer.Lookahead != '\n');
        }
    }

    private static void SkipWhitespace(Lexer lexer)
    {
        while (Space(lexer.Lookahead)) lexer.Advance(true);
    }

    private static bool Escapable(Lexer lexer)
    {
        if (lexer.Lookahead != 'x')
            return lexer.Lookahead is 'n' or 'r' or 't' or 'v' or 'e' or 'f' or '\\' or '$' or '"' or 'u' or >= '0' and <= '7';
        lexer.Advance(false);
        return Digit(lexer.Lookahead) || lexer.Lookahead is >= 'A' and <= 'F' or >= 'a' and <= 'f';
    }

    private static bool ClosingSeparator(int c) => c is ';' or ',' or ')';
    private static bool Space(int c) => c is ' ' or >= '\t' and <= '\r';
    private static bool Digit(int c) => c is >= '0' and <= '9';
    private static bool NameChar(int c) => Digit(c) || c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or '_' or >= 0x80;
}
