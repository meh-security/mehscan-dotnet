// External tokens shared by the pinned JavaScript, TypeScript and TSX grammars.
namespace TreeSitter.Grammars.Mehscan;

internal sealed class JavaScriptScanner(bool typed) : IExternalScanner
{
    private const int Semicolon = 0, TemplateChars = 1, Ternary = 2, HtmlComment = 3,
        LogicalOr = 4, Escape = 5, Regex = 6, JsxText = 7, SignatureSemicolon = 8;

    public uint Serialize(Span<byte> buffer) => 0;
    public void Deserialize(ReadOnlySpan<byte> buffer) { }

    public bool Scan(Lexer lexer, ReadOnlySpan<bool> valid)
    {
        if (valid[TemplateChars]) return !valid[Semicolon] && ScanTemplate(lexer);
        if (valid[JsxText] && ScanJsx(lexer)) return true;
        if (valid[Semicolon] || typed && valid[SignatureSemicolon])
        {
            bool comment = false;
            if (ScanSemicolon(lexer, valid, ref comment)) return true;
            return !comment && lexer.Lookahead == '?' && valid[Ternary] && ScanQuestion(lexer);
        }
        if (valid[Ternary]) return ScanQuestion(lexer);
        return valid[HtmlComment] && !valid[LogicalOr] && !valid[Escape] && !valid[Regex] && ScanHtmlComment(lexer);
    }

    private static bool Space(int c) => c is ' ' or >= 9 and <= 13;
    private static bool LineEnd(int c) => c is '\n' or 0x2028 or 0x2029;
    private static bool Letter(int c) => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z';

    private static bool ScanTemplate(Lexer lexer)
    {
        lexer.ResultSymbol = TemplateChars;
        for (bool content = false; ; content = true)
        {
            lexer.MarkEnd();
            int c = lexer.Lookahead;
            if (c == 0) return false;
            if (c is '`' or '\\') return content;
            lexer.Advance(false);
            if (c == '$' && lexer.Lookahead == '{') return content;
        }
    }

    private static bool ScanJsx(Lexer lexer)
    {
        bool content = false, afterNewline = false;
        while (lexer.Lookahead is not (0 or '<' or '>' or '{' or '}' or '&'))
        {
            if (lexer.Lookahead == '\n') afterNewline = true;
            else
            {
                afterNewline &= Space(lexer.Lookahead);
                content |= !afterNewline;
            }
            lexer.Advance(false);
        }
        lexer.ResultSymbol = JsxText;
        return content;
    }

    private static bool ScanHtmlComment(Lexer lexer)
    {
        while (Space(lexer.Lookahead) || LineEnd(lexer.Lookahead)) lexer.Advance(true);
        string prefix = lexer.Lookahead == '<' ? "<!--" : "-->";
        foreach (char c in prefix)
        {
            if (lexer.Lookahead != c) return false;
            lexer.Advance(false);
        }
        while (lexer.Lookahead != 0 && !LineEnd(lexer.Lookahead)) lexer.Advance(false);
        lexer.MarkEnd();
        lexer.ResultSymbol = HtmlComment;
        return true;
    }

    private bool ScanQuestion(Lexer lexer)
    {
        while (Space(lexer.Lookahead)) lexer.Advance(true);
        if (lexer.Lookahead != '?') return false;
        lexer.Advance(false);
        if (lexer.Lookahead == '?' || typed && lexer.Lookahead == '.') return false;
        lexer.MarkEnd();
        lexer.ResultSymbol = Ternary;
        if (typed)
        {
            while (Space(lexer.Lookahead)) lexer.Advance(false);
            if (lexer.Lookahead is ':' or ')' or ',') return false;
        }
        if (lexer.Lookahead != '.') return true;
        lexer.Advance(false);
        return lexer.Lookahead is >= '0' and <= '9';
    }

    private enum Trivia { Reject, NoNewline, Accept }

    private Trivia ScanTrivia(Lexer lexer, ref bool comment, bool consume)
    {
        bool blockNewline = false;
        for (;;)
        {
            while (Space(lexer.Lookahead)) lexer.Advance(true);
            if (lexer.Lookahead != '/') return Trivia.Accept;
            lexer.Advance(true);
            if (lexer.Lookahead == '/')
            {
                lexer.Advance(true);
                while (lexer.Lookahead != 0 && !(typed ? lexer.Lookahead == '\n' : LineEnd(lexer.Lookahead)))
                    lexer.Advance(true);
                comment = true;
            }
            else if (lexer.Lookahead == '*')
            {
                lexer.Advance(true);
                while (lexer.Lookahead != 0)
                {
                    int c = lexer.Lookahead;
                    lexer.Advance(true);
                    if (c == '*' && lexer.Lookahead == '/')
                    {
                        lexer.Advance(true);
                        if (!typed) comment = true;
                        if (!consume && lexer.Lookahead != '/') return blockNewline ? Trivia.Accept : Trivia.NoNewline;
                        break;
                    }
                    blockNewline |= LineEnd(c);
                }
            }
            else return Trivia.Reject;
        }
    }

    private bool ScanSemicolon(Lexer lexer, ReadOnlySpan<bool> valid, ref bool comment)
    {
        lexer.ResultSymbol = Semicolon;
        lexer.MarkEnd();
        for (;;)
        {
            if (lexer.Lookahead == 0) return true;
            if (!typed && lexer.Lookahead == '/')
            {
                var result = ScanTrivia(lexer, ref comment, false);
                if (result == Trivia.Reject) return false;
                if (result == Trivia.Accept && !valid[LogicalOr] && lexer.Lookahead is not (',' or '=')) return true;
            }
            if (lexer.Lookahead == '}')
            {
                if (!typed) return true;
                do lexer.Advance(true); while (Space(lexer.Lookahead));
                return lexer.Lookahead != ':' || valid[LogicalOr];
            }
            if (!typed && lexer.CurrentPosition.Bytes == 0) return true;
            if (typed ? lexer.Lookahead == '\n' : LineEnd(lexer.Lookahead)) break;
            if (!Space(lexer.Lookahead)) return false;
            lexer.Advance(true);
        }
        lexer.Advance(true);
        if (ScanTrivia(lexer, ref comment, true) == Trivia.Reject) return false;
        int next = lexer.Lookahead;
        switch (next)
        {
            case '`' or ',' or ':' or ';' or '*' or '%' or '>' or '<' or '=' or '?' or '^' or '|' or '&' or '/':
                return false;
            case '(' or '[': return typed && !valid[LogicalOr];
            case '{': return !typed || !valid[SignatureSemicolon];
            case '.':
                if (typed) return false;
                lexer.Advance(true);
                return lexer.Lookahead is >= '0' and <= '9';
            case '+' or '-':
                lexer.Advance(true);
                return lexer.Lookahead == next;
            case '!':
                lexer.Advance(true);
                return lexer.Lookahead != '=';
            case 'i':
                lexer.Advance(true);
                if (lexer.Lookahead != 'n') return true;
                lexer.Advance(true);
                if (!Letter(lexer.Lookahead)) return false;
                foreach (char c in "stanceof")
                {
                    if (lexer.Lookahead != c) return true;
                    lexer.Advance(true);
                }
                return Letter(lexer.Lookahead);
            default: return true;
        }
    }
}
