// External tokenization for the pinned tree-sitter-ruby grammar (MIT).
using System.Runtime.InteropServices;

namespace TreeSitter.Grammars.Mehscan;

internal sealed class RubyScanner : IExternalScanner
{
    private enum Token : byte
    {
        LineBreak, NoLineBreak, SimpleSymbol, StringStart, SymbolStart, SubshellStart,
        RegexStart, StringArrayStart, SymbolArrayStart, HeredocBodyStart, StringContent,
        HeredocContent, StringEnd, HeredocBodyEnd, HeredocStart, Slash, BlockAmpersand,
        Splat, UnaryMinus, NegativeNumber, BinaryMinus, Multiply, SingletonShift,
        HashKey, IdentifierSuffix, ConstantSuffix, HashSplat, Power, ElementBracket, ShortInterpolation
    }

    private struct Literal(Token token, byte open, byte close, byte depth, bool interpolate)
    {
        internal readonly Token Token = token;
        internal readonly byte Open = open, Close = close;
        internal byte Depth = depth;
        internal readonly bool Interpolate = interpolate;
    }

    private readonly record struct Heredoc(byte[] Word, bool Indent, bool Interpolate, bool Started);
    private readonly List<Literal> literals = [];
    private readonly List<Heredoc> heredocs = [];

    public uint Serialize(Span<byte> buffer)
    {
        if (literals.Count > byte.MaxValue || heredocs.Count > byte.MaxValue || literals.Count * 5 + 2 > buffer.Length)
            return 0;
        int offset = 0;
        buffer[offset++] = (byte)literals.Count;
        foreach (var item in literals)
        {
            buffer[offset++] = (byte)item.Token;
            buffer[offset++] = item.Open;
            buffer[offset++] = item.Close;
            buffer[offset++] = item.Depth;
            buffer[offset++] = item.Interpolate ? (byte)1 : (byte)0;
        }
        buffer[offset++] = (byte)heredocs.Count;
        foreach (var item in heredocs)
        {
            if (item.Word.Length > byte.MaxValue || offset + 4 + item.Word.Length > buffer.Length) return 0;
            buffer[offset++] = item.Indent ? (byte)1 : (byte)0;
            buffer[offset++] = item.Interpolate ? (byte)1 : (byte)0;
            buffer[offset++] = item.Started ? (byte)1 : (byte)0;
            buffer[offset++] = (byte)item.Word.Length;
            item.Word.CopyTo(buffer[offset..]);
            offset += item.Word.Length;
        }
        return (uint)offset;
    }

    public void Deserialize(ReadOnlySpan<byte> buffer)
    {
        literals.Clear();
        heredocs.Clear();
        if (buffer.IsEmpty) return;
        int offset = 1;
        for (int count = buffer[0]; count > 0; count--)
        {
            literals.Add(new((Token)buffer[offset], buffer[offset + 1], buffer[offset + 2], buffer[offset + 3], buffer[offset + 4] != 0));
            offset += 5;
        }
        for (int count = buffer[offset++]; count > 0; count--)
        {
            int size = buffer[offset + 3];
            heredocs.Add(new(buffer.Slice(offset + 4, size).ToArray(), buffer[offset] != 0, buffer[offset + 1] != 0, buffer[offset + 2] != 0));
            offset += 4 + size;
        }
    }

    public bool Scan(Lexer lexer, ReadOnlySpan<bool> valid)
    {
        if (!valid[(int)Token.StringStart])
        {
            if (literals.Count != 0 && (valid[(int)Token.StringContent] || valid[(int)Token.StringEnd]))
                return ReadLiteral(lexer);
            if (heredocs.Count != 0 && (valid[(int)Token.HeredocContent] || valid[(int)Token.HeredocBodyEnd]))
                return ReadHeredoc(lexer);
        }

        bool leading = false;
        lexer.ResultSymbol = ushort.MaxValue;
        if (!Whitespace(lexer, valid, ref leading)) return false;
        if (lexer.ResultSymbol != ushort.MaxValue) return true;

        switch (lexer.Lookahead)
        {
            case '&' when valid[(int)Token.BlockAmpersand]:
                lexer.Advance(false);
                return lexer.Lookahead is not ('&' or '.' or '=') && !Space(lexer.Lookahead) && Emit(lexer, Token.BlockAmpersand);
            case '<' when valid[(int)Token.SingletonShift]:
                lexer.Advance(false);
                return Take(lexer, '<') && Emit(lexer, Token.SingletonShift);
            case '*' when valid[(int)Token.Splat] || valid[(int)Token.Multiply] ||
                valid[(int)Token.HashSplat] || valid[(int)Token.Power]:
                return Star(lexer, valid, leading);
            case '-' when valid[(int)Token.UnaryMinus] || valid[(int)Token.NegativeNumber] || valid[(int)Token.BinaryMinus]:
                lexer.Advance(false);
                if (lexer.Lookahead is '=' or '>') return false;
                if (valid[(int)Token.NegativeNumber] && (!valid[(int)Token.Multiply] || leading) && Digit(lexer.Lookahead))
                    return Emit(lexer, Token.NegativeNumber);
                return Emit(lexer, valid[(int)Token.UnaryMinus] && leading && !Space(lexer.Lookahead) || !valid[(int)Token.BinaryMinus]
                    ? Token.UnaryMinus : Token.BinaryMinus);
            case ':' when valid[(int)Token.SymbolStart]:
                lexer.Advance(false);
                if (lexer.Lookahead is '"' or '\'')
                {
                    byte quote = (byte)lexer.Lookahead;
                    lexer.Advance(false);
                    literals.Add(new(Token.SymbolStart, quote, quote, 1, quote == '"'));
                    return Emit(lexer, Token.SymbolStart);
                }
                return ReadSymbol(lexer) && Emit(lexer, Token.SimpleSymbol);
            case '[' when valid[(int)Token.ElementBracket] && (!leading || !valid[(int)Token.StringStart]):
                lexer.Advance(false);
                return Emit(lexer, Token.ElementBracket);
        }

        if (((valid[(int)Token.HashKey] || valid[(int)Token.IdentifierSuffix]) && (Letter(lexer.Lookahead) || lexer.Lookahead == '_')) ||
            valid[(int)Token.ConstantSuffix] && Upper(lexer.Lookahead))
        {
            Token identifier = Upper(lexer.Lookahead) ? Token.ConstantSuffix : Token.IdentifierSuffix;
            while (Letter(lexer.Lookahead) || Digit(lexer.Lookahead) || lexer.Lookahead == '_') lexer.Advance(false);
            if (valid[(int)Token.HashKey] && lexer.Lookahead == ':')
            {
                lexer.MarkEnd();
                lexer.Advance(false);
                if (lexer.Lookahead != ':') return Emit(lexer, Token.HashKey);
            }
            else if (valid[(int)identifier] && Take(lexer, '!') && lexer.Lookahead != '=')
                return Emit(lexer, identifier);
            return false;
        }

        if (!valid[(int)Token.StringStart]) return false;
        if (Take(lexer, '<')) return Take(lexer, '<') && StartHeredoc(lexer);
        return StartLiteral(lexer, valid, leading);
    }

    private bool Whitespace(Lexer lexer, ReadOnlySpan<bool> valid, ref bool leading)
    {
        bool heredoc = heredocs.Count != 0 && !heredocs[0].Started && valid[(int)Token.HeredocBodyStart];
        bool crossed = false;
        bool lineBreak = !valid[(int)Token.NoLineBreak] && valid[(int)Token.LineBreak];
        while (true)
        {
            if (lineBreak && lexer.CurrentPosition.Bytes == 0 && !lexer.Eof())
            {
                lexer.MarkEnd();
                return Emit(lexer, Token.LineBreak);
            }
            switch (lexer.Lookahead)
            {
                case '\r' or '\n' when heredoc:
                    heredocs[0] = heredocs[0] with { Started = true };
                    return Emit(lexer, Token.HeredocBodyStart);
                case '\n' when lineBreak && !crossed:
                    lexer.MarkEnd();
                    lexer.Advance(false);
                    crossed = true;
                    break;
                case ' ' or '\t' or '\r' or '\n':
                    lexer.Advance(true);
                    leading = true;
                    break;
                case '\\':
                    lexer.Advance(false);
                    if (lexer.Lookahead == '\r') lexer.Advance(true);
                    if (!Space(lexer.Lookahead)) return false;
                    lexer.Advance(true);
                    leading = true;
                    break;
                default:
                    if (!crossed || lexer.Lookahead is '&' or '#') return true;
                    if (Take(lexer, '.') && lexer.Lookahead != '.') return false;
                    return Emit(lexer, Token.LineBreak);
            }
        }
    }

    private static bool Star(Lexer lexer, ReadOnlySpan<bool> valid, bool leading)
    {
        lexer.Advance(false);
        if (lexer.Lookahead == '=') return false;
        bool doubled = lexer.Lookahead == '*';
        if (doubled)
        {
            if (!valid[(int)Token.HashSplat] && !valid[(int)Token.Power]) return false;
            lexer.Advance(false);
            if (lexer.Lookahead == '=') return false;
        }
        Token binary = doubled ? Token.Power : Token.Multiply;
        Token prefix = doubled ? Token.HashSplat : Token.Splat;
        if (valid[(int)binary] && !leading || !valid[(int)prefix]) return valid[(int)binary] && Emit(lexer, binary);
        return Emit(lexer, !Space(lexer.Lookahead) || !valid[(int)binary] ? prefix : binary);
    }

    private bool StartLiteral(Lexer lexer, ReadOnlySpan<bool> valid, bool leading)
    {
        int open = lexer.Lookahead, close = open;
        bool interpolate = open != '\'';
        Token token;
        switch (open)
        {
            case '"' or '\'':
                token = Token.StringStart;
                lexer.Advance(false);
                break;
            case '\u0060' when valid[(int)Token.SubshellStart]:
                token = Token.SubshellStart;
                lexer.Advance(false);
                break;
            case '/' when valid[(int)Token.RegexStart]:
                token = Token.RegexStart;
                lexer.Advance(false);
                if (valid[(int)Token.Slash] && (!leading || lexer.Lookahead is ' ' or '\t' or '\n' or '\r' or '=')) return false;
                break;
            case '%':
                lexer.Advance(false);
                int modifier = lexer.Lookahead;
                token = modifier switch
                {
                    's' => Token.SymbolStart,
                    'r' => Token.RegexStart,
                    'x' => Token.SubshellStart,
                    'w' or 'W' => Token.StringArrayStart,
                    'i' or 'I' => Token.SymbolArrayStart,
                    _ => Token.StringStart
                };
                if (!valid[(int)(modifier == 's' ? Token.SimpleSymbol : token)]) return false;
                interpolate = modifier is not ('s' or 'q' or 'w' or 'i');
                if (modifier is 's' or 'r' or 'x' or 'q' or 'Q' or 'w' or 'W' or 'i' or 'I') lexer.Advance(false);
                open = lexer.Lookahead;
                close = open switch { '(' => ')', '[' => ']', '{' => '}', '<' => '>', _ => open };
                if (open is ' ' or '\t' or '\r' or '\n')
                {
                    if (valid[(int)Token.Slash]) return false;
                    open = close = 0;
                }
                else if (open > 127 || !"([{<|!#/\\@$%^&*)]}>+-~\u0060,.?:;_\"'".Contains((char)open))
                    return false;
                lexer.Advance(false);
                break;
            default:
                return false;
        }
        literals.Add(new(token, (byte)open, (byte)close, 1, interpolate));
        return Emit(lexer, token);
    }

    private bool StartHeredoc(Lexer lexer)
    {
        bool indent = Take(lexer, '-') || Take(lexer, '~');
        int quote = lexer.Lookahead;
        List<byte> word = [];
        if (quote is '\'' or '"' or '\u0060')
        {
            lexer.Advance(false);
            while (!lexer.Eof() && lexer.Lookahead != quote)
            {
                word.Add((byte)lexer.Lookahead);
                lexer.Advance(false);
            }
            lexer.Advance(false);
        }
        else
        {
            while (Letter(lexer.Lookahead) || Digit(lexer.Lookahead) || lexer.Lookahead == '_')
            {
                word.Add((byte)lexer.Lookahead);
                lexer.Advance(false);
            }
        }
        if (word.Count == 0) return false;
        heredocs.Add(new([.. word], indent, quote != '\'', false));
        return Emit(lexer, Token.HeredocStart);
    }

    private bool ReadLiteral(Lexer lexer)
    {
        ref var item = ref CollectionsMarshal.AsSpan(literals)[^1];
        bool content = false;
        bool array = item.Token is Token.SymbolArrayStart or Token.StringArrayStart;
        while (true)
        {
            int next = lexer.Lookahead;
            if (array && Space(next)) return content && Emit(lexer, Token.StringContent, mark: true);
            if (next == item.Close)
            {
                lexer.MarkEnd();
                if (item.Depth == 1)
                {
                    if (content) return Emit(lexer, Token.StringContent);
                    lexer.Advance(false);
                    if (item.Token == Token.RegexStart)
                        while (lexer.Lookahead is >= 'a' and <= 'z') lexer.Advance(false);
                    literals.RemoveAt(literals.Count - 1);
                    return Emit(lexer, Token.StringEnd, mark: true);
                }
                item.Depth--;
                lexer.Advance(false);
            }
            else if (next == item.Open)
            {
                item.Depth++;
                lexer.Advance(false);
            }
            else if (item.Interpolate && next == '#')
            {
                lexer.MarkEnd();
                lexer.Advance(false);
                if (lexer.Lookahead == '{') return content && Emit(lexer, Token.StringContent);
                if (ShortInterpolation(lexer, content, Token.StringContent)) return true;
            }
            else if (next == '\\')
            {
                if (item.Interpolate) return content && Emit(lexer, Token.StringContent, mark: true);
                lexer.Advance(false);
                lexer.Advance(false);
            }
            else if (lexer.Eof())
            {
                lexer.MarkEnd();
                return false;
            }
            else lexer.Advance(false);
            content = true;
        }
    }

    private bool ReadHeredoc(Lexer lexer)
    {
        var item = heredocs[0];
        int matched = 0;
        bool lineStart = true, content = false;
        while (true)
        {
            if (matched == item.Word.Length)
            {
                if (!content) lexer.MarkEnd();
                while (lexer.Lookahead is ' ' or '\t') lexer.Advance(false);
                if (lexer.Lookahead is '\n' or '\r') return EndHeredoc(lexer, content);
                content = true;
                matched = 0;
            }
            if (lexer.Eof())
            {
                lexer.MarkEnd();
                return EndHeredoc(lexer, content);
            }
            if (lineStart && lexer.Lookahead == item.Word[matched])
            {
                lexer.Advance(false);
                matched++;
                continue;
            }
            matched = 0;
            lineStart = false;
            if (item.Interpolate && lexer.Lookahead == '\\') return content && Emit(lexer, Token.HeredocContent);
            if (item.Interpolate && lexer.Lookahead == '#')
            {
                lexer.MarkEnd();
                lexer.Advance(false);
                if (lexer.Lookahead == '{') return content && Emit(lexer, Token.HeredocContent);
                if (ShortInterpolation(lexer, content, Token.HeredocContent)) return true;
            }
            else if (lexer.Lookahead is '\n' or '\r')
            {
                if (Take(lexer, '\r')) Take(lexer, '\n');
                else lexer.Advance(false);
                content = lineStart = true;
                while (lexer.Lookahead is ' ' or '\t')
                {
                    lexer.Advance(false);
                    if (!item.Indent) lineStart = false;
                }
                lexer.MarkEnd();
            }
            else
            {
                content = true;
                lexer.Advance(false);
                lexer.MarkEnd();
            }
        }
    }

    private bool EndHeredoc(Lexer lexer, bool content)
    {
        if (content) return Emit(lexer, Token.HeredocContent);
        heredocs.RemoveAt(0);
        return Emit(lexer, Token.HeredocBodyEnd);
    }

    private static bool ShortInterpolation(Lexer lexer, bool content, Token part)
    {
        int start = lexer.Lookahead;
        if (start is not ('@' or '$')) return false;
        if (content) return Emit(lexer, part);
        lexer.MarkEnd();
        lexer.Advance(false);
        bool valid;
        if (start == '@')
        {
            Take(lexer, '@');
            valid = Identifier(lexer.Lookahead) && !Digit(lexer.Lookahead);
        }
        else if (Take(lexer, '-')) valid = Letter(lexer.Lookahead) || lexer.Lookahead == '_';
        else valid = lexer.Lookahead < 128 && "\0!@&\u0060'+~=/\\,;.<>*$?:\"".Contains((char)lexer.Lookahead) ||
            Letter(lexer.Lookahead) || Digit(lexer.Lookahead) || lexer.Lookahead == '_';
        return valid && Emit(lexer, Token.ShortInterpolation);
    }

    private static bool ReadSymbol(Lexer lexer)
    {
        if (Take(lexer, '@')) Take(lexer, '@');
        else Take(lexer, '$');
        if (Identifier(lexer.Lookahead)) lexer.Advance(false);
        else if (!ReadOperator(lexer)) return false;
        while (Identifier(lexer.Lookahead)) lexer.Advance(false);
        if (lexer.Lookahead is '?' or '!') lexer.Advance(false);
        if (lexer.Lookahead == '=')
        {
            lexer.MarkEnd();
            lexer.Advance(false);
            if (lexer.Lookahead != '>') lexer.MarkEnd();
        }
        return true;
    }

    private static bool ReadOperator(Lexer lexer)
    {
        switch (lexer.Lookahead)
        {
            case '<':
                lexer.Advance(false);
                if (!Take(lexer, '<') && Take(lexer, '=')) Take(lexer, '>');
                return true;
            case '>':
                lexer.Advance(false);
                if (!Take(lexer, '>')) Take(lexer, '=');
                return true;
            case '=':
                lexer.Advance(false);
                if (Take(lexer, '~')) return true;
                if (!Take(lexer, '=')) return false;
                Take(lexer, '=');
                return true;
            case '+' or '-' or '~':
                lexer.Advance(false);
                Take(lexer, '@');
                return true;
            case '.':
                lexer.Advance(false);
                return Take(lexer, '.');
            case '&' or '^' or '|' or '/' or '%' or '\u0060':
                lexer.Advance(false);
                return true;
            case '!':
                lexer.Advance(false);
                if (!Take(lexer, '=')) Take(lexer, '~');
                return true;
            case '*':
                lexer.Advance(false);
                Take(lexer, '*');
                return true;
            case '[':
                lexer.Advance(false);
                if (!Take(lexer, ']')) return false;
                Take(lexer, '=');
                return true;
            default:
                return false;
        }
    }

    private static bool Take(Lexer lexer, int ch)
    {
        if (lexer.Lookahead != ch) return false;
        lexer.Advance(false);
        return true;
    }

    private static bool Emit(Lexer lexer, Token token, bool mark = false)
    {
        if (mark) lexer.MarkEnd();
        lexer.ResultSymbol = (ushort)token;
        return true;
    }

    private static bool Space(int c) => c is ' ' or >= '\t' and <= '\r';
    private static bool Upper(int c) => c is >= 'A' and <= 'Z';
    private static bool Letter(int c) => Upper(c) || c is >= 'a' and <= 'z';
    private static bool Digit(int c) => c is >= '0' and <= '9';
    private static bool Identifier(int c) => c > 127 || c != 0 && !"\n\r\t :;\u0060\"'@$#.,|^&<=>+-*/\\%?!~()[]{}".Contains((char)c);
}
