using System.Runtime.InteropServices;
using static TreeSitter.Grammars.Mehscan.ScannerCharacters;

namespace TreeSitter.Grammars.Mehscan;

// Port of scanner.c from the tree-sitter-ruby pin in native/vendor/packages.lock.
internal sealed class RubyScanner : IExternalScanner
{
    private const ushort LineBreakToken = 0;
    private const ushort NoLineBreakToken = 1;
    private const ushort SimpleSymbolToken = 2;
    private const ushort StringStartToken = 3;
    private const ushort SymbolStartToken = 4;
    private const ushort SubshellStartToken = 5;
    private const ushort RegexStartToken = 6;
    private const ushort StringArrayStartToken = 7;
    private const ushort SymbolArrayStartToken = 8;
    private const ushort HeredocBodyStartToken = 9;
    private const ushort StringContentToken = 10;
    private const ushort HeredocContentToken = 11;
    private const ushort StringEndToken = 12;
    private const ushort HeredocBodyEndToken = 13;
    private const ushort HeredocStartToken = 14;
    private const ushort ForwardSlashToken = 15;
    private const ushort BlockAmpersandToken = 16;
    private const ushort SplatStarToken = 17;
    private const ushort UnaryMinusToken = 18;
    private const ushort UnaryMinusNumToken = 19;
    private const ushort BinaryMinusToken = 20;
    private const ushort BinaryStarToken = 21;
    private const ushort SingletonClassLeftAngleLeftAngleToken = 22;
    private const ushort HashKeySymbolToken = 23;
    private const ushort IdentifierSuffixToken = 24;
    private const ushort ConstantSuffixToken = 25;
    private const ushort HashSplatStarStarToken = 26;
    private const ushort BinaryStarStarToken = 27;
    private const ushort ElementReferenceBracketToken = 28;
    private const ushort ShortInterpolationToken = 29;
    private const ushort NoneToken = 30;

    private const string NonIdentifierCharacters = "\0\n\r\t :;`" + "\"'@$#.,|^&<=>+-*/\\%?!~()[]{}";
    private readonly List<Literal> literals = [];
    private readonly List<Heredoc> openHeredocs = [];
    private bool hasLeadingWhitespace;

    private struct Literal
    {
        internal ushort Type;
        internal int OpenDelimiter;
        internal int CloseDelimiter;
        internal int NestingDepth;
        internal bool AllowsInterpolation;
    }

    private struct Heredoc
    {
        internal byte[] Word;
        internal bool EndWordIndentationAllowed;
        internal bool AllowsInterpolation;
        internal bool Started;
    }

    private void Skip(Lexer lexer)
    {
        hasLeadingWhitespace = true;
        lexer.Advance(true);
    }

    public uint Serialize(Span<byte> buffer)
    {
        const int literalSize = 5;
        const int heredocHeaderSize = 4;
        if (literals.Count * literalSize + 2 >= buffer.Length || openHeredocs.Count > byte.MaxValue)
            return 0;

        int offset = 0;
        buffer[offset++] = (byte)literals.Count;
        foreach (var literal in literals)
        {
            buffer[offset++] = (byte)literal.Type;
            buffer[offset++] = (byte)literal.OpenDelimiter;
            buffer[offset++] = (byte)literal.CloseDelimiter;
            buffer[offset++] = (byte)literal.NestingDepth;
            buffer[offset++] = literal.AllowsInterpolation ? (byte)1 : (byte)0;
        }

        buffer[offset++] = (byte)openHeredocs.Count;
        foreach (var heredoc in openHeredocs)
        {
            if (heredoc.Word.Length > byte.MaxValue ||
                offset + heredocHeaderSize + heredoc.Word.Length > buffer.Length)
                return 0;

            buffer[offset++] = heredoc.EndWordIndentationAllowed ? (byte)1 : (byte)0;
            buffer[offset++] = heredoc.AllowsInterpolation ? (byte)1 : (byte)0;
            buffer[offset++] = heredoc.Started ? (byte)1 : (byte)0;
            buffer[offset++] = (byte)heredoc.Word.Length;
            heredoc.Word.CopyTo(buffer[offset..]);
            offset += heredoc.Word.Length;
        }
        return (uint)offset;
    }

    public void Deserialize(ReadOnlySpan<byte> buffer)
    {
        hasLeadingWhitespace = false;
        literals.Clear();
        openHeredocs.Clear();
        if (buffer.IsEmpty) return;

        int offset = 0;
        int literalCount = buffer[offset++];
        for (int i = 0; i < literalCount; i++)
        {
            literals.Add(new Literal
            {
                Type = buffer[offset++],
                OpenDelimiter = buffer[offset++],
                CloseDelimiter = buffer[offset++],
                NestingDepth = buffer[offset++],
                AllowsInterpolation = buffer[offset++] != 0,
            });
        }

        int heredocCount = buffer[offset++];
        for (int i = 0; i < heredocCount; i++)
        {
            bool indentationAllowed = buffer[offset++] != 0;
            bool interpolationAllowed = buffer[offset++] != 0;
            bool started = buffer[offset++] != 0;
            int wordLength = buffer[offset++];
            openHeredocs.Add(new Heredoc
            {
                EndWordIndentationAllowed = indentationAllowed,
                AllowsInterpolation = interpolationAllowed,
                Started = started,
                Word = buffer.Slice(offset, wordLength).ToArray(),
            });
            offset += wordLength;
        }
    }

    private bool ScanWhitespace(Lexer lexer, ReadOnlySpan<bool> validSymbols)
    {
        bool heredocBodyStartIsValid = openHeredocs.Count > 0 && !openHeredocs[0].Started &&
                                           validSymbols[HeredocBodyStartToken];
        bool crossedNewline = false;

        while (true)
        {
            if (!validSymbols[NoLineBreakToken] && validSymbols[LineBreakToken] && lexer.CurrentPosition.Bytes == 0)
            {
                lexer.MarkEnd();
                lexer.ResultSymbol = LineBreakToken;
                return true;
            }

            switch (lexer.Lookahead)
            {
                case ' ':
                case '\t':
                    Skip(lexer);
                    break;
                case '\r':
                    if (heredocBodyStartIsValid)
                    {
                        lexer.ResultSymbol = HeredocBodyStartToken;
                        CollectionsMarshal.AsSpan(openHeredocs)[0].Started = true;
                        return true;
                    }
                    else
                    {
                        Skip(lexer);
                        break;
                    }
                case '\n':
                    if (heredocBodyStartIsValid)
                    {
                        lexer.ResultSymbol = HeredocBodyStartToken;
                        CollectionsMarshal.AsSpan(openHeredocs)[0].Started = true;
                        return true;
                    }
                    else if (!validSymbols[NoLineBreakToken] && validSymbols[LineBreakToken] && !crossedNewline)
                    {
                        lexer.MarkEnd();
                        lexer.Advance(false);
                        crossedNewline = true;
                    }
                    else
                    {
                        Skip(lexer);
                    }
                    break;
                case '\\':
                    lexer.Advance(false);
                    if (lexer.Lookahead == '\r')
                    {
                        Skip(lexer);
                    }
                    if (IsWhitespace(lexer.Lookahead))
                    {
                        Skip(lexer);
                    }
                    else
                    {
                        return false;
                    }
                    break;
                default:
                    if (crossedNewline)
                    {
                        if (lexer.Lookahead != '.' && lexer.Lookahead != '&' && lexer.Lookahead != '#')
                        {
                            lexer.ResultSymbol = LineBreakToken;
                        }
                        else if (lexer.Lookahead == '.')
                        {
                            // Don't return LineBreakToken for the call operator (`.`) but do return one for range
                            // operators
                            // (`..` and `...`)
                            lexer.Advance(false);
                            if (!lexer.Eof() && lexer.Lookahead == '.')
                            {
                                lexer.ResultSymbol = LineBreakToken;
                            }
                            else
                            {
                                return false;
                            }
                        }
                    }
                    return true;
            }
        }
    }

    private static bool ScanOperator(Lexer lexer)
    {
        switch (lexer.Lookahead)
        {
            // <, <=, <<, <=>
            case '<':
                lexer.Advance(false);
                if (lexer.Lookahead == '<')
                {
                    lexer.Advance(false);
                }
                else if (lexer.Lookahead == '=')
                {
                    lexer.Advance(false);
                    if (lexer.Lookahead == '>')
                    {
                        lexer.Advance(false);
                    }
                }
                return true;

            // >, >=, >>
            case '>':
                lexer.Advance(false);
                if (lexer.Lookahead == '>' || lexer.Lookahead == '=')
                {
                    lexer.Advance(false);
                }
                return true;

            // ==, ===, =~
            case '=':
                lexer.Advance(false);
                if (lexer.Lookahead == '~')
                {
                    lexer.Advance(false);
                    return true;
                }
                if (lexer.Lookahead == '=')
                {
                    lexer.Advance(false);
                    if (lexer.Lookahead == '=')
                    {
                        lexer.Advance(false);
                    }
                    return true;
                }
                return false;

            // +, -, ~, +@, -@, ~@
            case '+':
            case '-':
            case '~':
                lexer.Advance(false);
                if (lexer.Lookahead == '@')
                {
                    lexer.Advance(false);
                }
                return true;

            // ..
            case '.':
                lexer.Advance(false);
                if (lexer.Lookahead == '.')
                {
                    lexer.Advance(false);
                    return true;
                }
                return false;

            // &, ^, |, /, %`
            case '&':
            case '^':
            case '|':
            case '/':
            case '%':
            case '`':
                lexer.Advance(false);
                return true;

            // !, !=, !~
            case '!':
                lexer.Advance(false);
                if (lexer.Lookahead == '=' || lexer.Lookahead == '~')
                {
                    lexer.Advance(false);
                }
                return true;

            // *, **
            case '*':
                lexer.Advance(false);
                if (lexer.Lookahead == '*')
                {
                    lexer.Advance(false);
                }
                return true;

            // [], []=
            case '[':
                lexer.Advance(false);
                if (lexer.Lookahead == ']')
                {
                    lexer.Advance(false);
                }
                else
                {
                    return false;
                }
                if (lexer.Lookahead == '=')
                {
                    lexer.Advance(false);
                }
                return true;

            default:
                return false;
        }
    }

    private static bool IsIdentifierCharacter(char c)
    {
        return !NonIdentifierCharacters.Contains(c);
    }

    private static bool ScanSymbolIdentifier(Lexer lexer)
    {
        if (lexer.Lookahead == '@')
        {
            lexer.Advance(false);
            if (lexer.Lookahead == '@')
            {
                lexer.Advance(false);
            }
        }
        else if (lexer.Lookahead == '$')
        {
            lexer.Advance(false);
        }

        if (IsIdentifierCharacter((char)(byte)lexer.Lookahead))
        {
            lexer.Advance(false);
        }
        else if (!ScanOperator(lexer))
        {
            return false;
        }

        while (IsIdentifierCharacter((char)(byte)lexer.Lookahead))
        {
            lexer.Advance(false);
        }

        if (lexer.Lookahead == '?' || lexer.Lookahead == '!')
        {
            lexer.Advance(false);
        }

        if (lexer.Lookahead == '=')
        {
            lexer.MarkEnd();
            lexer.Advance(false);
            if (lexer.Lookahead != '>')
            {
                lexer.MarkEnd();
            }
        }

        return true;
    }

    private bool ScanOpenDelimiter(Lexer lexer, ref Literal literal, ReadOnlySpan<bool> validSymbols)
    {
        switch (lexer.Lookahead)
        {
            case '"':
                literal.Type = StringStartToken;
                literal.OpenDelimiter = literal.CloseDelimiter = lexer.Lookahead;
                literal.AllowsInterpolation = true;
                lexer.Advance(false);
                return true;

            case '\'':
                literal.Type = StringStartToken;
                literal.OpenDelimiter = literal.CloseDelimiter = lexer.Lookahead;
                literal.AllowsInterpolation = false;
                lexer.Advance(false);
                return true;

            case '`':
                if (!validSymbols[SubshellStartToken])
                {
                    return false;
                }
                literal.Type = SubshellStartToken;
                literal.OpenDelimiter = literal.CloseDelimiter = lexer.Lookahead;
                literal.AllowsInterpolation = true;
                lexer.Advance(false);
                return true;

            case '/':
                if (!validSymbols[RegexStartToken])
                {
                    return false;
                }
                literal.Type = RegexStartToken;
                literal.OpenDelimiter = literal.CloseDelimiter = lexer.Lookahead;
                literal.AllowsInterpolation = true;
                lexer.Advance(false);
                if (validSymbols[ForwardSlashToken])
                {
                    if (!hasLeadingWhitespace)
                    {
                        return false;
                    }
                    if (lexer.Lookahead == ' ' || lexer.Lookahead == '\t' || lexer.Lookahead == '\n' ||
                        lexer.Lookahead == '\r')
                    {
                        return false;
                    }
                    if (lexer.Lookahead == '=')
                    {
                        return false;
                    }
                }
                return true;

            case '%':
                lexer.Advance(false);

                switch (lexer.Lookahead)
                {
                    case 's':
                        if (!validSymbols[SimpleSymbolToken])
                        {
                            return false;
                        }
                        literal.Type = SymbolStartToken;
                        literal.AllowsInterpolation = false;
                        lexer.Advance(false);
                        break;

                    case 'r':
                        if (!validSymbols[RegexStartToken])
                        {
                            return false;
                        }
                        literal.Type = RegexStartToken;
                        literal.AllowsInterpolation = true;
                        lexer.Advance(false);
                        break;

                    case 'x':
                        if (!validSymbols[SubshellStartToken])
                        {
                            return false;
                        }
                        literal.Type = SubshellStartToken;
                        literal.AllowsInterpolation = true;
                        lexer.Advance(false);
                        break;

                    case 'q':
                        if (!validSymbols[StringStartToken])
                        {
                            return false;
                        }
                        literal.Type = StringStartToken;
                        literal.AllowsInterpolation = false;
                        lexer.Advance(false);
                        break;

                    case 'Q':
                        if (!validSymbols[StringStartToken])
                        {
                            return false;
                        }
                        literal.Type = StringStartToken;
                        literal.AllowsInterpolation = true;
                        lexer.Advance(false);
                        break;

                    case 'w':
                        if (!validSymbols[StringArrayStartToken])
                        {
                            return false;
                        }
                        literal.Type = StringArrayStartToken;
                        literal.AllowsInterpolation = false;
                        lexer.Advance(false);
                        break;

                    case 'i':
                        if (!validSymbols[SymbolArrayStartToken])
                        {
                            return false;
                        }
                        literal.Type = SymbolArrayStartToken;
                        literal.AllowsInterpolation = false;
                        lexer.Advance(false);
                        break;

                    case 'W':
                        if (!validSymbols[StringArrayStartToken])
                        {
                            return false;
                        }
                        literal.Type = StringArrayStartToken;
                        literal.AllowsInterpolation = true;
                        lexer.Advance(false);
                        break;

                    case 'I':
                        if (!validSymbols[SymbolArrayStartToken])
                        {
                            return false;
                        }
                        literal.Type = SymbolArrayStartToken;
                        literal.AllowsInterpolation = true;
                        lexer.Advance(false);
                        break;

                    default:
                        if (!validSymbols[StringStartToken])
                        {
                            return false;
                        }
                        literal.Type = StringStartToken;
                        literal.AllowsInterpolation = true;
                        break;
                }

                switch (lexer.Lookahead)
                {
                    case '(':
                        literal.OpenDelimiter = '(';
                        literal.CloseDelimiter = ')';
                        break;

                    case '[':
                        literal.OpenDelimiter = '[';
                        literal.CloseDelimiter = ']';
                        break;

                    case '{':
                        literal.OpenDelimiter = '{';
                        literal.CloseDelimiter = '}';
                        break;

                    case '<':
                        literal.OpenDelimiter = '<';
                        literal.CloseDelimiter = '>';
                        break;

                    case '\r':
                    case '\n':
                    case ' ':
                    case '\t':
                        // If the `/` operator is valid, then so is the `%` operator, which means
                        // that a `%` followed by whitespace should be considered an operator,
                        // not a percent string.
                        if (validSymbols[ForwardSlashToken])
                        {
                            return false;
                        }
                        break;

                    case '|':
                    case '!':
                    case '#':
                    case '/':
                    case '\\':
                    case '@':
                    case '$':
                    case '%':
                    case '^':
                    case '&':
                    case '*':
                    case ')':
                    case ']':
                    case '}':
                    case '>':
                    // TODO: Implement %= as external rule and re-enable = as a valid
                    // unbalanced delimiter. That will be necessary due to ambiguity
                    // between &= assignment operator and %=...= as string
                    // content delimiter.
                    // case '=':
                    case '+':
                    case '-':
                    case '~':
                    case '`':
                    case ',':
                    case '.':
                    case '?':
                    case ':':
                    case ';':
                    case '_':
                    case '"':
                    case '\'':
                        literal.OpenDelimiter = lexer.Lookahead;
                        literal.CloseDelimiter = lexer.Lookahead;
                        break;
                    default:
                        return false;
                }

                lexer.Advance(false);
                return true;

            default:
                return false;
        }
    }

    private static void ScanHeredocWord(Lexer lexer, ref Heredoc heredoc)
    {
        var word = new List<byte>();
        int quote = 0;

        switch (lexer.Lookahead)
        {
            case '\'':
            case '"':
            case '`':
                quote = lexer.Lookahead;
                lexer.Advance(false);
                while (lexer.Lookahead != quote && !lexer.Eof())
                {
                    word.Add(unchecked((byte)lexer.Lookahead));
                    lexer.Advance(false);
                }
                lexer.Advance(false);
                break;

            default:
                if (IsLetterOrDigit(lexer.Lookahead) || lexer.Lookahead == '_')
                {
                    word.Add(unchecked((byte)lexer.Lookahead));
                    lexer.Advance(false);
                    while (IsLetterOrDigit(lexer.Lookahead) || lexer.Lookahead == '_')
                    {
                        word.Add(unchecked((byte)lexer.Lookahead));
                        lexer.Advance(false);
                    }
                }
                break;
        }

        heredoc.Word = word.ToArray();
        heredoc.AllowsInterpolation = quote != '\'';
    }

    private static bool ScanShortInterpolation(Lexer lexer, bool hasContent, ushort contentSymbol)
    {
        char start = (char)(byte)lexer.Lookahead;
        if (start == '@' || start == '$')
        {
            if (hasContent)
            {
                lexer.ResultSymbol = contentSymbol;
                return true;
            }
            lexer.MarkEnd();
            lexer.Advance(false);
            bool isShortInterpolation = false;
            if (start == '$')
            {
                if ("\0!@&`'+~=/\\,;.<>*$?:\"".Contains((char)(byte)lexer.Lookahead))
                {
                    isShortInterpolation = true;
                }
                else
                {
                    if (lexer.Lookahead == '-')
                    {
                        lexer.Advance(false);
                        isShortInterpolation = IsLetter(lexer.Lookahead) || lexer.Lookahead == '_';
                    }
                    else
                    {
                        isShortInterpolation = IsLetterOrDigit(lexer.Lookahead) || lexer.Lookahead == '_';
                    }
                }
            }
            if (start == '@')
            {
                if (lexer.Lookahead == '@')
                {
                    lexer.Advance(false);
                }
                isShortInterpolation = IsIdentifierCharacter((char)(byte)lexer.Lookahead) && !IsDigit(lexer.Lookahead);
            }

            if (isShortInterpolation)
            {
                lexer.ResultSymbol = ShortInterpolationToken;
                return true;
            }
        }
        return false;
    }

    private bool ScanHeredocContent(Lexer lexer)
    {
        ref Heredoc heredoc = ref CollectionsMarshal.AsSpan(openHeredocs)[0];
        int positionInWord = 0;
        bool lookForHeredocEnd = true;
        bool hasContent = false;

        while (true)
        {
            if (positionInWord == heredoc.Word.Length)
            {
                if (!hasContent)
                {
                    lexer.MarkEnd();
                }
                while (lexer.Lookahead == ' ' || lexer.Lookahead == '\t')
                {
                    lexer.Advance(false);
                }
                if (lexer.Lookahead == '\n' || lexer.Lookahead == '\r')
                {
                    if (hasContent)
                    {
                        lexer.ResultSymbol = HeredocContentToken;
                    }
                    else
                    {
                        openHeredocs.RemoveAt(0);
                        lexer.ResultSymbol = HeredocBodyEndToken;
                    }
                    return true;
                }
                hasContent = true;
                positionInWord = 0;
            }

            if (lexer.Eof())
            {
                lexer.MarkEnd();
                if (hasContent)
                {
                    lexer.ResultSymbol = HeredocContentToken;
                }
                else
                {
                    openHeredocs.RemoveAt(0);
                    lexer.ResultSymbol = HeredocBodyEndToken;
                }
                return true;
            }

            if (lookForHeredocEnd && positionInWord < heredoc.Word.Length &&
                lexer.Lookahead == unchecked((sbyte)heredoc.Word[positionInWord]))
            {
                lexer.Advance(false);
                positionInWord++;
            }
            else
            {
                positionInWord = 0;
                lookForHeredocEnd = false;

                if (heredoc.AllowsInterpolation && lexer.Lookahead == '\\')
                {
                    if (hasContent)
                    {
                        lexer.ResultSymbol = HeredocContentToken;
                        return true;
                    }
                    return false;
                }

                if (heredoc.AllowsInterpolation && lexer.Lookahead == '#')
                {
                    lexer.MarkEnd();
                    lexer.Advance(false);
                    if (lexer.Lookahead == '{')
                    {
                        if (hasContent)
                        {
                            lexer.ResultSymbol = HeredocContentToken;
                            return true;
                        }
                        return false;
                    }
                    if (ScanShortInterpolation(lexer, hasContent, HeredocContentToken))
                    {
                        return true;
                    }
                }
                else if (lexer.Lookahead == '\r' || lexer.Lookahead == '\n')
                {
                    if (lexer.Lookahead == '\r')
                    {
                        lexer.Advance(false);
                        if (lexer.Lookahead == '\n')
                        {
                            lexer.Advance(false);
                        }
                    }
                    else
                    {
                        lexer.Advance(false);
                    }
                    hasContent = true;
                    lookForHeredocEnd = true;
                    while (lexer.Lookahead == ' ' || lexer.Lookahead == '\t')
                    {
                        lexer.Advance(false);
                        if (!heredoc.EndWordIndentationAllowed)
                        {
                            lookForHeredocEnd = false;
                        }
                    }
                    lexer.MarkEnd();
                }
                else
                {
                    hasContent = true;
                    lexer.Advance(false);
                    lexer.MarkEnd();
                }
            }
        }
    }

    private bool ScanLiteralContent(Lexer lexer)
    {
        ref Literal literal = ref CollectionsMarshal.AsSpan(literals)[^1];
        bool hasContent = false;
        bool stopOnSpace = literal.Type == SymbolArrayStartToken || literal.Type == StringArrayStartToken;

        while (true)
        {
            if (stopOnSpace && IsWhitespace(lexer.Lookahead))
            {
                if (hasContent)
                {
                    lexer.MarkEnd();
                    lexer.ResultSymbol = StringContentToken;
                    return true;
                }
                return false;
            }
            if (lexer.Lookahead == literal.CloseDelimiter)
            {
                lexer.MarkEnd();
                if (literal.NestingDepth == 1)
                {
                    if (hasContent)
                    {
                        lexer.ResultSymbol = StringContentToken;
                    }
                    else
                    {
                        lexer.Advance(false);
                        if (literal.Type == RegexStartToken)
                        {
                            while (IsLower(lexer.Lookahead))
                            {
                                lexer.Advance(false);
                            }
                        }
                        literals.RemoveAt(literals.Count - 1);
                        lexer.ResultSymbol = StringEndToken;
                        lexer.MarkEnd();
                    }
                    return true;
                }
                literal.NestingDepth--;
                lexer.Advance(false);

            }
            else if (lexer.Lookahead == literal.OpenDelimiter)
            {
                literal.NestingDepth++;
                lexer.Advance(false);
            }
            else if (literal.AllowsInterpolation && lexer.Lookahead == '#')
            {
                lexer.MarkEnd();
                lexer.Advance(false);
                if (lexer.Lookahead == '{')
                {
                    if (hasContent)
                    {
                        lexer.ResultSymbol = StringContentToken;
                        return true;
                    }
                    return false;
                }
                if (ScanShortInterpolation(lexer, hasContent, StringContentToken))
                {
                    return true;
                }
            }
            else if (lexer.Lookahead == '\\')
            {
                if (literal.AllowsInterpolation)
                {
                    if (hasContent)
                    {
                        lexer.MarkEnd();
                        lexer.ResultSymbol = StringContentToken;
                        return true;
                    }
                    return false;
                }
                lexer.Advance(false);
                lexer.Advance(false);

            }
            else if (lexer.Eof())
            {
                lexer.Advance(false);
                lexer.MarkEnd();
                return false;
            }
            else
            {
                lexer.Advance(false);
            }

            hasContent = true;
        }
    }

    public bool Scan(Lexer lexer, ReadOnlySpan<bool> validSymbols)
    {
        hasLeadingWhitespace = false;

        // Contents of literals, which match any character except for some close delimiter
        if (!validSymbols[StringStartToken])
        {
            if ((validSymbols[StringContentToken] || validSymbols[StringEndToken]) && literals.Count > 0)
            {
                return ScanLiteralContent(lexer);
            }
            if ((validSymbols[HeredocContentToken] || validSymbols[HeredocBodyEndToken]) && openHeredocs.Count > 0)
            {
                return ScanHeredocContent(lexer);
            }
        }

        // Whitespace
        lexer.ResultSymbol = NoneToken;
        if (!ScanWhitespace(lexer, validSymbols))
        {
            return false;
        }
        if (lexer.ResultSymbol != NoneToken)
        {
            return true;
        }

        switch (lexer.Lookahead)
        {
            case '&':
                if (validSymbols[BlockAmpersandToken])
                {
                    lexer.Advance(false);
                    if (lexer.Lookahead != '&' && lexer.Lookahead != '.' && lexer.Lookahead != '=' &&
                        !IsWhitespace(lexer.Lookahead))
                    {
                        lexer.ResultSymbol = BlockAmpersandToken;
                        return true;
                    }
                    return false;
                }
                break;

            case '<':
                if (validSymbols[SingletonClassLeftAngleLeftAngleToken])
                {
                    lexer.Advance(false);
                    if (lexer.Lookahead == '<')
                    {
                        lexer.Advance(false);
                        lexer.ResultSymbol = SingletonClassLeftAngleLeftAngleToken;
                        return true;
                    }
                    return false;
                }
                break;

            case '*':
                if (validSymbols[SplatStarToken] || validSymbols[BinaryStarToken] || validSymbols[HashSplatStarStarToken] ||
                    validSymbols[BinaryStarStarToken])
                {
                    lexer.Advance(false);
                    if (lexer.Lookahead == '=')
                    {
                        return false;
                    }
                    if (lexer.Lookahead == '*')
                    {
                        if (validSymbols[HashSplatStarStarToken] || validSymbols[BinaryStarStarToken])
                        {
                            lexer.Advance(false);
                            if (lexer.Lookahead == '=')
                            {
                                return false;
                            }
                            if (validSymbols[BinaryStarStarToken] && !hasLeadingWhitespace)
                            {
                                lexer.ResultSymbol = BinaryStarStarToken;
                                return true;
                            }
                            if (validSymbols[HashSplatStarStarToken] && !IsWhitespace(lexer.Lookahead))
                            {
                                lexer.ResultSymbol = HashSplatStarStarToken;
                                return true;
                            }
                            if (validSymbols[BinaryStarStarToken])
                            {
                                lexer.ResultSymbol = BinaryStarStarToken;
                                return true;
                            }
                            if (validSymbols[HashSplatStarStarToken])
                            {
                                lexer.ResultSymbol = HashSplatStarStarToken;
                                return true;
                            }
                            return false;
                        }
                        return false;
                    }
                    if (validSymbols[BinaryStarToken] && !hasLeadingWhitespace)
                    {
                        lexer.ResultSymbol = BinaryStarToken;
                        return true;
                    }
                    if (validSymbols[SplatStarToken] && !IsWhitespace(lexer.Lookahead))
                    {
                        lexer.ResultSymbol = SplatStarToken;
                        return true;
                    }
                    if (validSymbols[BinaryStarToken])
                    {
                        lexer.ResultSymbol = BinaryStarToken;
                        return true;
                    }
                    if (validSymbols[SplatStarToken])
                    {
                        lexer.ResultSymbol = SplatStarToken;
                        return true;
                    }
                    return false;
                }
                break;

            case '-':
                if (validSymbols[UnaryMinusToken] || validSymbols[UnaryMinusNumToken] || validSymbols[BinaryMinusToken])
                {
                    lexer.Advance(false);
                    if (lexer.Lookahead != '=' && lexer.Lookahead != '>')
                    {
                        if (validSymbols[UnaryMinusNumToken] &&
                            (!validSymbols[BinaryStarToken] || hasLeadingWhitespace) &&
                            IsDigit(lexer.Lookahead))
                        {
                            lexer.ResultSymbol = UnaryMinusNumToken;
                            return true;
                        }
                        if (validSymbols[UnaryMinusToken] && hasLeadingWhitespace && !IsWhitespace(lexer.Lookahead))
                        {
                            lexer.ResultSymbol = UnaryMinusToken;
                        }
                        else if (validSymbols[BinaryMinusToken])
                        {
                            lexer.ResultSymbol = BinaryMinusToken;
                        }
                        else
                        {
                            lexer.ResultSymbol = UnaryMinusToken;
                        }
                        return true;
                    }
                    return false;
                }
                break;

            case ':':
                if (validSymbols[SymbolStartToken])
                {
                    var literal = new Literal();
                    literal.Type = SymbolStartToken;
                    literal.NestingDepth = 1;
                    lexer.Advance(false);

                    switch (lexer.Lookahead)
                    {
                        case '"':
                            lexer.Advance(false);
                            literal.OpenDelimiter = '"';
                            literal.CloseDelimiter = '"';
                            literal.AllowsInterpolation = true;
                            literals.Add(literal);
                            lexer.ResultSymbol = SymbolStartToken;
                            return true;

                        case '\'':
                            lexer.Advance(false);
                            literal.OpenDelimiter = '\'';
                            literal.CloseDelimiter = '\'';
                            literal.AllowsInterpolation = false;
                            literals.Add(literal);
                            lexer.ResultSymbol = SymbolStartToken;
                            return true;

                        default:
                            if (ScanSymbolIdentifier(lexer))
                            {
                                lexer.ResultSymbol = SimpleSymbolToken;
                                return true;
                            }
                            break;
                    }

                    return false;
                }
                break;

            case '[':
                // Treat a square bracket as an element reference if either:
                // * the bracket is not preceded by any whitespace
                // * an arbitrary expression is not valid at the current position.
                if (validSymbols[ElementReferenceBracketToken] &&
                    (!hasLeadingWhitespace || !validSymbols[StringStartToken]))
                {
                    lexer.Advance(false);
                    lexer.ResultSymbol = ElementReferenceBracketToken;
                    return true;
                }
                break;

            default:
                break;
        }

        // Identifier suffixes and unquoted hash keys.
        if (((validSymbols[HashKeySymbolToken] || validSymbols[IdentifierSuffixToken]) &&
             (IsLetter(lexer.Lookahead) || lexer.Lookahead == '_')) ||
            (validSymbols[ConstantSuffixToken] && IsUpper(lexer.Lookahead)))
        {
            ushort validIdentifierSymbol = IsUpper(lexer.Lookahead) ? ConstantSuffixToken : IdentifierSuffixToken;
            while (IsLetterOrDigit(lexer.Lookahead) || lexer.Lookahead == '_')
            {
                lexer.Advance(false);
            }

            if (validSymbols[HashKeySymbolToken] && lexer.Lookahead == ':')
            {
                lexer.MarkEnd();
                lexer.Advance(false);
                if (lexer.Lookahead != ':')
                {
                    lexer.ResultSymbol = HashKeySymbolToken;
                    return true;
                }
            }
            else if (validSymbols[validIdentifierSymbol] && lexer.Lookahead == '!')
            {
                lexer.Advance(false);
                if (lexer.Lookahead != '=')
                {
                    lexer.ResultSymbol = validIdentifierSymbol;
                    return true;
                }
            }

            return false;
        }

        // Open delimiters for literals
        if (validSymbols[StringStartToken])
        {
            var literal = new Literal();
            literal.NestingDepth = 1;

            if (lexer.Lookahead == '<')
            {
                lexer.Advance(false);
                if (lexer.Lookahead != '<')
                {
                    return false;
                }
                lexer.Advance(false);

                var heredoc = new Heredoc();
                if (lexer.Lookahead == '-' || lexer.Lookahead == '~')
                {
                    lexer.Advance(false);
                    heredoc.EndWordIndentationAllowed = true;
                }

                ScanHeredocWord(lexer, ref heredoc);
                if (heredoc.Word.Length == 0)
                {
                    return false;
                }
                openHeredocs.Add(heredoc);
                lexer.ResultSymbol = HeredocStartToken;
                return true;
            }

            if (ScanOpenDelimiter(lexer, ref literal, validSymbols))
            {
                literals.Add(literal);
                lexer.ResultSymbol = literal.Type;
                return true;
            }
            return false;
        }

        return false;
    }
}
