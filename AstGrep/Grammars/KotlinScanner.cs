using static TreeSitter.Grammars.Mehscan.ScannerCharacters;

namespace TreeSitter.Grammars.Mehscan;

// Port of scanner.c from the tree-sitter-kotlin-sg pin in native/vendor/packages.lock.
internal sealed class KotlinScanner : IExternalScanner
{
    private const ushort AutomaticSemicolonToken = 0;
    private const ushort MultilineCommentToken = 1;
    private const ushort StringStartToken = 2;
    private const ushort StringEndToken = 3;
    private const ushort StringContentToken = 4;
    private const ushort PrimaryConstructorKeywordToken = 5;
    private const ushort ImportDotToken = 6;
    private const ushort InterpolationExpressionStartToken = 7;
    private const ushort InterpolationIdentifierStartToken = 8;
    private const ushort ByDelegationHintToken = 9;

    private const int DelimiterLength = 3;
    private readonly byte[] delimiters = new byte[1024];
    private int delimiterCount;

    // Each stack entry stores the delimiter followed by the interpolation dollar count.
    private void PushDelimiter(bool triple, byte prefixLength)
    {
        delimiters[delimiterCount++] = (byte)(triple ? '"' + 1 : '"');
        delimiters[delimiterCount++] = prefixLength;
    }

    public uint Serialize(Span<byte> buffer)
    {
        delimiters.AsSpan(0, delimiterCount).CopyTo(buffer);
        return (uint)delimiterCount;
    }

    public void Deserialize(ReadOnlySpan<byte> buffer)
    {
        delimiterCount = buffer.Length % 2 == 0 ? buffer.Length : 0;
        buffer[..delimiterCount].CopyTo(delimiters);
    }

    private bool ScanStringStart(Lexer lexer)
    {
        if (delimiterCount == delimiters.Length) return false;

        // Count leading '$' signs (the interpolation prefix). Capped at 255.
        byte prefixLength = 0;
        while (lexer.Lookahead == '$')
        {
            lexer.Advance(false);
            if (prefixLength < 255) prefixLength++;
        }
        // Regular strings with no prefix still use a single '$' as the trigger.
        if (prefixLength == 0) prefixLength = 1;

        if (lexer.Lookahead != '"') return false;
        lexer.Advance(false);
        lexer.MarkEnd();
        for (int count = 1; count < DelimiterLength; ++count)
        {
            if (lexer.Lookahead != '"')
            {
                // It's not a triple quoted delimiter.
                PushDelimiter(triple: false, prefixLength);
                return true;
            }
            lexer.Advance(false);
        }
        lexer.MarkEnd();
        PushDelimiter(triple: true, prefixLength);
        return true;
    }

    private bool ScanStringContent(Lexer lexer, ReadOnlySpan<bool> validSymbols)
    {
        if (delimiterCount == 0) return false;
        byte prefixLength = delimiters[delimiterCount - 1];
        byte delimiter = delimiters[delimiterCount - 2];
        bool isTriple = (delimiter & 1) != 0;
        int endChar = delimiter & ~1;
        bool hasContent = false;
        while (lexer.Lookahead != 0)
        {
            if (lexer.Lookahead == '$')
            {
                // If we already have content, stop here so the caller can emit it
                // before we deal with the potential interpolation.
                if (hasContent)
                {
                    lexer.ResultSymbol = StringContentToken;
                    return true;
                }
                // Kotlin 2.1 multi-dollar interpolation: in a string with prefixLength N,
                // exactly N consecutive '$' followed by alpha/'{' triggers interpolation.
                // Excess leading '$' signs are literal string content.
                //
                // Strategy: consume the first '$' and MarkEnd there, then count
                // remaining '$' signs. If total > prefixLength, return StringContentToken
                // for just the first '$' (tree-sitter rewinds to MarkEnd). On the
                // next scan call, the remaining dollars will be re-examined.
                lexer.Advance(false);
                lexer.MarkEnd();
                ushort additionalDollars = 0;
                while (lexer.Lookahead == '$')
                {
                    lexer.Advance(false);
                    additionalDollars++;
                }
                ushort totalDollars = unchecked((ushort)(1 + additionalDollars));
                if (totalDollars >= prefixLength &&
                        (IsLetter(lexer.Lookahead) || lexer.Lookahead == '_' || lexer.Lookahead == '{'))
                {
                    if (totalDollars > prefixLength)
                    {
                        // Excess: emit first '$' as literal StringContentToken.
                        // MarkEnd is after the first '$'; tree-sitter rewinds there.
                        lexer.ResultSymbol = StringContentToken;
                        return true;
                    }
                    // Exact match: emit interpolation start token.
                    if (additionalDollars > 0)
                    {
                        lexer.MarkEnd();
                    }
                    if (validSymbols[InterpolationExpressionStartToken] &&
                            lexer.Lookahead == '{')
                    {
                        lexer.Advance(false);
                        // Empty interpolation "${}" is invalid Kotlin (compile error:
                        // "Expecting an expression"). Refuse to emit the interpolation
                        // token so the parser produces an ERROR node instead of matching
                        // a zero-width expression.
                        if (lexer.Lookahead == '}')
                        {
                            return false;
                        }
                        lexer.MarkEnd();
                        lexer.ResultSymbol = InterpolationExpressionStartToken;
                        return true;
                    }
                    if (validSymbols[InterpolationIdentifierStartToken] &&
                            (IsLetter(lexer.Lookahead) || lexer.Lookahead == '_'))
                    {
                        lexer.ResultSymbol = InterpolationIdentifierStartToken;
                        return true;
                    }
                    return false;
                }
                // Not enough '$' signs or not followed by alpha/'{':
                // all consumed dollars are literal string content.
                if (additionalDollars > 0)
                {
                    lexer.MarkEnd();
                }
                lexer.ResultSymbol = StringContentToken;
                return true;
            }
            if (lexer.Lookahead == '\\')
            {
                // if we see a \, then this might possibly escape a dollar sign
                // in which case, we should not defer to the interpolation
                lexer.Advance(false);
                // this dollar sign is escaped, so it must be content.
                // we consume it here so we don't enter the dollar sign case above,
                // which leaves the possibility that it is an interpolation
                if (lexer.Lookahead == '$')
                {
                    lexer.Advance(false);
                    // however this leaves an edgecase where an escaped dollar sign could
                    // appear at the end of a string (e.g "aa\$") which isn't handled
                    // correctly; if we were at the end of the string, terminate properly
                    if (lexer.Lookahead == endChar)
                    {
                        delimiterCount -= 2;
                        lexer.Advance(false);
                        lexer.MarkEnd();
                        lexer.ResultSymbol = StringEndToken;
                        return true;
                    }
                }
                else if (isTriple && lexer.Lookahead == endChar)
                {
                    // In triple-quoted strings, `\` is NOT an escape character. So `\"` is
                    // also literal backslash + quote, and the `"` might be the start of
                    // the closing `"""`. Don't advance past it (at the end of the while
                    // loop). Let the next iteration handle it.
                    hasContent = true;
                    continue;
                }
            }
            else if (lexer.Lookahead == endChar)
            {
                if (isTriple)
                {
                    lexer.MarkEnd();
                    for (int count = 1; count < DelimiterLength; ++count)
                    {
                        lexer.Advance(false);
                        if (lexer.Lookahead != endChar)
                        {
                            lexer.MarkEnd();
                            lexer.ResultSymbol = StringContentToken;
                            return true;
                        }
                    }

                    /* This is so if we lex something like
                          """foo"""
                                ^
                          where we are at the `f`, we should quit after
                          reading `foo`, and ascribe it to StringContentToken.

                          Then, we restart and try to read the end.
                          This is to prevent `foo` from being absorbed into
                          the StringEndToken token.
                      */
                    if (hasContent && lexer.Lookahead == endChar)
                    {
                        lexer.ResultSymbol = StringContentToken;
                        return true;
                    }

                    /* Since the string internals are all hidden in the syntax
                          tree anyways, there's no point in going to the effort of
                          specifically separating the string end from string contents.
                          If we see a bunch of quotes in a row, then we just go until
                          they stop appearing, then stop lexing and call it the
                          string's end.
                      */
                    lexer.ResultSymbol = StringEndToken;
                    lexer.MarkEnd();
                    while (lexer.Lookahead == endChar)
                    {
                        lexer.Advance(false);
                        lexer.MarkEnd();
                    }
                    delimiterCount -= 2;
                    return true;
                }
                if (hasContent)
                {
                    lexer.MarkEnd();
                    lexer.ResultSymbol = StringContentToken;
                    return true;
                }
                delimiterCount -= 2;
                lexer.Advance(false);
                lexer.MarkEnd();
                lexer.ResultSymbol = StringEndToken;
                return true;
            }
            lexer.Advance(false);
            hasContent = true;
        }
        return false;
    }


    private static bool ScanMultilineComment(Lexer lexer)
    {
        if (lexer.Lookahead != '/') return false;
        lexer.Advance(false);
        if (lexer.Lookahead != '*') return false;
        lexer.Advance(false);

        bool afterStar = false;
        int nestingDepth = 1;
        while (true)
        {
            switch (lexer.Lookahead)
            {
                case '*':
                    lexer.Advance(false);
                    afterStar = true;
                    break;
                case '/':
                    lexer.Advance(false);
                    if (afterStar)
                    {
                        afterStar = false;
                        nestingDepth -= 1;
                        if (nestingDepth == 0)
                        {
                            lexer.ResultSymbol = MultilineCommentToken;
                            lexer.MarkEnd();
                            return true;
                        }
                    }
                    else
                    {
                        afterStar = false;
                        if (lexer.Lookahead == '*')
                        {
                            nestingDepth += 1;
                            lexer.Advance(false);
                        }
                    }
                    break;
                case '\0':
                    // Accept unterminated block comments at EOF rather than rejecting them.
                    // This matches JetBrains PSI behavior which recognizes unclosed /* as a
                    // BLOCK_COMMENT token (plus an error element). Without this, the scanner
                    // returns false and tree-sitter tries to parse the comment delimiters
                    // as operators/expressions.
                    if (lexer.Eof())
                    {
                        lexer.ResultSymbol = MultilineCommentToken;
                        lexer.MarkEnd();
                        return true;
                    }
                    return false;
                default:
                    lexer.Advance(false);
                    afterStar = false;
                    break;
            }
        }
    }

    private static bool IsWordCharacter(int value) => IsLetterOrDigit(value) || value == '_';

    // The caller has already checked the first character.
    private static bool ScanForWord(Lexer lexer, string remaining)
    {
        lexer.Advance(true);
        return CheckWord(lexer, remaining);
    }

    // Check if a sequence of characters matches the given word and is followed
    // by a non-word character. Uses Advance(true) so characters are not included in
    // the current token.
    private static bool CheckWord(Lexer lexer, string word)
    {
        for (int i = 0; i < word.Length; i++)
        {
            if (lexer.Lookahead != word[i]) return false;
            lexer.Advance(true);
        }
        return !IsWordCharacter(lexer.Lookahead);
    }

    // Skip whitespace (space, tab, newline, CR) and comments (// and nested /* */)
    // using Advance(true) so characters are not included in the current token.
    // Returns false if a bare '/' is encountered (not a comment), true otherwise.
    private static bool SkipWhitespaceAndComments(Lexer lexer)
    {
        while (true)
        {
            while (IsWhitespace(lexer.Lookahead)) lexer.Advance(true);
            if (lexer.Lookahead != '/') return true;
            lexer.Advance(true);
            if (lexer.Lookahead == '/')
            {
                // Line comment — skip to end of line
                lexer.Advance(true);
                while (lexer.Lookahead != '\n' && lexer.Lookahead != '\r' &&
                              !lexer.Eof())
                {
                    lexer.Advance(true);
                }
            }
            else if (lexer.Lookahead == '*')
            {
                // Block comment — skip to */ (with nesting)
                lexer.Advance(true);
                int depth = 1;
                while (depth > 0 && !lexer.Eof())
                {
                    if (lexer.Lookahead == '*')
                    {
                        lexer.Advance(true);
                        if (lexer.Lookahead == '/') { lexer.Advance(true); depth--; }
                    }
                    else if (lexer.Lookahead == '/')
                    {
                        lexer.Advance(true);
                        if (lexer.Lookahead == '*') { lexer.Advance(true); depth++; }
                    }
                    else
                    {
                        lexer.Advance(true);
                    }
                }
            }
            else
            {
                // Bare '/' — not a comment
                return false;
            }
        }
    }

    // After ScanForWord has matched "else", peek past optional whitespace
    // and comments for "->". If found, this is a when-entry's `else ->`,
    // not an if-else. Uses Advance(true) so characters are not included in the
    // current token.
    private static bool FollowedByArrow(Lexer lexer)
    {
        if (!SkipWhitespaceAndComments(lexer)) return false;
        if (lexer.Lookahead != '-') return false;
        lexer.Advance(true);
        return lexer.Lookahead == '>';
    }

    // Check if the current position has a visibility modifier (public, private,
    // protected, internal) followed by horizontal whitespace and "constructor".
    // Uses Advance(true) — safe to call speculatively since no token boundary is changed.
    private static bool CheckModifierThenConstructor(Lexer lexer)
    {
        // Buffer the first word to identify the modifier
        Span<char> word = stackalloc char[19];
        int len = 0;
        while (IsWordCharacter(lexer.Lookahead) && len < 19)
        {
            word[len++] = (char)lexer.Lookahead;
            lexer.Advance(true);
        }
        if (word[..len] is not ("public" or "private" or "protected" or "internal"))
        {
            return false;
        }

        // Skip horizontal whitespace (not newlines)
        while (lexer.Lookahead == ' ' || lexer.Lookahead == '\t') lexer.Advance(true);

        return CheckWord(lexer, "constructor");
    }

    // Look ahead past one or more annotations (e.g. @Bar, @com.example.Bar,
    // @Bar(x=1)) and optional visibility modifier, then check for 'constructor'.
    // All characters are consumed with Advance(true) so nothing affects token boundaries.
    private static bool CheckAnnotationThenConstructor(Lexer lexer)
    {
        // Skip one or more '@annotation' sequences
        while (lexer.Lookahead == '@')
        {
            lexer.Advance(true); // skip '@'
            if (!IsWordCharacter(lexer.Lookahead)) return false;
            // Read annotation name, including dot-separated qualifiers
            // (e.g. com.example.Inject)
            while (IsWordCharacter(lexer.Lookahead)) lexer.Advance(true);
            while (lexer.Lookahead == '.')
            {
                lexer.Advance(true); // skip '.'
                if (!IsWordCharacter(lexer.Lookahead)) break;
                while (IsWordCharacter(lexer.Lookahead)) lexer.Advance(true);
            }
            // Skip optional '(...)' argument list (handle nested parens and strings)
            if (lexer.Lookahead == '(')
            {
                int depth = 1;
                lexer.Advance(true);
                while (depth > 0 && lexer.Lookahead != '\0' && !lexer.Eof())
                {
                    if (lexer.Lookahead == '"')
                    {
                        // Skip over string literal to avoid miscounting parens inside strings
                        lexer.Advance(true);
                        while (lexer.Lookahead != '"' && lexer.Lookahead != '\0' && !lexer.Eof())
                        {
                            if (lexer.Lookahead == '\\') lexer.Advance(true); // skip escaped char
                            lexer.Advance(true);
                        }
                        if (lexer.Lookahead == '"') lexer.Advance(true); // skip closing quote
                    }
                    else
                    {
                        if (lexer.Lookahead == '(') depth++;
                        else if (lexer.Lookahead == ')') depth--;
                        lexer.Advance(true);
                    }
                }
            }
            // Skip whitespace and newlines between annotations or before constructor
            while (IsWhitespace(lexer.Lookahead)) lexer.Advance(true);
        }
        // Allow an optional visibility modifier before 'constructor'
        if (IsWordCharacter(lexer.Lookahead) && lexer.Lookahead != 'c')
        {
            return CheckModifierThenConstructor(lexer);
        }
        // Check directly for 'constructor'
        return CheckWord(lexer, "constructor");
    }

    private static bool ScanAutomaticSemicolon(Lexer lexer, ReadOnlySpan<bool> validSymbols)
    {
        lexer.ResultSymbol = AutomaticSemicolonToken;
        lexer.MarkEnd();

        bool sameLine = true;
        while (true)
        {
            if (lexer.Eof()) return true;

            if (lexer.Lookahead == ';')
            {
                lexer.Advance(false);
                lexer.MarkEnd();
                return true;
            }

            if (!IsWhitespace(lexer.Lookahead)) break;

            if (lexer.Lookahead == '\n')
            {
                lexer.Advance(true);
                sameLine = false;
                break;
            }

            if (lexer.Lookahead == '\r')
            {
                lexer.Advance(true);

                if (lexer.Lookahead == '\n') lexer.Advance(true);

                sameLine = false;
                break;
            }

            lexer.Advance(true);
        }

        while (IsWhitespace(lexer.Lookahead)) lexer.Advance(true);

        if (sameLine)
        {
            switch (lexer.Lookahead)
            {
                // Insert imaginary semicolon before an 'import' but not in front
                // of other words or keywords starting with 'i'
                case 'i':
                    return ScanForWord(lexer, "mport");

                case ';':
                    lexer.Advance(false);
                    lexer.MarkEnd();
                    return true;

                // Don't insert a semicolon in other cases
                default:
                    return false;
            }
        }

        switch (lexer.Lookahead)
        {
            case ',':
            case '.':
            case ':':
            case '*':
            case '%':
            case '>':
            case '<':
            case '=':
            case '{':
            case '[':
            case '(':
            case '?':
            case '|':
            case '&':
                return false;

            // Handle `/` — could be division, line comment, or block comment.
            // For division: no ASI (continuation operator).
            // For line comments (`//`): skip the comment(s) and check the next
            // real token. If continuation, suppress ASI (return false — tree-sitter
            // resets, parses lineComment internally, then re-checks ASI).
            // If non-continuation, insert ASI (return true at original MarkEnd).
            // For block comments (`/*`): advance through the comment and produce
            // MultilineCommentToken. The parser then re-calls the scanner for the ASI
            // decision on whatever token follows the comment.
            case '/':
                {
                    lexer.Advance(false);
                    if (lexer.Lookahead == '/')
                    {
                        // Line comment — skip to end of line using Advance(true) since
                        // lineComment is an internal token (the grammar handles it).
                        lexer.Advance(true);
                        while (lexer.Lookahead != '\n' && lexer.Lookahead != '\r' &&
                                      lexer.Lookahead != 0 && !lexer.Eof())
                        {
                            lexer.Advance(true);
                        }
                        // Skip any whitespace and further comments after this line comment.
                        // A bare '/' (division) after comments is a continuation operator.
                        if (!SkipWhitespaceAndComments(lexer)) return false;
                        // Now check the next real token.
                        switch (lexer.Lookahead)
                        {
                            case '.':
                            case ',':
                            case ':':
                            case '*':
                            case '%':
                            case '>':
                            case '<':
                            case '=':
                            case '{':
                            case '[':
                            case '(':
                            case '?':
                            case '|':
                            case '&':
                            case '/':
                                return false;
                            case '!':
                                lexer.Advance(true);
                                if (lexer.Lookahead == '=') return false;
                                return true;
                            case 'e':
                                if (ScanForWord(lexer, "lse"))
                                {
                                    if (FollowedByArrow(lexer)) return true;
                                    return false;
                                }
                                return true;
                            case 'a':
                                if (ScanForWord(lexer, "s")) return false;
                                return true;
                            case 'w':
                                if (ScanForWord(lexer, "here")) return false;
                                return true;
                            case 'c':
                                if (ScanForWord(lexer, "atch")) return false;
                                return true;
                            case 'b':
                                if (validSymbols[ByDelegationHintToken] &&
                                        ScanForWord(lexer, "y")) return false;
                                return true;
                            case 'f':
                                if (ScanForWord(lexer, "inally")) return false;
                                return true;
                            default:
                                return true;
                        }
                    }
                    else if (lexer.Lookahead == '*')
                    {
                        // Block comment after a newline. Use advance() to read through the
                        // comment so the content is available for MultilineCommentToken if we
                        // decide to produce it. DON'T call MarkEnd yet — we defer that
                        // decision until we know what follows the comment.
                        lexer.Advance(false);
                        int nestingDepth = 1;
                        bool afterStar = false;
                        while (nestingDepth > 0 && !lexer.Eof())
                        {
                            switch (lexer.Lookahead)
                            {
                                case '*':
                                    lexer.Advance(false);
                                    afterStar = true;
                                    break;
                                case '/':
                                    lexer.Advance(false);
                                    if (afterStar)
                                    {
                                        afterStar = false;
                                        nestingDepth--;
                                    }
                                    else
                                    {
                                        if (lexer.Lookahead == '*')
                                        {
                                            nestingDepth++;
                                            lexer.Advance(false);
                                        }
                                        afterStar = false;
                                    }
                                    break;
                                case '\0':
                                    if (lexer.Eof())
                                    {
                                        // Unterminated block comment at EOF — produce it.
                                        lexer.ResultSymbol = MultilineCommentToken;
                                        lexer.MarkEnd();
                                        return true;
                                    }
                                    goto default;
                                default:
                                    lexer.Advance(false);
                                    afterStar = false;
                                    break;
                            }
                        }
                        // Skip whitespace after the block comment. Don't skip further
                        // comments — the continuation switch handles '/' and '*', so
                        // subsequent comments will be correctly treated as continuation.
                        // Skipping them here would swallow them (they'd never appear
                        // as separate tokens in the parse tree).
                        while (IsWhitespace(lexer.Lookahead)) lexer.Advance(true);
                        // Check the next real token to decide: MultilineCommentToken or ASI?
                        //
                        // IMPORTANT: For keyword checks (else, as, where, !=), we must
                        // call MarkEnd BEFORE ScanForWord/skip, because those functions
                        // advance the cursor past the keyword. If MarkEnd were called
                        // after, the MultilineCommentToken span would swallow the keyword
                        // and the parser would never see it.
                        switch (lexer.Lookahead)
                        {
                            case '.':
                            case ',':
                            case ':':
                            case '%':
                            case '>':
                            case '<':
                            case '=':
                            case '{':
                            case '[':
                            case '(':
                            case '?':
                            case '|':
                            case '&':
                            case '/':
                            case '*':
                                // Continuation operator — produce MultilineCommentToken.
                                lexer.MarkEnd();
                                lexer.ResultSymbol = MultilineCommentToken;
                                return true;
                            case '!':
                                // MarkEnd before consuming '!' so it's not swallowed.
                                lexer.MarkEnd();
                                lexer.Advance(true);
                                if (lexer.Lookahead == '=')
                                {
                                    // != is continuation — produce MultilineCommentToken.
                                    lexer.ResultSymbol = MultilineCommentToken;
                                    return true;
                                }
                                // Unary ! — not continuation. Produce ASI at original
                                // position (MarkEnd was at P0 before, now at '!' position,
                                // but the token has no advance()d content past the comment,
                                // so tree-sitter will re-scan from here).
                                return true;
                            case 'e':
                                lexer.MarkEnd();
                                if (ScanForWord(lexer, "lse"))
                                {
                                    if (FollowedByArrow(lexer)) return true;
                                    lexer.ResultSymbol = MultilineCommentToken;
                                    return true;
                                }
                                return true;
                            case 'a':
                                lexer.MarkEnd();
                                if (ScanForWord(lexer, "s"))
                                {
                                    lexer.ResultSymbol = MultilineCommentToken;
                                    return true;
                                }
                                return true;
                            case 'w':
                                lexer.MarkEnd();
                                if (ScanForWord(lexer, "here"))
                                {
                                    lexer.ResultSymbol = MultilineCommentToken;
                                    return true;
                                }
                                return true;
                            case 'b':
                                if (validSymbols[ByDelegationHintToken])
                                {
                                    lexer.MarkEnd();
                                    if (ScanForWord(lexer, "y"))
                                    {
                                        lexer.ResultSymbol = MultilineCommentToken;
                                        return true;
                                    }
                                }
                                return true;
                            default:
                                // the original position (P0, before the comment), so the
                                // ASI token is zero-width. The block comment will be
                                // re-scanned as MultilineCommentToken on the next parse step.
                                return true;
                        }
                    }
                    // Bare `/` (not `//` or `/*`) — division. No ASI.
                    return false;
                }

            // In Kotlin, `+` and `-` after a newline are always prefix operators,
            // not binary continuation. If a binary operation is intended, the
            // operator must be placed at the end of the previous line:
            //   a +       // binary: a + b
            //     b
            //   a         // prefix: a; +b
            //   + b
            // The grammar ensures AutomaticSemicolonToken is only valid where a
            // statement could end, so this won't fire inside () or [] where
            // newlines don't terminate statements.
            case '+':
            case '-':
                return true;

            // Don't insert a semicolon before `!=`, but do insert one before a unary `!`.
            case '!':
                lexer.Advance(true);
                return lexer.Lookahead != '=';

            // Don't insert a semicolon before 'by' in delegation contexts.
            // Gated on ByDelegationHintToken so `by` remains a usable soft-keyword
            // identifier in non-delegation positions.
            case 'b':
                return !(validSymbols[ByDelegationHintToken] &&
                                  ScanForWord(lexer, "y"));

            // Don't insert a semicolon before an else, unless it's
            // followed by "->" (a when-entry's else, not an if-else).
            case 'e':
                if (!ScanForWord(lexer, "lse")) return true;
                return FollowedByArrow(lexer);

            // Don't insert a semicolon before an as
            case 'a':
                return !ScanForWord(lexer, "s");

            // Don't insert a semicolon before a where
            case 'w':
                return !ScanForWord(lexer, "here");

            // Visibility modifiers can continue a primary constructor declaration on the next line.
            case 'i':
            case 'p':
                return !(CanScanConstructor(validSymbols) && CheckModifierThenConstructor(lexer));

            // Emit the external constructor token directly across a newline.
            case 'c':
                if (CanScanConstructor(validSymbols))
                {
                    ScanConstructor(lexer);
                    // A partial constructor match consumes lookahead, so keep the original
                    // semicolon when the lookahead fails.
                    return true;
                }
                return !ScanForWord(lexer, "atch");

            // Don't insert a semicolon before finally (continues tryExpression)
            case 'f':
                return !ScanForWord(lexer, "inally");

            // Don't insert a semicolon before an annotation that precedes 'constructor'
            // e.g. `class Foo\n@Bar\nconstructor(...)` — the @Bar is a constructor modifier
            case '@':
                return !(CanScanConstructor(validSymbols) && CheckAnnotationThenConstructor(lexer));

            case ';':
                lexer.Advance(false);
                lexer.MarkEnd();
                return true;

            default:
                return true;
        }
    }


    // Scan a dot in import identifiers. Matches '.' normally, but when the dot
    // is followed by a newline and then the 'import' keyword, produces an
    // AutomaticSemicolonToken (zero-width, before the dot) instead. This cleanly
    // terminates the current importHeader, preventing malformed imports
    // (e.g. trailing dots) from bleeding into subsequent valid imports.
    private static bool ScanImportDot(Lexer lexer)
    {
        if (lexer.Lookahead != '.') return false;

        // Mark end BEFORE consuming the dot — this is where ASI would go
        lexer.MarkEnd();

        lexer.Advance(false);

        // Peek ahead: skip horizontal whitespace, check for newline
        bool foundNewline = false;
        while (IsWhitespace(lexer.Lookahead))
        {
            if (lexer.Lookahead == '\n' || lexer.Lookahead == '\r')
            {
                foundNewline = true;
            }
            lexer.Advance(true);
        }

        if (foundNewline && lexer.Lookahead == 'i' &&
                ScanForWord(lexer, "mport"))
        {
            // Trailing dot followed by 'import' on next line — produce ASI
            // instead of the dot. MarkEnd was set before the dot, so the
            // semicolon is zero-width at that position.
            lexer.ResultSymbol = AutomaticSemicolonToken;
            return true;
        }

        // Normal dot — include it in the token
        lexer.ResultSymbol = ImportDotToken;
        lexer.MarkEnd();
        return true;
    }

    // Recovery enables every token, including string content.
    private static bool CanScanConstructor(ReadOnlySpan<bool> validSymbols) =>
        validSymbols[PrimaryConstructorKeywordToken] && !validSymbols[StringContentToken];

    private static bool ScanConstructor(Lexer lexer)
    {
        foreach (char character in "constructor")
        {
            if (lexer.Lookahead != character) return false;
            lexer.Advance(false);
        }
        if (IsWordCharacter(lexer.Lookahead)) return false;

        lexer.ResultSymbol = PrimaryConstructorKeywordToken;
        lexer.MarkEnd();
        return true;
    }

    public bool Scan(Lexer lexer, ReadOnlySpan<bool> validSymbols)
    {
        // ByDelegationHintToken is declared in the grammar (optional, before `by` in
        // explicit_delegation and property_delegate) purely so it appears in
        // validSymbols when the parser is in a delegation context. The scanner
        // never emits it; it's used only as a context flag in ScanAutomaticSemicolon.
        if (validSymbols[AutomaticSemicolonToken] && ScanAutomaticSemicolon(lexer, validSymbols))
            return true;

        if (validSymbols[ImportDotToken] && ScanImportDot(lexer))
            return true;

        if (CanScanConstructor(validSymbols))
        {
            while (IsWhitespace(lexer.Lookahead)) lexer.Advance(true);
            if (ScanConstructor(lexer)) return true;
        }

        // content, end, or interpolation start
        if (validSymbols[StringContentToken] || validSymbols[InterpolationExpressionStartToken] ||
                validSymbols[InterpolationIdentifierStartToken])
        {
            if (ScanStringContent(lexer, validSymbols)) return true;
        }

        // a string might follow after some whitespace, so we can't lookahead
        // until we get rid of it
        while (IsWhitespace(lexer.Lookahead)) lexer.Advance(true);

        if (validSymbols[StringStartToken] && ScanStringStart(lexer))
        {
            lexer.ResultSymbol = StringStartToken;
            return true;
        }

        return validSymbols[MultilineCommentToken] && ScanMultilineComment(lexer);
    }
}
