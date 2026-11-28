// External scanner for the pinned tree-sitter-c-sharp grammar.
using System.Runtime.InteropServices;

namespace TreeSitter.Grammars.Mehscan;

internal sealed class CSharpScanner : IExternalScanner
{
    private const int OptSemi = 0;
    private const int InterpolationRegularStart = 1;
    private const int InterpolationVerbatimStart = 2;
    private const int InterpolationRawStart = 3;
    private const int InterpolationStartQuote = 4;
    private const int InterpolationEndQuote = 5;
    private const int InterpolationOpenBrace = 6;
    private const int InterpolationCloseBrace = 7;
    private const int InterpolationStringContent = 8;
    private const int RawStringStart = 9;
    private const int RawStringEnd = 10;
    private const int RawStringContent = 11;

    private const byte Regular = 1, Verbatim = 2, Raw = 4;

    private struct Interpolation
    {
        internal byte DollarCount, OpenBraceCount, QuoteCount, StringType;
    }

    private byte rawQuoteCount;
    private readonly List<Interpolation> stack = [];

    public uint Serialize(Span<byte> buffer)
    {
        if (2 + stack.Count * 4 > buffer.Length) return 0;
        int i = 0;
        buffer[i++] = rawQuoteCount;
        buffer[i++] = (byte)stack.Count;
        foreach (var frame in stack)
        {
            buffer[i++] = frame.DollarCount;
            buffer[i++] = frame.OpenBraceCount;
            buffer[i++] = frame.QuoteCount;
            buffer[i++] = frame.StringType;
        }
        return (uint)i;
    }

    public void Deserialize(ReadOnlySpan<byte> buffer)
    {
        stack.Clear();
        rawQuoteCount = 0;
        if (buffer.IsEmpty) return;
        rawQuoteCount = buffer[0];
        for (int i = 2; i < buffer.Length; i += 4)
            stack.Add(new Interpolation
            {
                DollarCount = buffer[i],
                OpenBraceCount = buffer[i + 1],
                QuoteCount = buffer[i + 2],
                StringType = buffer[i + 3]
            });
    }

    private static bool IsSpace(int c) => c == ' ' || c is >= 9 and <= 13;

    public bool Scan(Lexer lexer, ReadOnlySpan<bool> validSymbols)
    {
        byte braceAdvanced = 0;
        byte quoteCount = 0;
        bool didAdvance = false;

        // error recovery, gives better trees this way
        if (validSymbols[OptSemi] && validSymbols[InterpolationRegularStart])
        {
            return false;
        }

        if (validSymbols[OptSemi])
        {
            lexer.ResultSymbol = OptSemi;
            if (lexer.Lookahead == ';')
            {
                lexer.Advance(false);
            }
            return true;
        }

        if (validSymbols[RawStringStart])
        {
            while (IsSpace(lexer.Lookahead))
            {
                lexer.Advance(true);
            }

            if (lexer.Lookahead == '"')
            {
                while (lexer.Lookahead == '"')
                {
                    lexer.Advance(false);
                    quoteCount++;
                }

                if (quoteCount >= 3)
                {
                    lexer.ResultSymbol = RawStringStart;
                    rawQuoteCount = quoteCount;
                    return true;
                }
            }
        }

        if (validSymbols[RawStringEnd] && lexer.Lookahead == '"')
        {
            while (lexer.Lookahead == '"')
            {
                lexer.Advance(false);
                quoteCount++;
            }

            if (quoteCount == rawQuoteCount)
            {
                lexer.ResultSymbol = RawStringEnd;
                rawQuoteCount = 0;
                return true;
            }

            didAdvance = quoteCount > 0;
        }

        if (validSymbols[RawStringContent])
        {
            while (lexer.Lookahead != 0)
            {
                if (lexer.Lookahead == '"')
                {
                    lexer.MarkEnd();
                    quoteCount = 0;

                    while (lexer.Lookahead == '"')
                    {
                        lexer.Advance(false);
                        quoteCount++;
                    }

                    if (quoteCount == rawQuoteCount)
                    {
                        lexer.ResultSymbol = RawStringContent;
                        return true;
                    }
                }
                lexer.Advance(false);
                didAdvance = true;
            }
            lexer.MarkEnd();
            lexer.ResultSymbol = RawStringContent;
            return true;
        }

        if (validSymbols[InterpolationRegularStart] || validSymbols[InterpolationVerbatimStart] ||
            validSymbols[InterpolationRawStart])
        {
            while (IsSpace(lexer.Lookahead))
            {
                lexer.Advance(true);
            }

            byte dollarAdvanced = 0;

            bool isVerbatim = false;

            if (lexer.Lookahead == '@')
            {
                isVerbatim = true;
                lexer.Advance(false);
            }

            while (lexer.Lookahead == '$' && quoteCount == 0)
            {
                lexer.Advance(false);
                dollarAdvanced++;
            }

            if (dollarAdvanced > 0 && (lexer.Lookahead == '"' || lexer.Lookahead == '@'))
            {
                lexer.ResultSymbol = InterpolationRegularStart;
                var interpolation = new Interpolation { DollarCount = dollarAdvanced };

                if (isVerbatim || lexer.Lookahead == '@')
                {
                    if (lexer.Lookahead == '@')
                    {
                        lexer.Advance(false);
                        isVerbatim = true;
                    }
                    lexer.ResultSymbol = InterpolationVerbatimStart;
                    interpolation.StringType = Verbatim;
                }

                lexer.MarkEnd();
                lexer.Advance(false);

                if (lexer.Lookahead == '"' && !isVerbatim)
                {
                    lexer.Advance(false);
                    if (lexer.Lookahead == '"')
                    {
                        lexer.ResultSymbol = InterpolationRawStart;
                        interpolation.StringType |= Raw;
                        stack.Add(interpolation);
                    }
                    // If we find 1 or 3 quotes, we push an interpolation.
                    // If there's only two quotes, that's just an empty string
                }
                else
                {
                    interpolation.StringType |= Regular;
                    stack.Add(interpolation);
                }

                return true;
            }
        }

        if (validSymbols[InterpolationStartQuote] && stack.Count > 0)
        {
            ref var frame = ref CollectionsMarshal.AsSpan(stack)[^1];

            if ((frame.StringType & (Verbatim | Regular)) != 0)
            {
                if (lexer.Lookahead == '"')
                {
                    lexer.Advance(false);
                    frame.QuoteCount++;
                }
            }
            else
            {
                while (lexer.Lookahead == '"')
                {
                    lexer.Advance(false);
                    frame.QuoteCount++;
                }
            }

            lexer.ResultSymbol = InterpolationStartQuote;
            return frame.QuoteCount > 0;
        }

        if (validSymbols[InterpolationEndQuote] && stack.Count > 0)
        {
            ref var frame = ref CollectionsMarshal.AsSpan(stack)[^1];

            while (lexer.Lookahead == '"')
            {
                lexer.Advance(false);
                quoteCount++;
            }

            if (quoteCount == frame.QuoteCount)
            {
                lexer.ResultSymbol = InterpolationEndQuote;
                stack.RemoveAt(stack.Count - 1);
                return true;
            }

            didAdvance = quoteCount > 0;
        }

        if (validSymbols[InterpolationOpenBrace] && stack.Count > 0)
        {
            ref var frame = ref CollectionsMarshal.AsSpan(stack)[^1];

            while (lexer.Lookahead == '{' && braceAdvanced < frame.DollarCount)
            {
                lexer.Advance(false);
                braceAdvanced++;
            }

            if (braceAdvanced > 0 && braceAdvanced == frame.DollarCount &&
                (braceAdvanced == 0 || lexer.Lookahead != '{'))
            {
                frame.OpenBraceCount = braceAdvanced;
                lexer.ResultSymbol = InterpolationOpenBrace;
                return true;
            }
        }

        if (validSymbols[InterpolationCloseBrace] && stack.Count > 0)
        {
            byte closeBraceAdvanced = 0;
            ref var frame = ref CollectionsMarshal.AsSpan(stack)[^1];

            while (IsSpace(lexer.Lookahead))
            {
                lexer.Advance(false);
            }

            while (lexer.Lookahead == '}')
            {
                lexer.Advance(false);
                closeBraceAdvanced++;

                if (closeBraceAdvanced == frame.OpenBraceCount)
                {
                    frame.OpenBraceCount = 0;
                    lexer.ResultSymbol = InterpolationCloseBrace;
                    return true;
                }
            }

            return false;
        }

        if (validSymbols[InterpolationStringContent] && stack.Count > 0)
        {
            lexer.ResultSymbol = InterpolationStringContent;
            ref var frame = ref CollectionsMarshal.AsSpan(stack)[^1];

            while (lexer.Lookahead != 0)
            {
                // top-down approach, first see if it's raw
                if ((frame.StringType & Raw) != 0)
                {
                    if (lexer.Lookahead == '"')
                    {
                        lexer.MarkEnd();
                        lexer.Advance(false);
                        if (lexer.Lookahead == '"')
                        {
                            lexer.Advance(false);
                            byte quoteAdvanced = 2;
                            while (lexer.Lookahead == '"')
                            {
                                quoteAdvanced++;
                                lexer.Advance(false);
                            }
                            if (quoteAdvanced == frame.QuoteCount)
                            {
                                return didAdvance;
                            }
                        }
                    }

                    if (lexer.Lookahead == '{')
                    {
                        lexer.MarkEnd();

                        while (lexer.Lookahead == '{' && braceAdvanced < frame.OpenBraceCount)
                        {
                            lexer.Advance(false);
                            braceAdvanced++;
                        }

                        if (braceAdvanced == frame.OpenBraceCount &&
                            (braceAdvanced == 0 || lexer.Lookahead != '{'))
                        {
                            return didAdvance;
                        }
                    }
                }

                // then verbatim, since it could be verbatim + raw, but run the raw branch first
                else if ((frame.StringType & Verbatim) != 0)
                {
                    if (lexer.Lookahead == '"')
                    {
                        lexer.MarkEnd();
                        lexer.Advance(false);
                        if (lexer.Lookahead == '"')
                        {
                            lexer.Advance(false);
                            continue;
                        }
                        return didAdvance;
                    }

                    if (lexer.Lookahead == '{')
                    {
                        lexer.MarkEnd();

                        while (lexer.Lookahead == '{' && braceAdvanced < frame.OpenBraceCount)
                        {
                            lexer.Advance(false);
                            braceAdvanced++;
                        }

                        if (braceAdvanced == frame.OpenBraceCount &&
                            (braceAdvanced == 0 || lexer.Lookahead != '{'))
                        {
                            return didAdvance;
                        }
                    }
                }

                // finally regular
                else if ((frame.StringType & Regular) != 0)
                {
                    if (lexer.Lookahead == '\\' || lexer.Lookahead == '\n' || lexer.Lookahead == '"')
                    {
                        lexer.MarkEnd();
                        return didAdvance;
                    }

                    if (lexer.Lookahead == '{')
                    {
                        lexer.MarkEnd();

                        while (lexer.Lookahead == '{' && braceAdvanced < frame.OpenBraceCount)
                        {
                            lexer.Advance(false);
                            braceAdvanced++;
                        }

                        if (braceAdvanced == frame.OpenBraceCount &&
                            (braceAdvanced == 0 || lexer.Lookahead != '{'))
                        { // if we're in a brace we're not allowed to
                          // collect more than the open_brace_count
                            return didAdvance;
                        }
                    }
                }

                if (lexer.Lookahead != '{')
                {
                    braceAdvanced = 0;
                }
                lexer.Advance(false);
                didAdvance = true;
            }

            lexer.MarkEnd();
            return didAdvance;
        }

        return false;
    }
}
