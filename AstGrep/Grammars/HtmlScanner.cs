// External tokens for tree-sitter-html 0.23.2.
using System.Buffers.Binary;
using System.Collections.Frozen;
using System.Text;

namespace TreeSitter.Grammars.Mehscan;

internal sealed class HtmlScanner : IExternalScanner
{
    private const int Start = 0, Script = 1, Style = 2, End = 3, WrongEnd = 4, SelfClosing = 5, Implicit = 6, Raw = 7, Comment = 8;
    private enum Tag : byte
    {
        AREA, BASE, BASEFONT, BGSOUND, BR, COL, COMMAND, EMBED, FRAME, HR, IMAGE, IMG, INPUT,
        ISINDEX, KEYGEN, LINK, MENUITEM, META, NEXTID, PARAM, SOURCE, TRACK, WBR, END_OF_VOID_TAGS, A, ABBR,
        ADDRESS, ARTICLE, ASIDE, AUDIO, B, BDI, BDO, BLOCKQUOTE, BODY, BUTTON, CANVAS, CAPTION, CITE,
        CODE, COLGROUP, DATA, DATALIST, DD, DEL, DETAILS, DFN, DIALOG, DIV, DL, DT, EM,
        FIELDSET, FIGCAPTION, FIGURE, FOOTER, FORM, H1, H2, H3, H4, H5, H6, HEAD, HEADER,
        HGROUP, HTML, I, IFRAME, INS, KBD, LABEL, LEGEND, LI, MAIN, MAP, MARK, MATH,
        MENU, METER, NAV, NOSCRIPT, OBJECT, OL, OPTGROUP, OPTION, OUTPUT, P, PICTURE, PRE, PROGRESS,
        Q, RB, RP, RT, RTC, RUBY, S, SAMP, SCRIPT, SECTION, SELECT, SLOT, SMALL,
        SPAN, STRONG, STYLE, SUB, SUMMARY, SUP, SVG, TABLE, TBODY, TD, TEMPLATE, TEXTAREA, TFOOT,
        TH, THEAD, TIME, TITLE, TR, U, UL, VAR, VIDEO, CUSTOM, END_
    }

    private readonly record struct Element(Tag Type, string? Name = null);
    private readonly List<Element> stack = [];
    private static readonly FrozenDictionary<string, Tag> Tags = Enum.GetValues<Tag>()
        .Where(t => t is not (Tag.END_OF_VOID_TAGS or Tag.END_)).ToFrozenDictionary(t => t.ToString(), StringComparer.Ordinal);

    public uint Serialize(Span<byte> buffer)
    {
        int count = Math.Min(stack.Count, ushort.MaxValue), saved = 0, offset = 4;
        BinaryPrimitives.WriteUInt16LittleEndian(buffer[2..], (ushort)count);
        for (; saved < count; saved++)
        {
            var e = stack[saved];
            int length = Math.Min(e.Name?.Length ?? 0, 255);
            if (offset + (e.Type == Tag.CUSTOM ? 2 + length : 1) >= buffer.Length) break;
            buffer[offset++] = (byte)e.Type;
            if (e.Type != Tag.CUSTOM) continue;
            buffer[offset++] = (byte)length;
            for (int i = 0; i < length; i++) buffer[offset++] = (byte)e.Name![i];
        }
        BinaryPrimitives.WriteUInt16LittleEndian(buffer, (ushort)saved);
        return (uint)offset;
    }

    public void Deserialize(ReadOnlySpan<byte> buffer)
    {
        stack.Clear();
        if (buffer.IsEmpty) return;
        int saved = BinaryPrimitives.ReadUInt16LittleEndian(buffer), count = BinaryPrimitives.ReadUInt16LittleEndian(buffer[2..]), offset = 4;
        for (int i = 0; i < saved; i++)
        {
            var type = (Tag)buffer[offset++];
            string? name = null;
            if (type == Tag.CUSTOM)
            {
                int length = buffer[offset++];
                name = Encoding.Latin1.GetString(buffer.Slice(offset, length));
                offset += length;
            }
            stack.Add(new(type, name));
        }
        while (stack.Count < count) stack.Add(new(Tag.END_));
    }

    private static Element Name(Lexer lexer)
    {
        var name = new StringBuilder();
        while (lexer.Lookahead is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or ':' ||
            lexer.Lookahead > 127 && Rune.IsLetterOrDigit(new Rune(lexer.Lookahead)))
        {
            // The grammar stores each uppercased code point in a one-byte tag-name buffer.
            name.Append((char)(byte)Rune.ToUpperInvariant(new Rune(lexer.Lookahead)).Value);
            lexer.Advance(false);
        }
        string value = name.ToString();
        return Tags.TryGetValue(value, out var tag) && tag != Tag.CUSTOM ? new(tag) : new(Tag.CUSTOM, value);
    }

    private static bool Allows(Tag parent, Tag next) => parent switch
    {
        Tag.LI => next != Tag.LI,
        Tag.DT or Tag.DD => next is not (Tag.DT or Tag.DD),
        Tag.P => next is not (Tag.ADDRESS or Tag.ARTICLE or Tag.ASIDE or Tag.BLOCKQUOTE or Tag.DETAILS or Tag.DIV or Tag.DL or
            Tag.FIELDSET or Tag.FIGCAPTION or Tag.FIGURE or Tag.FOOTER or Tag.FORM or Tag.H1 or Tag.H2 or Tag.H3 or Tag.H4 or Tag.H5 or
            Tag.H6 or Tag.HEADER or Tag.HR or Tag.MAIN or Tag.NAV or Tag.OL or Tag.P or Tag.PRE or Tag.SECTION),
        Tag.COLGROUP => next == Tag.COL,
        Tag.RB or Tag.RT or Tag.RP => next is not (Tag.RB or Tag.RT or Tag.RP),
        Tag.OPTGROUP => next != Tag.OPTGROUP,
        Tag.TR => next != Tag.TR,
        Tag.TD or Tag.TH => next is not (Tag.TD or Tag.TH or Tag.TR),
        _ => true
    };

    private bool Pop(Lexer lexer, ushort symbol)
    {
        stack.RemoveAt(stack.Count - 1);
        lexer.ResultSymbol = symbol;
        return true;
    }

    public bool Scan(Lexer lexer, ReadOnlySpan<bool> valid)
    {
        if (valid[Raw] && !valid[Start] && !valid[End])
        {
            if (stack.Count == 0) return false;
            string delimiter = stack[^1].Type == Tag.SCRIPT ? "</SCRIPT" : "</STYLE";
            lexer.MarkEnd();
            for (int pos = 0; lexer.Lookahead != 0;)
            {
                if (lexer.Lookahead <= 127 && char.ToUpperInvariant((char)lexer.Lookahead) == delimiter[pos])
                {
                    if (++pos == delimiter.Length) break;
                    lexer.Advance(false);
                }
                else
                {
                    pos = 0;
                    lexer.Advance(false);
                    lexer.MarkEnd();
                }
            }
            lexer.ResultSymbol = Raw;
            return true;
        }
        while (lexer.Lookahead is ' ' or >= 9 and <= 13 or 0x1680 or >= 0x2000 and <= 0x2006 or >= 0x2008 and <= 0x200a or 0x2028 or 0x2029 or 0x205f or 0x3000) lexer.Advance(true);
        if (lexer.Lookahead is '<' or 0)
        {
            if (lexer.Lookahead == '<')
            {
                lexer.MarkEnd();
                lexer.Advance(false);
                if (lexer.Lookahead == '!')
                {
                    lexer.Advance(false);
                    for (int i = 0; i < 2; i++) { if (lexer.Lookahead != '-') return false; lexer.Advance(false); }
                    int dashes = 0;
                    while (lexer.Lookahead != 0)
                    {
                        int c = lexer.Lookahead;
                        lexer.Advance(false);
                        if (c == '>' && dashes >= 2) { lexer.MarkEnd(); lexer.ResultSymbol = Comment; return true; }
                        dashes = c == '-' ? dashes + 1 : 0;
                    }
                    return false;
                }
            }
            if (!valid[Implicit] || stack.Count == 0) return false;
            var parent = stack[^1];
            bool closing = lexer.Lookahead == '/';
            if (closing) lexer.Advance(false);
            else if (parent.Type < Tag.END_OF_VOID_TAGS) return Pop(lexer, Implicit);
            var next = Name(lexer);
            if (next.Name == "" && !lexer.Eof()) return false;
            if (closing) return parent != next && stack.Any(e => e.Type == next.Type) && Pop(lexer, Implicit);
            return (!Allows(parent.Type, next.Type) || lexer.Eof() && parent.Type is (Tag.HTML or Tag.HEAD or Tag.BODY)) && Pop(lexer, Implicit);
        }
        if (lexer.Lookahead == '/')
        {
            if (!valid[SelfClosing]) return false;
            lexer.Advance(false);
            if (lexer.Lookahead != '>') return false;
            lexer.Advance(false);
            return stack.Count == 0 || Pop(lexer, SelfClosing);
        }
        if (valid[Raw] || !valid[Start] && !valid[End]) return false;
        var tag = Name(lexer);
        if (tag.Name == "") return false;
        if (valid[Start])
        {
            stack.Add(tag);
            lexer.ResultSymbol = tag.Type switch { Tag.SCRIPT => Script, Tag.STYLE => Style, _ => Start };
        }
        else if (stack.Count > 0 && stack[^1] == tag) return Pop(lexer, End);
        else lexer.ResultSymbol = WrongEnd;
        return true;
    }
}
