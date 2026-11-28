namespace TreeSitter;

// Ast-grep provides the entire UTF-8 source. Byte offsets and byte columns
// stay in the same coordinate system as capture ranges, including after errors.
internal sealed class Lexer
{
    private const int ByteOrderMark = 0xFEFF;
    private byte[] source = [];
    private uint width;

    internal int Lookahead { get; private set; }
    internal ushort ResultSymbol { get; set; }
    internal Length CurrentPosition { get; private set; }
    internal Length TokenStartPosition { get; private set; }
    internal Length TokenEndPosition { get; private set; }

    internal void SetInput(byte[] bytes)
    {
        source = bytes;
        CurrentPosition = Length.Zero;
        width = 0;
        Lookahead = 0;
    }

    internal void Reset(Length position)
    {
        if (position.Bytes == CurrentPosition.Bytes) return;
        CurrentPosition = position;
        width = 0;
        Lookahead = 0;
    }

    internal void Start()
    {
        TokenStartPosition = CurrentPosition;
        TokenEndPosition = Length.Undefined;
        ResultSymbol = 0;
        if (width == 0) ReadLookahead();
        if (CurrentPosition.Bytes == 0 && Lookahead == ByteOrderMark) Advance(true);
    }

    internal void Advance(bool skip)
    {
        if (Eof()) return;
        var point = CurrentPosition.Extent;
        var next = Lookahead == '\n' ? new Point(point.Row + 1, 0) : new Point(point.Row, point.Column + width);
        CurrentPosition = new Length(CurrentPosition.Bytes + width, next);
        if (skip) TokenStartPosition = CurrentPosition;
        ReadLookahead();
    }

    internal bool Eof() => CurrentPosition.Bytes >= (uint)source.Length;
    internal void MarkEnd() => TokenEndPosition = CurrentPosition;

    internal void Finish(ref uint lookaheadEndByte)
    {
        if (TokenEndPosition.IsUndefined) MarkEnd();
        if (TokenEndPosition.Bytes < TokenStartPosition.Bytes) TokenStartPosition = TokenEndPosition;
        uint end = CurrentPosition.Bytes + (Lookahead == Unicode.DecodeError ? 5u : 1u);
        lookaheadEndByte = Math.Max(lookaheadEndByte, end);
    }

    private void ReadLookahead()
    {
        uint offset = CurrentPosition.Bytes;
        width = 1;
        if (offset >= (uint)source.Length) { Lookahead = 0; return; }
        byte first = source[offset];
        if (first < 0x80) { Lookahead = first; return; }
        uint consumed = Unicode.DecodeUtf8(source.AsSpan((int)offset), out int codePoint);
        Lookahead = codePoint;
        if (codePoint != Unicode.DecodeError) width = consumed;
    }
}
