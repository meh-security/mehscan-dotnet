namespace TreeSitter.Abi;

using System.ComponentModel;

/// <summary>
/// Part of the grammar ABI, used by generated code.
/// </summary>
[EditorBrowsable(EditorBrowsableState.Never)]
internal sealed class LanguageTables
{
    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public uint AbiVersion { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public uint SymbolCount { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public uint TokenCount { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public uint ExternalTokenCount { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public uint StateCount { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public uint FieldCount { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public ushort MaxAliasSequenceLength { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public ushort KeywordCaptureToken { get; set; }

    internal required ParseTableBlocks PackedParseTable { get; init; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public ParseActionEntry[]? ParseActions { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public string?[]? SymbolNames { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public string?[]? FieldNames { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public MapSlice[]? FieldMapSlices { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public FieldMapEntry[]? FieldMapEntries { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public SymbolMetadata[]? SymbolMetadata { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public ushort[]? PublicSymbolMap { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public ushort[]? AliasSequences { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public LexerMode[]? LexModes { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public TreeSitter.LexFunction? LexFn { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public TreeSitter.LexFunction? KeywordLexFn { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public ushort[]? ReservedWords { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public ushort MaxReservedWordSetSize { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public bool[]? ExternalScannerStates { get; set; }

    /// <summary>Part of the grammar ABI, used by generated code.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public ushort[]? ExternalScannerSymbolMap { get; set; }

    /// <summary>
    /// external_scanner.create: makes the scanner object (the payload of the C code). Null
    /// for a grammar without an external scanner.
    /// </summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public Func<IExternalScanner>? ExternalScannerCreate { get; set; }
}

internal sealed class ParseTableBlocks(int blocksPerState, ushort[] indices, ushort[] values)
{
    internal ushort Get(int state, int symbol)
    {
        int block = indices[state * blocksPerState + (symbol >> 4)];
        return values[(block << 4) + (symbol & 15)];
    }
}
