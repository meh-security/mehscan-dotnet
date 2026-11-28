using TreeSitter.Abi;

namespace TreeSitter;

// Grammar operations used by GLR parsing and the ast-grep node index.
internal sealed class Language
{
    private const ushort BuiltinSymbolError = ushort.MaxValue;
    private const ushort BuiltinSymbolErrorRepeat = ushort.MaxValue - 1;
    internal LanguageTables Tables { get; }
    internal uint TokenCount => Tables.TokenCount;

    private Language(LanguageTables tables) => Tables = tables;

    internal static Language FromTables(LanguageTables tables) =>
        tables.AbiVersion is 14 or 15 ? new(tables) : throw new InvalidDataException("Unsupported tree-sitter grammar ABI");

    private ushort Lookup(ushort state, ushort symbol) => Tables.PackedParseTable.Get(state, symbol);
    internal bool HasActions(ushort state, ushort symbol) => Lookup(state, symbol) != 0;

    public string? SymbolName(ushort symbol)
    {
        if (symbol == BuiltinSymbolError)
        {
            return "ERROR";
        }

        if (symbol == BuiltinSymbolErrorRepeat)
        {
            return "_ERROR";
        }

        if (symbol < Tables.SymbolNames!.Length)
        {
            return Tables.SymbolNames![symbol];
        }

        return null;
    }

    public string? FieldNameForId(ushort fieldId)
    {
        uint count = Tables.FieldCount;
        if (count != 0 && fieldId <= count)
        {
            return Tables.FieldNames![fieldId];
        }

        return null;
    }

    public ushort NextState(ushort state, ushort symbol)
    {
        if (symbol == BuiltinSymbolError ||
            symbol == BuiltinSymbolErrorRepeat ||
            symbol >= Tables.SymbolCount ||
            state >= Tables.StateCount)
        {
            return 0;
        }

        if (symbol < Tables.TokenCount)
        {
            ReadOnlySpan<ParseActionEntry> actions = Actions(state, symbol);
            if (actions.Length > 0)
            {
                ParseActionEntry action = actions[actions.Length - 1];
                if (action.Type == ParseActionType.Shift)
                {
                    return action.ShiftExtra ? state : action.ShiftState;
                }
            }

            return 0;
        }

        return Lookup(state, symbol);
    }

    internal void GetTableEntry(ushort state, ushort symbol, out TableEntry result)
    {
        if (symbol == BuiltinSymbolError || symbol == BuiltinSymbolErrorRepeat)
        {
            result = new TableEntry(0, 0, false);
            return;
        }

        uint actionIndex = Lookup(state, symbol);
        ParseActionEntry entry = Tables.ParseActions![actionIndex];
        result = new TableEntry((int)actionIndex + 1, entry.EntryCount, entry.EntryReusable);
    }

    internal LexerMode LexModeForState(ushort state) => Tables.LexModes![state];

    internal bool IsReservedWord(ushort state, ushort symbol)
    {
        LexerMode mode = LexModeForState(state);
        if (mode.ReservedWordSetId > 0)
        {
            ushort[] reservedWords = Tables.ReservedWords!;
            int start = mode.ReservedWordSetId * Tables.MaxReservedWordSetSize;
            int end = start + Tables.MaxReservedWordSetSize;
            for (int i = start; i < end; i++)
            {
                if (reservedWords[i] == symbol)
                {
                    return true;
                }

                if (reservedWords[i] == 0)
                {
                    break;
                }
            }
        }

        return false;
    }

    internal SymbolMetadata GetSymbolMetadata(ushort symbol)
    {
        if (symbol == BuiltinSymbolError)
        {
            return new SymbolMetadata(true, true, false);
        }

        if (symbol == BuiltinSymbolErrorRepeat)
        {
            return default(SymbolMetadata);
        }

        return Tables.SymbolMetadata![symbol];
    }

    internal ushort PublicSymbol(ushort symbol)
    {
        if (symbol == BuiltinSymbolError)
        {
            return symbol;
        }

        return Tables.PublicSymbolMap![symbol];
    }

    internal ReadOnlySpan<ParseActionEntry> Actions(ushort state, ushort symbol)
    {
        GetTableEntry(state, symbol, out TableEntry entry);
        return entry.ActionCount == 0
            ? ReadOnlySpan<ParseActionEntry>.Empty
            : Tables.ParseActions!.AsSpan(entry.ActionsStart, (int)entry.ActionCount);
    }

    internal bool HasReduceAction(ushort state, ushort symbol)
    {
        GetTableEntry(state, symbol, out TableEntry entry);
        if (entry.ActionCount == 0)
        {
            return false;
        }

        return Tables.ParseActions![entry.ActionsStart].Type == ParseActionType.Reduce;
    }

    internal bool TryGetEnabledExternalTokens(uint externalScannerState, out ReadOnlySpan<bool> tokens)
    {
        bool[]? states = Tables.ExternalScannerStates;
        if (externalScannerState == 0 || states is null)
        {
            tokens = ReadOnlySpan<bool>.Empty;
            return false;
        }

        int offset = (int)(Tables.ExternalTokenCount * externalScannerState);
        tokens = states.AsSpan(offset, (int)Tables.ExternalTokenCount);
        return true;
    }

    internal ushort AliasAt(uint productionId, uint childIndex)
    {
        ushort[]? sequences = Tables.AliasSequences;
        if (productionId == 0 || sequences is null)
        {
            return 0;
        }

        return sequences[(int)((productionId * Tables.MaxAliasSequenceLength) + childIndex)];
    }

    internal ReadOnlySpan<FieldMapEntry> FieldMap(uint productionId)
    {
        if (Tables.FieldCount == 0)
        {
            return ReadOnlySpan<FieldMapEntry>.Empty;
        }

        MapSlice slice = Tables.FieldMapSlices![productionId];
        return Tables.FieldMapEntries!.AsSpan(slice.Index, slice.Length);
    }
}

internal readonly record struct TableEntry(int ActionsStart, uint ActionCount, bool IsReusable);
