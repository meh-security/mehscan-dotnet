// GLR parsing and recovery adapted from tree-sitter for complete ast-grep documents.
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using TreeSitter.Abi;
using TreeSitter.Parsing;
using TreeSitter.Subtrees;

namespace TreeSitter;

/// <summary>A parser (TSParser). Not thread safe.</summary>
internal sealed class Parser
{
    private const uint MaxVersionCount = 6;
    private const uint MaxVersionCountOverflow = 4;
    private const uint MaxSummaryDepth = 16;
    private const uint MaxCostDifference = 18 * ErrorCosts.ErrorCostPerSkippedTree;

    /// <summary>TREE_SITTER_SERIALIZATION_BUFFER_SIZE</summary>
    private const int SerializationBufferSize = 1024;

    /// <summary>TS_TREE_STATE_NONE</summary>
    private const ushort TreeStateNone = ushort.MaxValue;

    private readonly Lexer lexer;
    private readonly Stack stack;
    private readonly SubtreePool treePool;
    private readonly Language language;
    private TsArray<ReduceAction> reduceActions;
    private Subtree finishedTree;
    private TsArray<Subtree> trailingExtras;
    private TsArray<Subtree> trailingExtras2;
    private TsArray<Subtree> scratchTrees;
    private TokenCache tokenCache;
    private IExternalScanner? externalScannerPayload;
    private uint acceptCount;
    private bool hasScannerError;

    /// <summary>The serialization half of Lexer.debug_buffer: the external scanner state.</summary>
    private readonly byte[] serializationBuffer = new byte[SerializationBufferSize];

    /// <summary>TokenCache</summary>
    private struct TokenCache
    {
        internal Subtree Token;
        internal Subtree LastExternalToken;
        internal uint ByteIndex;
    }

    /// <summary>ErrorStatus</summary>
    private struct ErrorStatus
    {
        internal uint Cost;
        internal uint NodeCount;
        internal int DynamicPrecedence;
        internal bool IsInError;
    }

    /// <summary>ErrorComparison</summary>
    private enum ErrorComparison
    {
        TakeLeft,
        PreferLeft,
        None,
        PreferRight,
        TakeRight,
    }

    // ------------------------------------------------------------------ Parser - Public

    internal Parser(Language language)
    {
        this.language = language;
        lexer = new Lexer();
        reduceActions.Reserve(4);
        treePool = new SubtreePool(32);
        stack = new Stack(treePool);
    }

    /// <summary>ts_parser_reset</summary>
    private void Reset()
    {
        ExternalScannerDestroy();

        lexer.SetInput([]);
        stack.Clear();
        SetCachedToken(0, Subtree.Null, Subtree.Null);
        if (!finishedTree.IsNull)
        {
            SubtreeOps.Release(treePool, finishedTree);
            finishedTree = Subtree.Null;
        }

        acceptCount = 0;
        hasScannerError = false;
    }

    internal AstGrep.SyntaxNode[] ParseRows(byte[] source)
    {
        try
        {
            lexer.SetInput(source);
            ExternalScannerCreate();
            if (hasScannerError) throw new InvalidDataException("Could not initialize C# external scanner");
            ParseDocument();
            BalanceSubtree();
            return AstGrep.CSharpSyntaxIndex.Build(finishedTree, language);
        }
        finally
        {
            Reset();
        }
    }

    private void ParseDocument()
    {
        uint position = 0, lastPosition = 0, versionCount;
        do
        {
            for (
                uint version = 0;
                (versionCount = stack.VersionCount) > version;
                version++)
            {

                while (stack.IsActive(version))
                {

                    if (!Advance(version))
                        throw new InvalidDataException("Could not parse C# source");

                    position = stack.Position(version).Bytes;
                    if (position > lastPosition || (version > 0 && position == lastPosition))
                    {
                        lastPosition = position;
                        break;
                    }
                }
            }

            // After advancing each version of the stack, re-sort the versions by their cost,
            // removing any versions that are no longer worth pursuing.
            uint minErrorCost = CondenseStack();

            // If there's already a finished parse tree that's better than any in-progress version,
            // then terminate parsing. Clear the parse stack to remove any extra references to subtrees
            // within the finished tree, ensuring that these subtrees can be safely mutated in-place
            // for rebalancing.
            if (!finishedTree.IsNull && finishedTree.ErrorCost < minErrorCost)
            {
                stack.Clear();
                break;
            }
        }
        while (versionCount != 0);
    }

    private static ErrorComparison CompareVersions(ErrorStatus a, ErrorStatus b)
    {
        if (!a.IsInError && b.IsInError)
        {
            if (a.Cost < b.Cost)
            {
                return ErrorComparison.TakeLeft;
            }
            else
            {
                return ErrorComparison.PreferLeft;
            }
        }

        if (a.IsInError && !b.IsInError)
        {
            if (b.Cost < a.Cost)
            {
                return ErrorComparison.TakeRight;
            }
            else
            {
                return ErrorComparison.PreferRight;
            }
        }

        if (a.Cost < b.Cost)
        {
            if ((b.Cost - a.Cost) * (1 + a.NodeCount) > MaxCostDifference)
            {
                return ErrorComparison.TakeLeft;
            }
            else
            {
                return ErrorComparison.PreferLeft;
            }
        }

        if (b.Cost < a.Cost)
        {
            if ((a.Cost - b.Cost) * (1 + b.NodeCount) > MaxCostDifference)
            {
                return ErrorComparison.TakeRight;
            }
            else
            {
                return ErrorComparison.PreferRight;
            }
        }

        if (a.DynamicPrecedence > b.DynamicPrecedence)
        {
            return ErrorComparison.PreferLeft;
        }

        if (b.DynamicPrecedence > a.DynamicPrecedence)
        {
            return ErrorComparison.PreferRight;
        }

        return ErrorComparison.None;
    }

    /// <summary>ts_parser__version_status</summary>
    private ErrorStatus VersionStatus(uint version)
    {
        uint cost = stack.ErrorCost(version);
        bool isPaused = stack.IsPaused(version);
        if (isPaused)
        {
            cost += ErrorCosts.ErrorCostPerSkippedTree;
        }

        return new ErrorStatus
        {
            Cost = cost,
            NodeCount = stack.NodeCountSinceError(version),
            DynamicPrecedence = stack.DynamicPrecedence(version),
            IsInError = isPaused || stack.State(version) == ErrorCosts.ErrorState,
        };
    }

    /// <summary>ts_parser__better_version_exists</summary>
    private bool BetterVersionExists(uint version, bool isInError, uint cost)
    {
        if (!finishedTree.IsNull && finishedTree.ErrorCost <= cost)
        {
            return true;
        }

        Length position = stack.Position(version);
        ErrorStatus status = new ErrorStatus
        {
            Cost = cost,
            IsInError = isInError,
            DynamicPrecedence = stack.DynamicPrecedence(version),
            NodeCount = stack.NodeCountSinceError(version),
        };

        for (uint i = 0, n = stack.VersionCount; i < n; i++)
        {
            if (i == version ||
                !stack.IsActive(i) ||
                stack.Position(i).Bytes < position.Bytes)
            {
                continue;
            }

            ErrorStatus statusI = VersionStatus(i);
            switch (CompareVersions(status, statusI))
            {
                case ErrorComparison.TakeRight:
                    return true;
                case ErrorComparison.PreferRight:
                    if (stack.CanMerge(i, version))
                    {
                        return true;
                    }

                    break;
                default:
                    break;
            }
        }

        return false;
    }

    /// <summary>ts_parser__call_main_lex_fn</summary>
    private bool CallMainLexFn(LexerMode lexMode) => language.Tables.LexFn!(lexer, lexMode.LexState);

    /// <summary>ts_parser__call_keyword_lex_fn</summary>
    private bool CallKeywordLexFn() => language.Tables.KeywordLexFn!(lexer, 0);

    /// <summary>ts_parser__external_scanner_create</summary>
    private void ExternalScannerCreate()
    {
        if (language is not null && language.Tables.ExternalScannerStates is not null)
        {
            if (language.Tables.ExternalScannerCreate is not null)
            {
                externalScannerPayload = language.Tables.ExternalScannerCreate();
            }
        }
    }

    /// <summary>ts_parser__external_scanner_destroy</summary>
    private void ExternalScannerDestroy()
    {
        if (language is not null && externalScannerPayload is IDisposable disposable)
        {
            disposable.Dispose();
        }

        externalScannerPayload = null;
    }

    /// <summary>ts_parser__external_scanner_serialize</summary>
    private uint ExternalScannerSerialize()
    {
        uint length = Scanner.Serialize(serializationBuffer);
        Debug.Assert(length <= SerializationBufferSize, "the external scanner state is too long");
        return length;
    }

    /// <summary>ts_parser__external_scanner_deserialize</summary>
    private void ExternalScannerDeserialize(Subtree externalToken)
    {
        if (externalToken.IsNull)
        {
            Scanner.Deserialize(ReadOnlySpan<byte>.Empty);
        }
        else
        {
            ref SubtreeHeapData hd = ref SubtreeArena.Get(externalToken);
            Scanner.Deserialize(ExternalScannerState.DataOf(in hd.ExternalScannerState));
        }
    }

    /// <summary>ts_parser__external_scanner_scan</summary>
    private bool ExternalScannerScan(ushort externalLexState)
    {
        language.TryGetEnabledExternalTokens(externalLexState, out ReadOnlySpan<bool> validExternalTokens);
        return Scanner.Scan(lexer, validExternalTokens);
    }

    /// <summary>The payload of the C code, which the external scanner functions receive.</summary>
    private IExternalScanner Scanner => externalScannerPayload
        ?? throw new InvalidOperationException("The language has external tokens but no external scanner.");

    /// <summary>ts_parser__can_reuse_first_leaf</summary>
    private bool CanReuseFirstLeaf(ushort state, Subtree tree, in TableEntry tableEntry)
    {
        ulong raw = tree.Value;
        ushort leafSymbol;
        ushort leafState;
        ushort parseState;
        bool isKeyword;
        uint sizeBytes;
        if ((raw & 1UL) != 0)
        {
            leafSymbol = (ushort)((raw >> 8) & 0xFF);
            leafState = (ushort)((raw >> 16) & 0xFFFF);
            parseState = leafState;
            isKeyword = (raw & (1UL << 6)) != 0;
            sizeBytes = (uint)((raw >> 56) & 0xFF);
        }
        else
        {
            ref SubtreeHeapData heap = ref SubtreeArena.Get(tree);
            parseState = heap.ParseState;
            if (heap.ChildCount == 0)
            {
                leafSymbol = heap.Symbol;
                leafState = parseState;
            }
            else
            {
                leafSymbol = heap.FirstLeafSymbol;
                leafState = heap.FirstLeafParseState;
            }

            isKeyword = (heap.Flags & SubtreeFlags.IsKeyword) != 0;
            sizeBytes = heap.Size.Bytes;
        }

        return CanReuseFirstLeafCore(state, leafSymbol, leafState, parseState, isKeyword, sizeBytes, in tableEntry);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool CanReuseFirstLeafCore(
        ushort state,
        ushort leafSymbol,
        ushort leafState,
        ushort parseState,
        bool isKeyword,
        uint sizeBytes,
        in TableEntry tableEntry)
    {
        LanguageTables tables = language.Tables;
        LexerMode[] lexModes = tables.LexModes!;
        ref LexerMode modesBase = ref MemoryMarshal.GetArrayDataReference(lexModes);
        LexerMode currentLexMode = Unsafe.Add(ref modesBase, (nint)state);

        // At the end of a non-terminal extra node, the lexer normally returns
        // NULL, which indicates that the parser should look for a reduce action
        // at symbol `0`. Avoid reusing tokens in this situation to ensure that
        // the same thing happens when incrementally reparsing.
        if (currentLexMode.LexState == ushort.MaxValue)
        {
            return false;
        }

        // If the token was created in a state with the same set of lookaheads, it is reusable.
        if (tableEntry.ActionCount > 0)
        {
            LexerMode leafLexMode = Unsafe.Add(ref modesBase, (nint)leafState);
            if (leafLexMode == currentLexMode &&
                (leafSymbol != tables.KeywordCaptureToken || (!isKeyword && parseState == state)))
            {
                return true;
            }
        }

        // Empty tokens are not reusable in states with different lookaheads.
        if (sizeBytes == 0 && leafSymbol != BuiltinSymbols.End)
        {
            return false;
        }

        // If the current state allows external tokens or other tokens that conflict with this
        // token, this token is not reusable.
        return currentLexMode.ExternalLexState == 0 && tableEntry.IsReusable;
    }

    /// <summary>ts_parser__lex</summary>
    private Subtree Lex(uint version, ushort parseState)
    {
        LexerMode lexMode = language.LexModeForState(parseState);
        if (lexMode.LexState == ushort.MaxValue)
        {

            return Subtree.Null;
        }

        Length startPosition = stack.Position(version);
        Subtree externalToken = stack.LastExternalToken(version);

        bool foundExternalToken = false;
        bool errorMode = parseState == ErrorCosts.ErrorState;
        bool skippedError = false;
        int firstErrorCharacter = 0;
        Length errorStartPosition = Length.Zero;
        Length errorEndPosition = Length.Zero;
        uint lookaheadEndByte = 0;
        uint externalScannerStateLen = 0;
        bool externalScannerStateChanged = false;
        lexer.Reset(startPosition);

        for (;;)
        {
            bool foundToken = false;
            Length currentPosition = lexer.CurrentPosition;

            if (lexMode.ExternalLexState != 0)
            {

                lexer.Start();
                ExternalScannerDeserialize(externalToken);
                foundToken = ExternalScannerScan(lexMode.ExternalLexState);
                if (hasScannerError)
                {
                    return Subtree.Null;
                }

                lexer.Finish(ref lookaheadEndByte);

                if (foundToken)
                {
                    externalScannerStateLen = ExternalScannerSerialize();
                    externalScannerStateChanged = !SubtreeOps.GetExternalScannerState(externalToken)
                        .Eq(serializationBuffer.AsSpan(0, (int)externalScannerStateLen));

                    // Avoid infinite loops caused by the external scanner returning empty tokens.
                    // Empty tokens are needed in some circumstances, e.g. indent/dedent tokens
                    // in Python. Ignore the following classes of empty tokens:
                    //
                    // * Tokens produced during error recovery. When recovering from an error,
                    //   all tokens are allowed, so it's easy to accidentally return unwanted
                    //   empty tokens.
                    // * Tokens that are marked as 'extra' in the grammar. These don't change
                    //   the parse state, so they would definitely cause an infinite loop.
                    if (
                        lexer.TokenEndPosition.Bytes <= currentPosition.Bytes &&
                        !externalScannerStateChanged)
                    {
                        ushort symbol = language.Tables.ExternalScannerSymbolMap![lexer.ResultSymbol];
                        ushort nextParseState = language.NextState(parseState, symbol);
                        bool tokenIsExtra = nextParseState == parseState;
                        if (errorMode || !stack.HasAdvancedSinceError(version) || tokenIsExtra)
                        {

                            foundToken = false;
                        }
                    }
                }

                if (foundToken)
                {
                    foundExternalToken = true;
                    break;
                }

                lexer.Reset(currentPosition);
            }

            lexer.Start();
            foundToken = CallMainLexFn(lexMode);
            lexer.Finish(ref lookaheadEndByte);
            if (foundToken)
            {
                break;
            }

            if (!errorMode)
            {
                errorMode = true;
                lexMode = language.LexModeForState(ErrorCosts.ErrorState);
                lexer.Reset(startPosition);
                continue;
            }

            if (!skippedError)
            {

                skippedError = true;
                errorStartPosition = lexer.TokenStartPosition;
                errorEndPosition = lexer.TokenStartPosition;
                firstErrorCharacter = lexer.Lookahead;
            }

            if (lexer.CurrentPosition.Bytes == errorEndPosition.Bytes)
            {
                if (lexer.Eof())
                {
                    lexer.ResultSymbol = BuiltinSymbols.Error;
                    break;
                }

                lexer.Advance(false);
            }

            errorEndPosition = lexer.CurrentPosition;
        }

        Subtree result;
        if (skippedError)
        {
            Length padding = Length.Sub(errorStartPosition, startPosition);
            Length size = Length.Sub(errorEndPosition, errorStartPosition);
            uint lookaheadBytes = lookaheadEndByte - errorEndPosition.Bytes;
            result = SubtreeOps.NewError(
                treePool,
                firstErrorCharacter,
                padding,
                size,
                lookaheadBytes,
                parseState,
                language);
        }
        else
        {
            bool isKeyword = false;
            ushort symbol = lexer.ResultSymbol;
            Length padding = Length.Sub(lexer.TokenStartPosition, startPosition);
            Length size = Length.Sub(lexer.TokenEndPosition, lexer.TokenStartPosition);
            uint lookaheadBytes = lookaheadEndByte - lexer.TokenEndPosition.Bytes;

            if (foundExternalToken)
            {
                symbol = language.Tables.ExternalScannerSymbolMap![symbol];
            }
            else if (symbol == language.Tables.KeywordCaptureToken && symbol != 0)
            {
                uint endByte = lexer.TokenEndPosition.Bytes;
                lexer.Reset(lexer.TokenStartPosition);
                lexer.Start();

                isKeyword = CallKeywordLexFn();

                if (
                    isKeyword &&
                    lexer.TokenEndPosition.Bytes == endByte &&
                    (
                        language.HasActions(parseState, lexer.ResultSymbol) ||
                        language.IsReservedWord(parseState, lexer.ResultSymbol)))
                {
                    symbol = lexer.ResultSymbol;
                }
            }

            result = SubtreeOps.NewLeaf(
                treePool,
                symbol,
                padding,
                size,
                lookaheadBytes,
                parseState,
                foundExternalToken,
                false,
                isKeyword,
                language);

            if (foundExternalToken)
            {
                ref SubtreeHeapData mutResult = ref SubtreeArena.Get(result);
                ExternalScannerState extState = ExternalScannerState.Create(
                    serializationBuffer.AsSpan(0, (int)externalScannerStateLen));
                extState.WriteTo(ref mutResult.ExternalScannerState);
                mutResult.SetFlag(SubtreeFlags.HasExternalScannerStateChange, externalScannerStateChanged);
            }
        }

        return result;
    }

    /// <summary>ts_parser__get_cached_token</summary>
    private Subtree GetCachedToken(ushort state, uint position, Subtree lastExternalToken, ref TableEntry tableEntry)
    {
        ref TokenCache cache = ref tokenCache;
        if (
            !cache.Token.IsNull && cache.ByteIndex == position &&
            SubtreeOps.ExternalScannerStateEq(cache.LastExternalToken, lastExternalToken))
        {
            language.GetTableEntry(state, cache.Token.Symbol, out tableEntry);
            if (CanReuseFirstLeaf(state, cache.Token, tableEntry))
            {
                SubtreeOps.Retain(cache.Token);
                return cache.Token;
            }
        }

        return Subtree.Null;
    }

    /// <summary>ts_parser__set_cached_token</summary>
    private void SetCachedToken(uint byteIndex, Subtree lastExternalToken, Subtree token)
    {
        ref TokenCache cache = ref tokenCache;
        if (!token.IsNull)
        {
            SubtreeOps.Retain(token);
        }

        if (!lastExternalToken.IsNull)
        {
            SubtreeOps.Retain(lastExternalToken);
        }

        if (!cache.Token.IsNull)
        {
            SubtreeOps.Release(treePool, cache.Token);
        }

        if (!cache.LastExternalToken.IsNull)
        {
            SubtreeOps.Release(treePool, cache.LastExternalToken);
        }

        cache.Token = token;
        cache.ByteIndex = byteIndex;
        cache.LastExternalToken = lastExternalToken;
    }

    // Determine if a given tree should be replaced by an alternative tree.
    //
    // The decision is based on the trees' error costs (if any), their dynamic precedence,
    // and finally, as a default, by a recursive comparison of the trees' symbols.

    /// <summary>ts_parser__select_tree</summary>
    private bool SelectTree(Subtree left, Subtree right)
    {
        if (left.IsNull)
        {
            return true;
        }

        if (right.IsNull)
        {
            return false;
        }

        if (right.ErrorCost < left.ErrorCost)
        {

            return true;
        }

        if (left.ErrorCost < right.ErrorCost)
        {

            return false;
        }

        if (right.DynamicPrecedence > left.DynamicPrecedence)
        {

            return true;
        }

        if (left.DynamicPrecedence > right.DynamicPrecedence)
        {

            return false;
        }

        if (left.ErrorCost > 0)
        {
            return true;
        }

        int comparison = SubtreeOps.Compare(left, right, treePool);
        switch (comparison)
        {
            case -1:

                return false;
            case 1:

                return true;
            default:

                return false;
        }
    }

    // Determine if a given tree's children should be replaced by an alternative
    // array of children.

    /// <summary>ts_parser__select_children</summary>
    private bool SelectChildren(Subtree left, in TsArray<Subtree> children)
    {
        scratchTrees.Assign(children.AsSpan());

        // Create a temporary subtree using the scratch trees array. This node does
        // not perform any allocation except for possibly growing the array to make
        // room for its own heap data. The scratch tree is never explicitly released,
        // so the same 'scratch trees' array can be reused again later.
        Subtree scratchTree = SubtreeOps.NewNode(
            left.Symbol,
            ref scratchTrees,
            0,
            language);

        bool selected = SelectTree(left, scratchTree);

        // In C the scratch tree lives in the reused scratch_trees buffer and is never
        // released (it does not retain its children). Here it is an arena slot: give the
        // slot and its children array back without releasing the children.
        SubtreeArena.FreeChildren(scratchTree.Handle);
        SubtreeArena.Free(scratchTree.Handle);
        return selected;
    }

    /// <summary>ts_parser__shift</summary>
    private void Shift(uint version, ushort state, Subtree lookahead, bool extra)
    {
        Debug.Assert(lookahead.ChildCount == 0);
        Subtree subtreeToPush = lookahead;
        if (extra != lookahead.Extra)
        {
            Subtree result = SubtreeOps.MakeMut(treePool, lookahead);
            SubtreeOps.SetExtra(ref result, extra);
            subtreeToPush = result;
        }

        stack.Push(version, subtreeToPush, state);
        if (subtreeToPush.HasExternalTokens)
        {
            stack.SetLastExternalToken(version, SubtreeOps.LastExternalToken(subtreeToPush));
        }
    }

    /// <summary>ts_parser__reduce</summary>
    private uint Reduce(
        uint version,
        ushort symbol,
        uint count,
        int dynamicPrecedence,
        ushort productionId,
        bool isFragile,
        bool endOfNonTerminalExtra)
    {
        uint initialVersionCount = stack.VersionCount;

        // Pop the given number of nodes from the given version of the parse stack.
        // If stack versions have previously merged, then there may be more than one
        // path back through the stack. For each path, create a new parent node to
        // contain the popped children, and push it onto the stack in place of the
        // children.
        TsArray<StackSlice> pop = stack.PopCount(version, count);
        uint removedVersionCount = 0;
        uint haltedVersionCount = stack.HaltedVersionCount();
        for (uint i = 0; i < pop.Size; i++)
        {
            StackSlice slice = pop.Get(i);
            uint sliceVersion = slice.Version - removedVersionCount;

            // This is where new versions are added to the parse stack. The versions
            // will all be sorted and truncated at the end of the outer parsing loop.
            // Allow the maximum version count to be temporarily exceeded, but only
            // by a limited threshold.
            if (sliceVersion > MaxVersionCount + MaxVersionCountOverflow + haltedVersionCount)
            {
                stack.RemoveVersion(sliceVersion);
                SubtreeOps.ArrayDelete(treePool, ref slice.Subtrees);
                removedVersionCount++;
                while (i + 1 < pop.Size)
                {

                    StackSlice nextSlice = pop.Get(i + 1);
                    if (nextSlice.Version != slice.Version)
                    {
                        break;
                    }

                    SubtreeOps.ArrayDelete(treePool, ref nextSlice.Subtrees);
                    i++;
                }

                continue;
            }

            // Extra tokens on top of the stack should not be included in this new parent
            // node. They will be re-pushed onto the stack after the parent node is
            // created and pushed.
            TsArray<Subtree> children = slice.Subtrees;
            SubtreeOps.ArrayRemoveTrailingExtras(ref children, ref trailingExtras);

            Subtree parent = SubtreeOps.NewNode(symbol, ref children, productionId, language);

            // This pop operation may have caused multiple stack versions to collapse
            // into one, because they all diverged from a common state. In that case,
            // choose one of the arrays of trees to be the parent node's children, and
            // delete the rest of the tree arrays.
            while (i + 1 < pop.Size)
            {
                StackSlice nextSlice = pop.Get(i + 1);
                if (nextSlice.Version != slice.Version)
                {
                    break;
                }

                i++;

                TsArray<Subtree> nextSliceChildren = nextSlice.Subtrees;
                SubtreeOps.ArrayRemoveTrailingExtras(ref nextSliceChildren, ref trailingExtras2);

                if (SelectChildren(parent, nextSliceChildren))
                {
                    SubtreeOps.ArrayClear(treePool, ref trailingExtras);
                    SubtreeOps.Release(treePool, parent);
                    trailingExtras.Swap(ref trailingExtras2);
                    parent = SubtreeOps.NewNode(symbol, ref nextSliceChildren, productionId, language);
                }
                else
                {
                    trailingExtras2.Clear();
                    SubtreeOps.ArrayDelete(treePool, ref nextSlice.Subtrees);
                }
            }

            ushort state = stack.State(sliceVersion);
            ushort nextState = language.NextState(state, symbol);
            ref SubtreeHeapData parentHeap = ref SubtreeArena.Get(parent);
            if (endOfNonTerminalExtra && nextState == state)
            {
                parentHeap.SetFlag(SubtreeFlags.Extra, true);
            }

            if (isFragile || pop.Size > 1 || initialVersionCount > 1)
            {
                parentHeap.SetFlag(SubtreeFlags.FragileLeft, true);
                parentHeap.SetFlag(SubtreeFlags.FragileRight, true);
                parentHeap.ParseState = TreeStateNone;
            }
            else
            {
                parentHeap.ParseState = state;
            }

            parentHeap.DynamicPrecedence += dynamicPrecedence;

            // Push the parent node onto the stack, along with any extra tokens that
            // were previously on top of the stack.
            stack.Push(sliceVersion, parent, nextState);
            for (uint j = 0; j < trailingExtras.Size; j++)
            {
                stack.Push(sliceVersion, trailingExtras.Get(j), nextState);
            }

            for (uint j = 0; j < sliceVersion; j++)
            {
                if (j == version)
                {
                    continue;
                }

                if (stack.Merge(j, sliceVersion))
                {
                    removedVersionCount++;
                    break;
                }
            }
        }

        // Return the first new stack version that was created.
        return stack.VersionCount > initialVersionCount
            ? initialVersionCount
            : Stack.VersionNone;
    }

    /// <summary>ts_parser__accept</summary>
    private void Accept(uint version, Subtree lookahead)
    {
        Debug.Assert(lookahead.IsEof, "accept without the end of the input");
        stack.Push(version, lookahead, 1);

        TsArray<StackSlice> pop = stack.PopAll(version);
        for (uint i = 0; i < pop.Size; i++)
        {
            TsArray<Subtree> trees = pop.Get(i).Subtrees;

            Subtree root = Subtree.Null;
            for (uint j = trees.Size - 1; j + 1 > 0; j--)
            {
                Subtree tree = trees.Get(j);
                if (!tree.Extra)
                {
                    Debug.Assert(!tree.IsInline, "the root is inline");
                    uint childCount = tree.ChildCount;
                    ReadOnlySpan<Subtree> children = tree.Children;
                    for (int k = 0; k < childCount; k++)
                    {
                        SubtreeOps.Retain(children[k]);
                    }

                    trees.Splice(j, 1, childCount, children);
                    root = SubtreeOps.NewNode(
                        tree.Symbol,
                        ref trees,
                        SubtreeArena.Get(tree).ProductionId,
                        language);
                    SubtreeOps.Release(treePool, tree);
                    break;
                }
            }

            Debug.Assert(!root.IsNull, "accept without a root");
            acceptCount++;

            if (!finishedTree.IsNull)
            {
                if (SelectTree(finishedTree, root))
                {
                    SubtreeOps.Release(treePool, finishedTree);
                    finishedTree = root;
                }
                else
                {
                    SubtreeOps.Release(treePool, root);
                }
            }
            else
            {
                finishedTree = root;
            }
        }

        stack.RemoveVersion(pop.Get(0).Version);
        stack.Halt(version);
    }

    /// <summary>ts_parser__process_candidate_recovery_actions</summary>
    private bool ProcessCandidateRecoveryActions(ReadOnlySpan<ParseActionEntry> actions)
    {
        bool hasShiftAction = false;
        for (int i = 0; i < actions.Length; i++)
        {
            ParseActionEntry action = actions[i];
            switch (action.Type)
            {
                case ParseActionType.Shift:
                case ParseActionType.Recover:
                    if (!action.ShiftExtra && !action.ShiftRepetition)
                    {
                        hasShiftAction = true;
                    }

                    break;
                case ParseActionType.Reduce:
                    if (action.ReduceChildCount > 0)
                    {
                        ReduceActionSet.Add(ref reduceActions, new ReduceAction
                        {
                            Symbol = action.ReduceSymbol,
                            Count = action.ReduceChildCount,
                            DynamicPrecedence = action.ReduceDynamicPrecedence,
                            ProductionId = action.ReduceProductionId,
                        });
                    }

                    break;
                default:
                    break;
            }
        }

        return hasShiftAction;
    }

    /// <summary>ts_parser__do_all_potential_reductions</summary>
    private bool DoAllPotentialReductions(uint startingVersion, ushort lookaheadSymbol)
    {
        uint initialVersionCount = stack.VersionCount;

        bool canShiftLookaheadSymbol = false;
        uint version = startingVersion;
        for (uint i = 0; true; i++)
        {
            uint versionCount = stack.VersionCount;
            if (version >= versionCount)
            {
                break;
            }

            bool merged = false;
            for (uint j = initialVersionCount; j < version; j++)
            {
                if (stack.Merge(j, version))
                {
                    merged = true;
                    break;
                }
            }

            if (merged)
            {
                continue;
            }

            ushort state = stack.State(version);
            bool hasShiftAction = false;
            reduceActions.Clear();

            // tree-sitter 0.26.12 visits terminals in symbol order. Reduction
            // order determines which tree survives when costs are equal.
            int first = lookaheadSymbol == 0 ? 1 : lookaheadSymbol;
            int limit = lookaheadSymbol == 0 ? (int)language.TokenCount : first + 1;
            for (int symbol = first; symbol < limit; symbol++)
            {
                language.GetTableEntry(state, (ushort)symbol, out TableEntry entry);
                hasShiftAction |= ProcessCandidateRecoveryActions(Actions(entry));
            }

            uint reductionVersion = Stack.VersionNone;
            for (uint j = 0; j < reduceActions.Size; j++)
            {
                ReduceAction action = reduceActions.Get(j);

                reductionVersion = Reduce(
                    version,
                    action.Symbol,
                    action.Count,
                    action.DynamicPrecedence,
                    action.ProductionId,
                    true,
                    false);
            }

            if (hasShiftAction)
            {
                canShiftLookaheadSymbol = true;
            }
            else if (reductionVersion != Stack.VersionNone && i < MaxVersionCount)
            {
                stack.RenumberVersion(reductionVersion, version);
                continue;
            }
            else if (lookaheadSymbol != 0)
            {
                stack.RemoveVersion(version);
            }

            if (version == startingVersion)
            {
                version = versionCount;
            }
            else
            {
                version++;
            }
        }

        return canShiftLookaheadSymbol;
    }

    /// <summary>ts_parser__recover_to_state</summary>
    private bool RecoverToState(uint version, uint depth, ushort goalState)
    {
        TsArray<StackSlice> pop = stack.PopCount(version, depth);
        uint previousVersion = Stack.VersionNone;

        for (uint i = 0; i < pop.Size; i++)
        {
            StackSlice slice = pop.Get(i);

            if (slice.Version == previousVersion)
            {
                SubtreeOps.ArrayDelete(treePool, ref slice.Subtrees);
                pop.Erase(i--);
                continue;
            }

            if (stack.State(slice.Version) != goalState)
            {
                stack.Halt(slice.Version);
                SubtreeOps.ArrayDelete(treePool, ref slice.Subtrees);
                pop.Erase(i--);
                continue;
            }

            TsArray<Subtree> errorTrees = stack.PopError(slice.Version);
            if (errorTrees.Size > 0)
            {
                Debug.Assert(errorTrees.Size == 1, "more than one error tree");
                Subtree errorTree = errorTrees.Get(0);
                uint errorChildCount = errorTree.ChildCount;
                if (errorChildCount > 0)
                {
                    var children = errorTree.Children;
                    slice.Subtrees.Splice(0, 0, errorChildCount, children);
                    for (int j = 0; j < errorChildCount; j++)
                    {
                        SubtreeOps.Retain(children[j]);
                    }
                }

                SubtreeOps.ArrayDelete(treePool, ref errorTrees);
            }

            SubtreeOps.ArrayRemoveTrailingExtras(ref slice.Subtrees, ref trailingExtras);

            if (slice.Subtrees.Size > 0)
            {
                Subtree error = SubtreeOps.NewErrorNode(ref slice.Subtrees, true, language);
                stack.Push(slice.Version, error, goalState);
            }
            else
            {
                slice.Subtrees.Delete();
            }

            for (uint j = 0; j < trailingExtras.Size; j++)
            {
                Subtree tree = trailingExtras.Get(j);
                stack.Push(slice.Version, tree, goalState);
            }

            previousVersion = slice.Version;
        }

        return previousVersion != Stack.VersionNone;
    }

    /// <summary>ts_parser__recover</summary>
    private void Recover(uint version, Subtree lookahead)
    {
        bool didRecover = false;
        uint previousVersionCount = stack.VersionCount;
        Length position = stack.Position(version);
        TsArray<StackSummaryEntry>? summary = stack.GetSummary(version);
        uint nodeCountSinceError = stack.NodeCountSinceError(version);
        uint currentErrorCost = stack.ErrorCost(version);

        // When the parser is in the error state, there are two strategies for recovering with a
        // given lookahead token:
        // 1. Find a previous state on the stack in which that lookahead token would be valid. Then,
        //    create a new stack version that is in that state again. This entails popping all of the
        //    subtrees that have been pushed onto the stack since that previous state, and wrapping
        //    them in an ERROR node.
        // 2. Wrap the lookahead token in an ERROR node, push that ERROR node onto the stack, and
        //    move on to the next lookahead token, remaining in the error state.
        //
        // First, try the strategy 1. Upon entering the error state, the parser recorded a summary
        // of the previous parse states and their depths. Look at each state in the summary, to see
        // if the current lookahead token would be valid in that state.
        if (summary is not null && !lookahead.IsError)
        {
            TsArray<StackSummaryEntry> entries = summary.Value;
            for (uint i = 0; i < entries.Size; i++)
            {
                StackSummaryEntry entry = entries.Get(i);

                if (entry.State == ErrorCosts.ErrorState)
                {
                    continue;
                }

                if (entry.Position.Bytes == position.Bytes)
                {
                    continue;
                }

                uint depth = entry.Depth;
                if (nodeCountSinceError > 0)
                {
                    depth++;
                }

                // Do not recover in ways that create redundant stack versions.
                bool wouldMerge = false;
                for (uint j = 0; j < previousVersionCount; j++)
                {
                    if (
                        stack.State(j) == entry.State &&
                        stack.Position(j).Bytes == position.Bytes)
                    {
                        wouldMerge = true;
                        break;
                    }
                }

                if (wouldMerge)
                {
                    continue;
                }

                // Do not recover if the result would clearly be worse than some existing stack version.
                uint newCost =
                    currentErrorCost +
                    (entry.Depth * ErrorCosts.ErrorCostPerSkippedTree) +
                    ((position.Bytes - entry.Position.Bytes) * ErrorCosts.ErrorCostPerSkippedChar) +
                    ((position.Extent.Row - entry.Position.Extent.Row) * ErrorCosts.ErrorCostPerSkippedLine);
                if (BetterVersionExists(version, false, newCost))
                {
                    break;
                }

                // If the current lookahead token is valid in some previous state, recover to that state.
                // Then stop looking for further recoveries.
                if (language.HasActions(entry.State, lookahead.Symbol))
                {
                    if (RecoverToState(version, depth, entry.State))
                    {
                        didRecover = true;

                        break;
                    }
                }
            }
        }

        // In the process of attempting to recover, some stack versions may have been created
        // and subsequently halted. Remove those versions.
        for (uint i = previousVersionCount; i < stack.VersionCount; i++)
        {
            if (!stack.IsActive(i))
            {

                    stack.RemoveVersion(i--);
                }
        }

        // If the parser is still in the error state at the end of the file, just wrap everything
        // in an ERROR node and terminate.
        if (lookahead.IsEof)
        {

            TsArray<Subtree> children = new TsArray<Subtree>();
            Subtree parent = SubtreeOps.NewErrorNode(ref children, false, language);
            stack.Push(version, parent, 1);
            Accept(version, lookahead);
            return;
        }

        // If strategy 1 succeeded, a new stack version will have been created which is able to handle
        // the current lookahead token. Now, in addition, try strategy 2 described above: skip the
        // current lookahead token by wrapping it in an ERROR node.

        // Don't pursue this additional strategy if there are already too many stack versions.
        if (didRecover && stack.VersionCount > MaxVersionCount)
        {
            stack.Halt(version);
            SubtreeOps.Release(treePool, lookahead);
            return;
        }

        if (
            didRecover &&
            lookahead.HasExternalScannerStateChange)
        {
            stack.Halt(version);
            SubtreeOps.Release(treePool, lookahead);
            return;
        }

        // Do not recover if the result would clearly be worse than some existing stack version.
        uint newCost2 =
            currentErrorCost + ErrorCosts.ErrorCostPerSkippedTree +
            (lookahead.TotalBytes * ErrorCosts.ErrorCostPerSkippedChar) +
            (lookahead.TotalSize.Extent.Row * ErrorCosts.ErrorCostPerSkippedLine);
        if (BetterVersionExists(version, false, newCost2))
        {
            stack.Halt(version);
            SubtreeOps.Release(treePool, lookahead);
            return;
        }

        // If the current lookahead token is an extra token, mark it as extra. This means it won't
        // be counted in error cost calculations.
        ReadOnlySpan<ParseActionEntry> actions = language.Actions(1, lookahead.Symbol);
        int n = actions.Length;
        if (n > 0 && actions[n - 1].Type == ParseActionType.Shift && actions[n - 1].ShiftExtra)
        {
            Subtree mutableLookahead = SubtreeOps.MakeMut(treePool, lookahead);
            SubtreeOps.SetExtra(ref mutableLookahead, true);
            lookahead = mutableLookahead;
        }

        // Wrap the lookahead token in an ERROR.

        TsArray<Subtree> errorChildren = new TsArray<Subtree>();
        errorChildren.Reserve(1);
        errorChildren.Push(lookahead);
        Subtree errorRepeat = SubtreeOps.NewNode(
            BuiltinSymbols.ErrorRepeat,
            ref errorChildren,
            0,
            language);

        // If other tokens have already been skipped, so there is already an ERROR at the top of the
        // stack, then pop that ERROR off the stack and wrap the two ERRORs together into one larger
        // ERROR.
        if (nodeCountSinceError > 0)
        {
            TsArray<StackSlice> pop = stack.PopCount(version, 1);

            // TODO: Figure out how to make this condition occur.
            // See https://github.com/atom/atom/issues/18450#issuecomment-439579778
            // If multiple stack versions have merged at this point, just pick one of the errors
            // arbitrarily and discard the rest.
            if (pop.Size > 1)
            {
                for (uint i = 1; i < pop.Size; i++)
                {
                    SubtreeOps.ArrayDelete(treePool, ref pop.Get(i).Subtrees);
                }

                while (stack.VersionCount > pop.Get(0).Version + 1)
                {
                    stack.RemoveVersion(pop.Get(0).Version + 1);
                }
            }

            stack.RenumberVersion(pop.Get(0).Version, version);
            pop.Get(0).Subtrees.Push(errorRepeat);
            errorRepeat = SubtreeOps.NewNode(
                BuiltinSymbols.ErrorRepeat,
                ref pop.Get(0).Subtrees,
                0,
                language);
        }

        // Push the new ERROR onto the stack.
        stack.Push(version, errorRepeat, ErrorCosts.ErrorState);
        if (lookahead.HasExternalTokens)
        {
            stack.SetLastExternalToken(version, SubtreeOps.LastExternalToken(lookahead));
        }
    }

    /// <summary>ts_parser__handle_error</summary>
    private void HandleError(uint version, Subtree lookahead)
    {
        uint previousVersionCount = stack.VersionCount;

        // Perform any reductions that can happen in this state, regardless of the lookahead. After
        // skipping one or more invalid tokens, the parser might find a token that would have allowed
        // a reduction to take place.
        DoAllPotentialReductions(version, 0);
        uint versionCount = stack.VersionCount;
        Length position = stack.Position(version);

        // Push a discontinuity onto the stack. Merge all of the stack versions that
        // were created in the previous step.
        bool didInsertMissingToken = false;
        for (uint v = version; v < versionCount;)
        {
            if (!didInsertMissingToken)
            {
                ushort state = stack.State(v);
                for (
                    ushort missingSymbol = 1;
                    missingSymbol < (ushort)language.Tables.TokenCount;
                    missingSymbol++)
                {
                    ushort stateAfterMissingSymbol = language.NextState(state, missingSymbol);
                    if (stateAfterMissingSymbol == 0 || stateAfterMissingSymbol == state)
                    {
                        continue;
                    }

                    if (language.HasReduceAction(
                        stateAfterMissingSymbol,
                        lookahead.LeafSymbol))
                    {
                        // In case the parser is currently outside of any included range, the lexer will
                        // snap to the beginning of the next included range. The missing token's padding
                        // must be assigned to position it within the next included range.
                        lexer.Reset(position);
                        lexer.MarkEnd();
                        Length padding = Length.Sub(lexer.TokenEndPosition, position);
                        uint lookaheadBytes = lookahead.TotalBytes + lookahead.LookaheadBytes;

                        uint versionWithMissingTree = stack.CopyVersion(v);
                        Subtree missingTree = SubtreeOps.NewMissingLeaf(
                            treePool,
                            missingSymbol,
                            0,
                            padding,
                            lookaheadBytes,
                            language);
                        stack.Push(
                            versionWithMissingTree,
                            missingTree,
                            stateAfterMissingSymbol);

                        if (DoAllPotentialReductions(
                            versionWithMissingTree,
                            lookahead.LeafSymbol))
                        {

                            didInsertMissingToken = true;
                            break;
                        }
                    }
                }
            }

            stack.Push(v, Subtree.Null, ErrorCosts.ErrorState);
            v = (v == version) ? previousVersionCount : v + 1;
        }

        for (uint i = previousVersionCount; i < versionCount; i++)
        {
            bool didMerge = stack.Merge(version, previousVersionCount);
            Debug.Assert(didMerge, "the versions of the error did not merge");
        }

        stack.RecordSummary(version, MaxSummaryDepth);

        // Begin recovery with the current lookahead node, rather than waiting for the
        // next turn of the parse loop. This ensures that the tree accounts for the
        // current lookahead token's "lookahead bytes" value, which describes how far
        // the lexer needed to look ahead beyond the content of the token in order to
        // recognize it.

        Recover(version, lookahead);
    }

    /// <summary>ts_parser__advance</summary>
    private bool Advance(uint version)
    {
        ushort state = stack.State(version);
        uint position = stack.Position(version).Bytes;
        Subtree lastExternalToken = stack.LastExternalToken(version);

        TableEntry tableEntry = default;
        Subtree lookahead = GetCachedToken(state, position, lastExternalToken, ref tableEntry);
        bool needsLex = lookahead.IsNull;
        for (;;)
        {
            // Otherwise, re-run the lexer.
            if (needsLex)
            {
                needsLex = false;
                lookahead = Lex(version, state);
                if (hasScannerError)
                {
                    return false;
                }

                if (!lookahead.IsNull)
                {
                    SetCachedToken(position, lastExternalToken, lookahead);
                    language.GetTableEntry(state, lookahead.Symbol, out tableEntry);
                }

                // When parsing a non-terminal extra, a null lookahead indicates the
                // end of the rule. The reduction is stored in the EOF table entry.
                // After the reduction, the lexer needs to be run again.
                else
                {
                    language.GetTableEntry(state, BuiltinSymbols.End, out tableEntry);
                }
            }

            // Process each parse action for the current lookahead token in
            // the current state. If there are multiple actions, then this is
            // an ambiguous state. REDUCE actions always create a new stack
            // version, whereas SHIFT actions update the existing stack version
            // and terminate this loop.
            bool didReduce = false;
            uint lastReductionVersion = Stack.VersionNone;
            for (uint i = 0; i < tableEntry.ActionCount; i++)
            {
                ParseActionEntry action = language.Tables.ParseActions![tableEntry.ActionsStart + (int)i];

                switch (action.Type)
                {
                    case ParseActionType.Shift:
                    {
                        if (action.ShiftRepetition)
                        {
                            break;
                        }

                        ushort nextState;
                        if (action.ShiftExtra)
                        {
                            nextState = state;
                        }
                        else
                        {
                            nextState = action.ShiftState;
                        }

                        Shift(version, nextState, lookahead, action.ShiftExtra);

                        return true;
                    }

                    case ParseActionType.Reduce:
                    {
                        bool isFragile = tableEntry.ActionCount > 1;
                        bool endOfNonTerminalExtra = lookahead.IsNull;

                        uint reductionVersion = Reduce(
                            version,
                            action.ReduceSymbol,
                            action.ReduceChildCount,
                            action.ReduceDynamicPrecedence,
                            action.ReduceProductionId,
                            isFragile,
                            endOfNonTerminalExtra);
                        didReduce = true;
                        if (reductionVersion != Stack.VersionNone)
                        {
                            lastReductionVersion = reductionVersion;
                        }

                        break;
                    }

                    case ParseActionType.Accept:
                    {

                        Accept(version, lookahead);
                        return true;
                    }

                    case ParseActionType.Recover:
                    {

                        Recover(version, lookahead);

                        return true;
                    }
                }
            }

            // If a reduction was performed, then replace the current stack version
            // with one of the stack versions created by a reduction, and continue
            // processing this version of the stack with the same lookahead symbol.
            if (lastReductionVersion != Stack.VersionNone)
            {
                stack.RenumberVersion(lastReductionVersion, version);

                state = stack.State(version);

                // At the end of a non-terminal extra rule, the lexer will return a
                // null subtree, because the parser needs to perform a fixed reduction
                // regardless of the lookahead node. After performing that reduction,
                // (and completing the non-terminal extra rule) run the lexer again based
                // on the current parse state.
                if (lookahead.IsNull)
                {
                    needsLex = true;
                }
                else
                {
                    language.GetTableEntry(
                        state,
                        lookahead.LeafSymbol,
                        out tableEntry);
                }

                continue;
            }

            // A reduction was performed, but was merged into an existing stack version.
            // This version can be discarded.
            if (didReduce)
            {
                if (!lookahead.IsNull)
                {
                    SubtreeOps.Release(treePool, lookahead);
                }

                stack.Halt(version);
                return true;
            }

            // If the current lookahead token is a keyword that is not valid, but the
            // default word token *is* valid, then treat the lookahead token as the word
            // token instead.
            if (
                lookahead.IsKeyword &&
                lookahead.Symbol != language.Tables.KeywordCaptureToken &&
                !language.IsReservedWord(state, lookahead.Symbol))
            {
                language.GetTableEntry(
                    state,
                    language.Tables.KeywordCaptureToken,
                    out tableEntry);
                if (tableEntry.ActionCount > 0)
                {

                    Subtree mutableLookahead = SubtreeOps.MakeMut(treePool, lookahead);
                    SubtreeOps.SetSymbol(ref mutableLookahead, language.Tables.KeywordCaptureToken, language);
                    lookahead = mutableLookahead;
                    continue;
                }
            }

            // If the current lookahead token is not valid and the parser is
            // already in the error state, restart the error recovery process.
            if (state == ErrorCosts.ErrorState)
            {
                Recover(version, lookahead);
                return true;
            }

            // Mark this version as paused and continue processing any other stack
            // versions that exist. If some other version advances successfully, then
            // this version can simply be removed. But if all versions end up paused,
            // then error recovery is needed.

            stack.Pause(version, lookahead);
            return true;
        }
    }

    /// <summary>ts_parser__condense_stack</summary>
    private uint CondenseStack()
    {
        uint minErrorCost = uint.MaxValue;
        for (uint i = 0; i < stack.VersionCount; i++)
        {
            // Prune any versions that have been marked for removal.
            if (stack.IsHalted(i))
            {
                stack.RemoveVersion(i);
                i--;
                continue;
            }

            // Keep track of the minimum error cost of any stack version so
            // that it can be returned.
            ErrorStatus statusI = VersionStatus(i);
            if (!statusI.IsInError && statusI.Cost < minErrorCost)
            {
                minErrorCost = statusI.Cost;
            }

            // Examine each pair of stack versions, removing any versions that
            // are clearly worse than another version. Ensure that the versions
            // are ordered from most promising to least promising.
            for (uint j = 0; j < i; j++)
            {
                ErrorStatus statusJ = VersionStatus(j);

                switch (CompareVersions(statusJ, statusI))
                {
                    case ErrorComparison.TakeLeft:
                        stack.RemoveVersion(i);
                        i--;
                        j = i;
                        break;

                    case ErrorComparison.PreferLeft:
                    case ErrorComparison.None:
                        if (stack.Merge(j, i))
                        {
                            i--;
                            j = i;
                        }

                        break;

                    case ErrorComparison.PreferRight:
                        if (stack.Merge(j, i))
                        {
                            i--;
                            j = i;
                        }
                        else
                        {
                            stack.SwapVersions(i, j);
                        }

                        break;

                    case ErrorComparison.TakeRight:
                        stack.RemoveVersion(j);
                        i--;
                        j--;
                        break;
                }
            }
        }

        // Enforce a hard upper bound on the number of stack versions by
        // discarding the least promising versions.
        while (stack.VersionCount > MaxVersionCount)
        {
            stack.RemoveVersion(MaxVersionCount);
        }

        // If the best-performing stack version is currently paused, or all
        // versions are paused, then resume the best paused version and begin
        // the error recovery process. Otherwise, remove the paused versions.
        if (stack.VersionCount > 0)
        {
            bool hasUnpausedVersion = false;
            for (uint i = 0, n = stack.VersionCount; i < n; i++)
            {
                if (stack.IsPaused(i))
                {
                    if (!hasUnpausedVersion && acceptCount < MaxVersionCount)
                    {

                        minErrorCost = stack.ErrorCost(i);
                        Subtree lookahead = stack.Resume(i);
                        HandleError(i, lookahead);
                        hasUnpausedVersion = true;
                    }
                    else
                    {
                        stack.RemoveVersion(i);
                        i--;
                        n--;
                    }
                }
                else
                {
                    hasUnpausedVersion = true;
                }
            }
        }


        return minErrorCost;
    }

    /// <summary>ts_parser__balance_subtree</summary>
    private void BalanceSubtree()
    {
        ref TsArray<Subtree> treeStack = ref treePool.TreeStack;

        treeStack.Clear();
        Subtree finished = finishedTree;
        if (!finished.IsNull && (finished.Value & 1UL) == 0)
        {
            ref SubtreeHeapData finishedHeap = ref SubtreeArena.Get(finished);
            if (finishedHeap.ChildCount > 0 && finishedHeap.RefCount == 1)
            {
                treeStack.Push(finished);
            }
        }

        Language lang = language;
        while (treeStack.Size > 0)
        {

            Subtree tree = treeStack.Back();
            ref SubtreeHeapData treeHeap = ref SubtreeArena.Get(tree);
            uint childCount = treeHeap.ChildCount;
            Subtree[] treeChildren = SubtreeArena.GetChildren(treeHeap.ChildrenHandle);

            if (treeHeap.RepeatDepth > 0)
            {
                ref Subtree childrenBase0 = ref MemoryMarshal.GetArrayDataReference(treeChildren);
                Subtree child1 = childrenBase0;
                Subtree child2 = Unsafe.Add(ref childrenBase0, (nint)(childCount - 1));
                long repeatDelta = (long)child1.RepeatDepth - (long)child2.RepeatDepth;
                if (repeatDelta > 0)
                {
                    uint n = (uint)repeatDelta;

                    for (uint i = n / 2; i > 0; i /= 2)
                    {
                        SubtreeOps.Compress(tree, i, lang, ref treeStack);
                        n -= i;
                    }
                }
            }

            treeStack.Size--;

            ref Subtree childrenBase = ref MemoryMarshal.GetArrayDataReference(treeChildren);
            for (uint i = 0; i < childCount; i++)
            {
                Subtree child = Unsafe.Add(ref childrenBase, (nint)i);
                if ((child.Value & 1UL) == 0)
                {
                    ref SubtreeHeapData childHeap = ref SubtreeArena.Get(child);
                    if (childHeap.ChildCount > 0 && childHeap.RefCount == 1)
                    {
                        treeStack.Push(child);
                    }
                }
            }
        }

    }

    /// <summary>The actions of a table entry (TableEntry.actions).</summary>
    private ReadOnlySpan<ParseActionEntry> Actions(in TableEntry entry) =>
        language.Tables.ParseActions.AsSpan(entry.ActionsStart, (int)entry.ActionCount);
}
