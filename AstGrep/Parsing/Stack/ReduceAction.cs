namespace TreeSitter.Parsing;

internal struct ReduceAction
{
    internal uint Count;
    internal ushort Symbol;
    internal int DynamicPrecedence;
    internal ushort ProductionId;
}

/// <summary>ReduceActionSet of reduce_action.h.</summary>
internal static class ReduceActionSet
{
    /// <summary>ts_reduce_action_set_add</summary>
    internal static void Add(ref TsArray<ReduceAction> self, ReduceAction newAction)
    {
        for (uint i = 0; i < self.Size; i++)
        {
            ReduceAction action = self.Contents![i];
            if (action.Symbol == newAction.Symbol && action.Count == newAction.Count)
            {
                return;
            }
        }

        self.Push(newAction);
    }
}
