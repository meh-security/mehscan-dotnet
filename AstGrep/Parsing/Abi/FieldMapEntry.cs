namespace TreeSitter.Abi;

using System.ComponentModel;

/// <summary>
/// Part of the grammar ABI, used by generated code.
/// </summary>
[EditorBrowsable(EditorBrowsableState.Never)]
internal readonly record struct FieldMapEntry(ushort FieldId, byte ChildIndex, bool Inherited);
