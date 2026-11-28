namespace TreeSitter;

using System.ComponentModel;

/// <summary>
/// Part of the grammar ABI, used by generated code.
/// </summary>
[EditorBrowsable(EditorBrowsableState.Never)]
internal delegate bool LexFunction(Lexer lexer, ushort state);
