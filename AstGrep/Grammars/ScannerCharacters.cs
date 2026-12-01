namespace TreeSitter.Grammars.Mehscan;

// The pinned C scanners use the native C locale for wide-character classification.
internal static class ScannerCharacters
{
    internal static bool IsWhitespace(int value) => value is ' ' or >= '\t' and <= '\r';
    internal static bool IsLetter(int value) => IsUpper(value) || IsLower(value);
    internal static bool IsLetterOrDigit(int value) => IsLetter(value) || IsDigit(value);
    internal static bool IsDigit(int value) => value is >= '0' and <= '9';
    internal static bool IsUpper(int value) => value is >= 'A' and <= 'Z';
    internal static bool IsLower(int value) => value is >= 'a' and <= 'z';
}
