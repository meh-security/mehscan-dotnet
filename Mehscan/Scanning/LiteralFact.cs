using System.Text.Json.Serialization;

namespace Mehscan;

[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(BooleanLiteral), "boolean")]
[JsonDerivedType(typeof(NumberLiteral), "number")]
[JsonDerivedType(typeof(StringLiteral), "string")]
[JsonDerivedType(typeof(ArrayLiteral), "array")]
[JsonDerivedType(typeof(MapLiteral), "map")]
[JsonDerivedType(typeof(NullLiteral), "null")]
[JsonDerivedType(typeof(EnumLiteral), "enum")]
internal abstract record LiteralValue;
internal sealed record BooleanLiteral(bool Value) : LiteralValue;
internal sealed record NumberLiteral(string Value) : LiteralValue;
internal sealed record EnumLiteral(string Value) : LiteralValue;
internal sealed record StringLiteral(string Value) : LiteralValue;
internal sealed record ArrayLiteral(LiteralValue[] Value) : LiteralValue;
internal sealed record MapLiteral(Dictionary<string, LiteralValue> Value) : LiteralValue;
internal sealed record NullLiteral : LiteralValue;
internal sealed record LiteralFact(string State, LiteralValue? Value = null, string[]? ConstantFragments = null, string[]? References = null);
