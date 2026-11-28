using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static partial class LegacyMemory
    {
        private static JsonNode? Parse(string source) => Parse(Encoding.UTF8.GetBytes(source));
        private static JsonNode? Parse(ReadOnlyMemory<byte> bytes)
        {
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 128 });
            return ReadValue(document.RootElement);
        }

        private static JsonNode? ReadValue(JsonElement element)
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.Object:
                    var obj = new JsonObject();
                    foreach (var p in element.EnumerateObject()) obj[p.Name] = ReadValue(p.Value);
                    return obj;
                case JsonValueKind.Array:
                    return new JsonArray(element.EnumerateArray().Select(ReadValue).ToArray());
                case JsonValueKind.Number:
                    return Number(element);
                case JsonValueKind.String: return element.GetString();
                case JsonValueKind.True: return true;
                case JsonValueKind.False: return false;
                default: return null;
            }
        }

        private static readonly Lazy<double[]> PowersOfTen = new(() => Enumerable.Range(0, 309)
            .Select(i => double.Parse("1e" + i.ToString(CultureInfo.InvariantCulture), CultureInfo.InvariantCulture)).ToArray());

        // Archive IDs include compact JSON, even for numeric fields outside the review schema.
        // Legacy readers accumulate an unsigned significand before applying the decimal exponent.
        private static JsonNode Number(JsonElement number)
        {
            string raw = number.GetRawText();
            if (raw != "-0" && number.TryGetInt64(out long integer)) return JsonValue.Create(integer);
            if (number.TryGetUInt64(out ulong unsigned) && raw[0] != '-') return JsonValue.Create(unsigned);
            bool negative = raw[0] == '-';
            int index = negative ? 1 : 0;
            ulong significand = 0;
            long power = 0;
            bool ConsumeDigit()
            {
                uint digit = (uint)(raw[index] - '0');
                if (significand > (ulong.MaxValue - digit) / 10) return false;
                significand = significand * 10 + digit;
                index++;
                return true;
            }
            while (index < raw.Length && char.IsAsciiDigit(raw[index]) && ConsumeDigit()) { }
            while (index < raw.Length && char.IsAsciiDigit(raw[index])) { power++; index++; }
            if (index < raw.Length && raw[index] == '.')
            {
                index++;
                while (index < raw.Length && char.IsAsciiDigit(raw[index]) && ConsumeDigit()) power--;
                while (index < raw.Length && char.IsAsciiDigit(raw[index])) index++;
            }
            if (index < raw.Length)
            {
                var exp = raw.AsSpan(index + 1);
                power += int.TryParse(exp, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int value)
                    ? value : exp[0] == '-' ? int.MinValue : int.MaxValue;
            }
            double magnitude = significand;
            if (magnitude != 0)
            {
                Require(power <= 308, "Legacy JSON number is out of range");
                while (power < -308 && magnitude != 0) { magnitude /= 1e308; power += 308; }
                if (magnitude != 0)
                    magnitude = power < 0 ? magnitude / PowersOfTen.Value[-power] : magnitude * PowersOfTen.Value[power];
            }
            Require(double.IsFinite(magnitude), "Legacy JSON number is out of range");
            return JsonNode.Parse((negative ? "-" : "") + FormatFloat(magnitude))!;
        }

        private static string FormatFloat(double value)
        {
            if (value == 0) return "0.0";
            string shortest = value.ToString("R", CultureInfo.InvariantCulture);
            int e = shortest.IndexOf('E');
            int power = e < 0 ? 0 : int.Parse(shortest.AsSpan(e + 1), CultureInfo.InvariantCulture);
            string mantissa = e < 0 ? shortest : shortest[..e];
            int point = mantissa.IndexOf('.');
            string digits = mantissa.Replace(".", "");
            power += (point < 0 ? digits.Length : point) - 1;
            int zeroes = digits.Length - digits.TrimStart('0').Length;
            power -= zeroes;
            digits = digits[zeroes..].TrimEnd('0');
            if (power is < -5 or >= 16)
                return (digits.Length == 1 ? digits : digits.Insert(1, ".")) + "e" + power.ToString("+0;-0", CultureInfo.InvariantCulture);
            if (power < 0) return "0." + new string('0', -power - 1) + digits;
            return power + 1 >= digits.Length ? digits.PadRight(power + 1, '0') + ".0" : digits.Insert(power + 1, ".");
        }
    }
}
