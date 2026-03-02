namespace BtcSharp.Encodings;

/// <summary>
/// Hexadecimal encoding utilities.
/// </summary>
public static class HexEncoding
{
    /// <summary>Encode bytes to lowercase hex string.</summary>
    public static string Encode(ReadOnlySpan<byte> data)
    {
        return Convert.ToHexStringLower(data);
    }

    /// <summary>Decode hex string to bytes.</summary>
    public static byte[] Decode(ReadOnlySpan<char> hex)
    {
        var trimmed = hex.Trim();
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            trimmed = trimmed.Slice(2);

        return Convert.FromHexString(trimmed);
    }

    /// <summary>Try to decode hex string to bytes.</summary>
    public static bool TryDecode(ReadOnlySpan<char> hex, Span<byte> output, out int bytesWritten)
    {
        bytesWritten = 0;
        var trimmed = hex.Trim();
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            trimmed = trimmed.Slice(2);

        if (trimmed.Length % 2 != 0) return false;
        int byteCount = trimmed.Length / 2;
        if (output.Length < byteCount) return false;

        for (int i = 0; i < byteCount; i++)
        {
            int hi = HexVal(trimmed[i * 2]);
            int lo = HexVal(trimmed[i * 2 + 1]);
            if (hi < 0 || lo < 0) return false;
            output[i] = (byte)((hi << 4) | lo);
        }

        bytesWritten = byteCount;
        return true;
    }

    private static int HexVal(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1
    };
}
