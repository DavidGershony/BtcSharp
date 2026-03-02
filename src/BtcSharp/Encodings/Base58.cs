namespace BtcSharp.Encodings;

/// <summary>
/// Base58 encoding as used in Bitcoin (no checksum).
/// </summary>
public static class Base58
{
    /// <summary>The Base58 alphabet used by Bitcoin.</summary>
    private const string Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    /// <summary>Reverse lookup table mapping ASCII values to Base58 digit values.</summary>
    private static readonly int[] s_reverseMap = BuildReverseMap();

    /// <summary>
    /// Encode a byte array to a Base58 string.
    /// </summary>
    /// <param name="data">The bytes to encode.</param>
    /// <returns>The Base58-encoded string.</returns>
    public static string Encode(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return string.Empty;

        // Count leading zero bytes (they map to '1' characters).
        int leadingZeros = 0;
        while (leadingZeros < data.Length && data[leadingZeros] == 0)
            leadingZeros++;

        // Allocate enough space for the Base58 result.
        // log(256) / log(58) ~ 1.3656..., so we need at most ceil(data.Length * 138 / 100) + 1 digits.
        int maxSize = (data.Length - leadingZeros) * 138 / 100 + 1;
        var b58 = new byte[maxSize];
        int b58Len = 0;

        // Process each byte of the input (skipping leading zeros).
        for (int i = leadingZeros; i < data.Length; i++)
        {
            int carry = data[i];
            // Multiply existing base58 digits by 256 and add carry.
            for (int j = 0; j < b58Len; j++)
            {
                carry += b58[j] * 256;
                b58[j] = (byte)(carry % 58);
                carry /= 58;
            }
            while (carry > 0)
            {
                b58[b58Len++] = (byte)(carry % 58);
                carry /= 58;
            }
        }

        // Build the output string: leading '1's, then the base58 digits in reverse order.
        var sb = new System.Text.StringBuilder(leadingZeros + b58Len);
        for (int i = 0; i < leadingZeros; i++)
            sb.Append('1');
        for (int i = b58Len - 1; i >= 0; i--)
            sb.Append(Alphabet[b58[i]]);

        return sb.ToString();
    }

    /// <summary>
    /// Decode a Base58 string to bytes.
    /// </summary>
    /// <param name="encoded">The Base58-encoded string.</param>
    /// <returns>The decoded byte array.</returns>
    /// <exception cref="FormatException">Thrown when the input contains invalid Base58 characters.</exception>
    public static byte[] Decode(ReadOnlySpan<char> encoded)
    {
        if (encoded.IsEmpty) return [];

        // Count leading '1' characters (they map to 0x00 bytes).
        int leadingOnes = 0;
        while (leadingOnes < encoded.Length && encoded[leadingOnes] == '1')
            leadingOnes++;

        // Allocate enough space for the byte result.
        // log(58) / log(256) ~ 0.7322..., so we need at most ceil(encoded.Length * 733 / 1000) + 1 bytes.
        int maxSize = (encoded.Length - leadingOnes) * 733 / 1000 + 1;
        var result = new byte[maxSize];
        int resultLen = 0;

        // Process each character of the input (skipping leading '1's).
        for (int i = leadingOnes; i < encoded.Length; i++)
        {
            char c = encoded[i];
            int digit = c < 128 ? s_reverseMap[c] : -1;
            if (digit < 0)
                throw new FormatException($"Invalid Base58 character '{c}' at position {i}.");

            int carry = digit;
            // Multiply existing result bytes by 58 and add carry.
            for (int j = 0; j < resultLen; j++)
            {
                carry += result[j] * 58;
                result[j] = (byte)(carry & 0xFF);
                carry >>= 8;
            }
            while (carry > 0)
            {
                result[resultLen++] = (byte)(carry & 0xFF);
                carry >>= 8;
            }
        }

        // Build output: leading zero bytes, then result bytes in reverse order.
        var output = new byte[leadingOnes + resultLen];
        // Leading zeros are already 0 in the array.
        for (int i = 0; i < resultLen; i++)
            output[leadingOnes + i] = result[resultLen - 1 - i];

        return output;
    }

    /// <summary>
    /// Try to decode a Base58 string to bytes.
    /// </summary>
    /// <param name="encoded">The Base58-encoded string.</param>
    /// <param name="output">The destination span for the decoded bytes.</param>
    /// <param name="bytesWritten">The number of bytes written to <paramref name="output"/>.</param>
    /// <returns><c>true</c> if decoding succeeded and the output fit; otherwise <c>false</c>.</returns>
    public static bool TryDecode(ReadOnlySpan<char> encoded, Span<byte> output, out int bytesWritten)
    {
        bytesWritten = 0;

        if (encoded.IsEmpty)
            return true;

        // Count leading '1' characters.
        int leadingOnes = 0;
        while (leadingOnes < encoded.Length && encoded[leadingOnes] == '1')
            leadingOnes++;

        // Allocate enough space for the byte result.
        int maxSize = (encoded.Length - leadingOnes) * 733 / 1000 + 1;
        var result = new byte[maxSize];
        int resultLen = 0;

        // Process each character.
        for (int i = leadingOnes; i < encoded.Length; i++)
        {
            char c = encoded[i];
            int digit = c < 128 ? s_reverseMap[c] : -1;
            if (digit < 0)
                return false;

            int carry = digit;
            for (int j = 0; j < resultLen; j++)
            {
                carry += result[j] * 58;
                result[j] = (byte)(carry & 0xFF);
                carry >>= 8;
            }
            while (carry > 0)
            {
                result[resultLen++] = (byte)(carry & 0xFF);
                carry >>= 8;
            }
        }

        int totalLen = leadingOnes + resultLen;
        if (output.Length < totalLen)
            return false;

        // Leading zeros.
        output.Slice(0, leadingOnes).Clear();
        // Result bytes in reverse order.
        for (int i = 0; i < resultLen; i++)
            output[leadingOnes + i] = result[resultLen - 1 - i];

        bytesWritten = totalLen;
        return true;
    }

    /// <summary>
    /// Build a reverse lookup table from ASCII character to Base58 digit value.
    /// </summary>
    private static int[] BuildReverseMap()
    {
        var map = new int[128];
        Array.Fill(map, -1);
        for (int i = 0; i < Alphabet.Length; i++)
            map[Alphabet[i]] = i;
        return map;
    }
}
