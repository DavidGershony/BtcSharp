namespace BtcSharp.Encodings;

/// <summary>
/// Bech32 encoding as specified in BIP173. Used for SegWit v0 addresses.
/// </summary>
public static class Bech32
{
    /// <summary>The Bech32 character set.</summary>
    private const string Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    /// <summary>Reverse lookup table mapping ASCII values to 5-bit values.</summary>
    private static readonly int[] s_charsetRev = BuildCharsetRev();

    /// <summary>Bech32 encoding constant (BIP173).</summary>
    private const uint EncodingConst = 1;

    /// <summary>
    /// Encode a Bech32 string from a human-readable part and 5-bit data values.
    /// </summary>
    /// <param name="hrp">The human-readable part (e.g. "bc" for mainnet).</param>
    /// <param name="data5bit">The data expressed as 5-bit values.</param>
    /// <returns>The Bech32-encoded string.</returns>
    public static string Encode(string hrp, ReadOnlySpan<byte> data5bit)
    {
        var checksum = CreateChecksum(hrp, data5bit, EncodingConst);
        var sb = new System.Text.StringBuilder(hrp.Length + 1 + data5bit.Length + 6);
        sb.Append(hrp);
        sb.Append('1');
        foreach (byte b in data5bit) sb.Append(Charset[b]);
        foreach (uint c in checksum) sb.Append(Charset[(int)c]);
        return sb.ToString();
    }

    /// <summary>
    /// Encode a SegWit v0 address from the human-readable part, witness version, and witness program.
    /// </summary>
    /// <param name="hrp">The human-readable part (e.g. "bc" for mainnet, "tb" for testnet).</param>
    /// <param name="witnessVersion">The witness version (must be 0 for Bech32).</param>
    /// <param name="witnessProgram">The witness program bytes (20 bytes for P2WPKH, 32 bytes for P2WSH).</param>
    /// <returns>The Bech32-encoded SegWit address.</returns>
    public static string EncodeSegWit(string hrp, int witnessVersion, ReadOnlySpan<byte> witnessProgram)
    {
        var data5 = new byte[1 + ConvertBitsOutputLength(witnessProgram.Length, 8, 5, true)];
        data5[0] = (byte)witnessVersion;
        ConvertBits(witnessProgram, data5.AsSpan(1), 8, 5, true);
        return Encode(hrp, data5);
    }

    /// <summary>
    /// Try to decode a Bech32 string, returning the human-readable part and 5-bit data.
    /// </summary>
    /// <param name="encoded">The Bech32-encoded string.</param>
    /// <param name="hrp">When this method returns <c>true</c>, contains the human-readable part.</param>
    /// <param name="data5bit">When this method returns <c>true</c>, contains the 5-bit data values.</param>
    /// <returns><c>true</c> if decoding and checksum verification succeeded; otherwise <c>false</c>.</returns>
    public static bool TryDecode(ReadOnlySpan<char> encoded, out string? hrp, out byte[]? data5bit)
    {
        hrp = null;
        data5bit = null;
        return TryDecodeInternal(encoded, EncodingConst, out hrp, out data5bit);
    }

    /// <summary>
    /// Try to decode a SegWit v0 address encoded with Bech32.
    /// </summary>
    /// <param name="encoded">The Bech32-encoded SegWit address.</param>
    /// <param name="hrp">When this method returns <c>true</c>, contains the human-readable part.</param>
    /// <param name="witnessVersion">When this method returns <c>true</c>, contains the witness version.</param>
    /// <param name="witnessProgram">When this method returns <c>true</c>, contains the witness program bytes.</param>
    /// <returns><c>true</c> if decoding succeeded and the address is valid; otherwise <c>false</c>.</returns>
    public static bool TryDecodeSegWit(ReadOnlySpan<char> encoded, out string? hrp, out int witnessVersion, out byte[]? witnessProgram)
    {
        hrp = null;
        witnessVersion = -1;
        witnessProgram = null;

        if (!TryDecode(encoded, out hrp, out var data5bit))
            return false;

        if (data5bit == null || data5bit.Length < 1) return false;

        witnessVersion = data5bit[0];
        if (witnessVersion > 16) return false;

        // Convert 5-bit data (excluding witness version) to 8-bit program bytes.
        var progData = data5bit.AsSpan(1);
        int outLen = ConvertBitsOutputLength(progData.Length, 5, 8, false);
        witnessProgram = new byte[outLen];
        if (!ConvertBits(progData, witnessProgram, 5, 8, false))
        {
            witnessProgram = null;
            return false;
        }

        // Validate witness program length per BIP141.
        if (witnessProgram.Length < 2 || witnessProgram.Length > 40) return false;
        if (witnessVersion == 0 && witnessProgram.Length != 20 && witnessProgram.Length != 32) return false;

        return true;
    }

    /// <summary>
    /// Internal decode with a configurable encoding constant (Bech32 vs Bech32m).
    /// </summary>
    /// <param name="encoded">The encoded string.</param>
    /// <param name="encodingConst">The encoding constant (1 for Bech32, 0x2bc830a3 for Bech32m).</param>
    /// <param name="hrp">When this method returns <c>true</c>, contains the human-readable part.</param>
    /// <param name="data5bit">When this method returns <c>true</c>, contains the 5-bit data values (excluding checksum).</param>
    /// <returns><c>true</c> if decoding and checksum verification succeeded; otherwise <c>false</c>.</returns>
    internal static bool TryDecodeInternal(ReadOnlySpan<char> encoded, uint encodingConst, out string? hrp, out byte[]? data5bit)
    {
        hrp = null;
        data5bit = null;

        // Bech32 strings must be between 8 and 90 characters.
        if (encoded.Length < 8 || encoded.Length > 90) return false;

        // Ensure no mixed case.
        bool hasLower = false, hasUpper = false;
        for (int i = 0; i < encoded.Length; i++)
        {
            char c = encoded[i];
            if (c >= 'a' && c <= 'z') hasLower = true;
            if (c >= 'A' && c <= 'Z') hasUpper = true;
            // Characters must be in range [33, 126].
            if (c < 33 || c > 126) return false;
        }
        if (hasLower && hasUpper) return false;

        // Work with lowercase.
        Span<char> lower = encoded.Length <= 128 ? stackalloc char[encoded.Length] : new char[encoded.Length];
        for (int i = 0; i < encoded.Length; i++)
        {
            char c = encoded[i];
            lower[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        }

        // Find the last occurrence of '1' (the separator).
        int sepPos = -1;
        for (int i = lower.Length - 1; i >= 0; i--)
        {
            if (lower[i] == '1')
            {
                sepPos = i;
                break;
            }
        }
        if (sepPos < 1) return false; // HRP must be at least 1 character.
        if (sepPos + 7 > lower.Length) return false; // Data + checksum must be at least 6 characters.

        // Extract HRP.
        hrp = new string(lower.Slice(0, sepPos));

        // Extract data part (after separator), convert to 5-bit values.
        int dataPartLen = lower.Length - sepPos - 1;
        var dataWithChecksum = new byte[dataPartLen];
        for (int i = 0; i < dataPartLen; i++)
        {
            char c = lower[sepPos + 1 + i];
            if (c >= 128)
            {
                hrp = null;
                return false;
            }
            int val = s_charsetRev[c];
            if (val < 0)
            {
                hrp = null;
                return false;
            }
            dataWithChecksum[i] = (byte)val;
        }

        // Verify checksum.
        if (!VerifyChecksum(hrp, dataWithChecksum, encodingConst))
        {
            hrp = null;
            return false;
        }

        // Strip the 6-byte checksum to return only data.
        data5bit = new byte[dataPartLen - 6];
        Array.Copy(dataWithChecksum, 0, data5bit, 0, data5bit.Length);
        return true;
    }

    /// <summary>
    /// Compute the Bech32 polymod value.
    /// </summary>
    /// <param name="values">The input values.</param>
    /// <returns>The polymod value.</returns>
    internal static uint Polymod(ReadOnlySpan<byte> values)
    {
        uint[] gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
        uint chk = 1;
        foreach (byte v in values)
        {
            uint b = chk >> 25;
            chk = ((chk & 0x1ffffff) << 5) ^ v;
            for (int i = 0; i < 5; i++)
            {
                if (((b >> i) & 1) != 0)
                    chk ^= gen[i];
            }
        }
        return chk;
    }

    /// <summary>
    /// Expand the human-readable part for checksum computation.
    /// </summary>
    /// <param name="hrp">The human-readable part.</param>
    /// <returns>The expanded HRP bytes.</returns>
    internal static byte[] HrpExpand(string hrp)
    {
        var ret = new byte[hrp.Length * 2 + 1];
        for (int i = 0; i < hrp.Length; i++)
        {
            ret[i] = (byte)(hrp[i] >> 5);
            ret[i + hrp.Length + 1] = (byte)(hrp[i] & 31);
        }
        ret[hrp.Length] = 0;
        return ret;
    }

    /// <summary>
    /// Create a 6-value checksum for the given HRP and data.
    /// </summary>
    /// <param name="hrp">The human-readable part.</param>
    /// <param name="data">The 5-bit data values.</param>
    /// <param name="encodingConst">The encoding constant.</param>
    /// <returns>An array of 6 checksum values (each 0-31).</returns>
    internal static uint[] CreateChecksum(string hrp, ReadOnlySpan<byte> data, uint encodingConst)
    {
        var hrpExp = HrpExpand(hrp);
        var values = new byte[hrpExp.Length + data.Length + 6];
        hrpExp.CopyTo(values, 0);
        data.CopyTo(values.AsSpan(hrpExp.Length));
        // Last 6 bytes remain 0 for checksum computation.
        uint polymod = Polymod(values) ^ encodingConst;
        var checksum = new uint[6];
        for (int i = 0; i < 6; i++)
            checksum[i] = (polymod >> (5 * (5 - i))) & 31;
        return checksum;
    }

    /// <summary>
    /// Verify the checksum of a decoded Bech32 string.
    /// </summary>
    /// <param name="hrp">The human-readable part.</param>
    /// <param name="dataWithChecksum">The data values including the 6-byte checksum.</param>
    /// <param name="encodingConst">The encoding constant.</param>
    /// <returns><c>true</c> if the checksum is valid; otherwise <c>false</c>.</returns>
    internal static bool VerifyChecksum(string hrp, ReadOnlySpan<byte> dataWithChecksum, uint encodingConst)
    {
        var hrpExp = HrpExpand(hrp);
        var values = new byte[hrpExp.Length + dataWithChecksum.Length];
        hrpExp.CopyTo(values, 0);
        dataWithChecksum.CopyTo(values.AsSpan(hrpExp.Length));
        return Polymod(values) == encodingConst;
    }

    /// <summary>
    /// Calculate the output length for a bit-width conversion.
    /// </summary>
    /// <param name="inputLen">The number of input values.</param>
    /// <param name="fromBits">The source bit width.</param>
    /// <param name="toBits">The destination bit width.</param>
    /// <param name="pad">Whether to pad the final group.</param>
    /// <returns>The number of output values.</returns>
    internal static int ConvertBitsOutputLength(int inputLen, int fromBits, int toBits, bool pad)
    {
        int totalBits = inputLen * fromBits;
        return pad ? (totalBits + toBits - 1) / toBits : totalBits / toBits;
    }

    /// <summary>
    /// Convert data between different bit widths.
    /// </summary>
    /// <param name="input">The input values.</param>
    /// <param name="output">The destination for output values.</param>
    /// <param name="fromBits">The source bit width.</param>
    /// <param name="toBits">The destination bit width.</param>
    /// <param name="pad">Whether to pad the final group.</param>
    /// <returns><c>true</c> if the conversion succeeded; otherwise <c>false</c>.</returns>
    internal static bool ConvertBits(ReadOnlySpan<byte> input, Span<byte> output, int fromBits, int toBits, bool pad)
    {
        uint acc = 0;
        int bits = 0;
        int outIdx = 0;
        uint maxv = (1u << toBits) - 1;

        foreach (byte value in input)
        {
            acc = (acc << fromBits) | value;
            bits += fromBits;
            while (bits >= toBits)
            {
                bits -= toBits;
                if (outIdx >= output.Length) return false;
                output[outIdx++] = (byte)((acc >> bits) & maxv);
            }
        }

        if (pad)
        {
            if (bits > 0)
            {
                if (outIdx >= output.Length) return false;
                output[outIdx++] = (byte)((acc << (toBits - bits)) & maxv);
            }
        }
        else
        {
            if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) != 0)
                return false;
        }

        return true;
    }

    /// <summary>
    /// Build a reverse lookup table from Bech32 characters to 5-bit values.
    /// </summary>
    private static int[] BuildCharsetRev()
    {
        var rev = new int[128];
        Array.Fill(rev, -1);
        for (int i = 0; i < Charset.Length; i++)
            rev[Charset[i]] = i;
        return rev;
    }
}
