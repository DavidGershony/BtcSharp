namespace BtcSharp.Encodings;

/// <summary>
/// Bech32m encoding as specified in BIP350. Used for SegWit v1+ (Taproot) addresses.
/// Bech32m differs from Bech32 only in the encoding constant used for checksums.
/// </summary>
public static class Bech32m
{
    /// <summary>Bech32m encoding constant (BIP350).</summary>
    private const uint EncodingConst = 0x2bc830a3;

    /// <summary>The Bech32 character set (same as Bech32).</summary>
    private const string Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    /// <summary>
    /// Encode a Bech32m string from a human-readable part and 5-bit data values.
    /// </summary>
    /// <param name="hrp">The human-readable part (e.g. "bc" for mainnet).</param>
    /// <param name="data5bit">The data expressed as 5-bit values.</param>
    /// <returns>The Bech32m-encoded string.</returns>
    public static string Encode(string hrp, ReadOnlySpan<byte> data5bit)
    {
        var checksum = Bech32.CreateChecksum(hrp, data5bit, EncodingConst);
        var sb = new System.Text.StringBuilder(hrp.Length + 1 + data5bit.Length + 6);
        sb.Append(hrp);
        sb.Append('1');
        foreach (byte b in data5bit) sb.Append(Charset[b]);
        foreach (uint c in checksum) sb.Append(Charset[(int)c]);
        return sb.ToString();
    }

    /// <summary>
    /// Encode a SegWit v1+ address from the human-readable part, witness version, and witness program.
    /// </summary>
    /// <param name="hrp">The human-readable part (e.g. "bc" for mainnet, "tb" for testnet).</param>
    /// <param name="witnessVersion">The witness version (1-16 for Bech32m).</param>
    /// <param name="witnessProgram">The witness program bytes (e.g. 32 bytes for Taproot P2TR).</param>
    /// <returns>The Bech32m-encoded SegWit address.</returns>
    public static string EncodeSegWit(string hrp, int witnessVersion, ReadOnlySpan<byte> witnessProgram)
    {
        var data5 = new byte[1 + Bech32.ConvertBitsOutputLength(witnessProgram.Length, 8, 5, true)];
        data5[0] = (byte)witnessVersion;
        Bech32.ConvertBits(witnessProgram, data5.AsSpan(1), 8, 5, true);
        return Encode(hrp, data5);
    }

    /// <summary>
    /// Try to decode a Bech32m string, returning the human-readable part and 5-bit data.
    /// </summary>
    /// <param name="encoded">The Bech32m-encoded string.</param>
    /// <param name="hrp">When this method returns <c>true</c>, contains the human-readable part.</param>
    /// <param name="data5bit">When this method returns <c>true</c>, contains the 5-bit data values.</param>
    /// <returns><c>true</c> if decoding and checksum verification succeeded; otherwise <c>false</c>.</returns>
    public static bool TryDecode(ReadOnlySpan<char> encoded, out string? hrp, out byte[]? data5bit)
    {
        return Bech32.TryDecodeInternal(encoded, EncodingConst, out hrp, out data5bit);
    }

    /// <summary>
    /// Try to decode a SegWit v1+ address encoded with Bech32m.
    /// </summary>
    /// <param name="encoded">The Bech32m-encoded SegWit address.</param>
    /// <param name="hrp">When this method returns <c>true</c>, contains the human-readable part.</param>
    /// <param name="witnessVersion">When this method returns <c>true</c>, contains the witness version (1-16).</param>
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
        // Bech32m is used for witness versions 1 through 16.
        if (witnessVersion < 1 || witnessVersion > 16) return false;

        // Convert 5-bit data (excluding witness version) to 8-bit program bytes.
        var progData = data5bit.AsSpan(1);
        int outLen = Bech32.ConvertBitsOutputLength(progData.Length, 5, 8, false);
        witnessProgram = new byte[outLen];
        if (!Bech32.ConvertBits(progData, witnessProgram, 5, 8, false))
        {
            witnessProgram = null;
            return false;
        }

        // Validate witness program length per BIP141.
        if (witnessProgram.Length < 2 || witnessProgram.Length > 40) return false;

        return true;
    }
}
