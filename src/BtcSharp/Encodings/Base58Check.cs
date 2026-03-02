using BtcSharp.Cryptography;

namespace BtcSharp.Encodings;

/// <summary>
/// Base58Check encoding: Base58 with a 4-byte double-SHA256 checksum appended.
/// </summary>
public static class Base58Check
{
    /// <summary>
    /// Encode data with a checksum. The payload should already include any version byte(s).
    /// Computes checksum as the first 4 bytes of SHA256(SHA256(payload)) and appends it.
    /// </summary>
    /// <param name="payload">The data to encode, including any version prefix.</param>
    /// <returns>The Base58Check-encoded string.</returns>
    public static string Encode(ReadOnlySpan<byte> payload)
    {
        Span<byte> hash = stackalloc byte[32];
        BitcoinHash.Hash256(payload, hash);

        // Build payload + 4-byte checksum; use heap for large payloads to avoid stack overflow.
        int totalLen = payload.Length + 4;
        Span<byte> data = totalLen <= 256 ? stackalloc byte[totalLen] : new byte[totalLen];
        payload.CopyTo(data);
        hash.Slice(0, 4).CopyTo(data.Slice(payload.Length));

        return Base58.Encode(data);
    }

    /// <summary>
    /// Encode with an explicit version byte prepended to the payload.
    /// </summary>
    /// <param name="version">The version byte (e.g. 0x00 for mainnet P2PKH, 0x05 for mainnet P2SH).</param>
    /// <param name="payload">The payload bytes (without version byte).</param>
    /// <returns>The Base58Check-encoded string.</returns>
    public static string EncodeWithVersion(byte version, ReadOnlySpan<byte> payload)
    {
        int totalLen = 1 + payload.Length;
        Span<byte> data = totalLen <= 256 ? stackalloc byte[totalLen] : new byte[totalLen];
        data[0] = version;
        payload.CopyTo(data.Slice(1));
        return Encode(data);
    }

    /// <summary>
    /// Decode a Base58Check string and verify the checksum.
    /// Returns the full payload including the version byte.
    /// </summary>
    /// <param name="encoded">The Base58Check-encoded string.</param>
    /// <returns>The decoded payload (including version byte).</returns>
    /// <exception cref="FormatException">Thrown when the encoding is invalid or the checksum does not match.</exception>
    public static byte[] Decode(ReadOnlySpan<char> encoded)
    {
        if (!TryDecode(encoded, out byte[]? result))
            throw new FormatException("Invalid Base58Check encoding.");
        return result!;
    }

    /// <summary>
    /// Try to decode a Base58Check string and verify the checksum.
    /// </summary>
    /// <param name="encoded">The Base58Check-encoded string.</param>
    /// <param name="result">
    /// When this method returns <c>true</c>, contains the decoded payload (including version byte).
    /// </param>
    /// <returns><c>true</c> if decoding and checksum verification succeeded; otherwise <c>false</c>.</returns>
    public static bool TryDecode(ReadOnlySpan<char> encoded, out byte[]? result)
    {
        result = null;

        byte[] decoded;
        try
        {
            decoded = Base58.Decode(encoded);
        }
        catch (FormatException)
        {
            return false;
        }

        // Minimum: 1 byte payload + 4 bytes checksum
        if (decoded.Length < 5) return false;

        var payload = decoded.AsSpan(0, decoded.Length - 4);
        var checksum = decoded.AsSpan(decoded.Length - 4);

        Span<byte> hash = stackalloc byte[32];
        BitcoinHash.Hash256(payload, hash);

        if (!hash.Slice(0, 4).SequenceEqual(checksum))
            return false;

        result = payload.ToArray();
        return true;
    }
}
