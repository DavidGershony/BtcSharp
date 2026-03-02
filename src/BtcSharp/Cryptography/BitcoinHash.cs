using System.Security.Cryptography;

namespace BtcSharp.Cryptography;

/// <summary>
/// Static helper methods for Bitcoin-specific hash operations.
/// </summary>
/// <remarks>
/// Bitcoin uses several non-standard hash constructions:
/// <list type="bullet">
///   <item><description>Hash256 = SHA256(SHA256(data)) for transaction/block hashing</description></item>
///   <item><description>Hash160 = RIPEMD160(SHA256(data)) for address generation</description></item>
///   <item><description>Tagged hashes (BIP-340) for Schnorr signatures and Taproot</description></item>
///   <item><description>HMAC-SHA512 for BIP-32 key derivation</description></item>
/// </list>
/// </remarks>
public static class BitcoinHash
{
    /// <summary>
    /// Computes the SHA-256 hash: SHA256(data).
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <returns>A 32-byte array containing the SHA-256 hash.</returns>
    public static byte[] Sha256(ReadOnlySpan<byte> data)
    {
        var result = new byte[32];
        Sha256(data, result);
        return result;
    }

    /// <summary>
    /// Computes the SHA-256 hash into the destination span.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <param name="output">Destination span; must be at least 32 bytes.</param>
    public static void Sha256(ReadOnlySpan<byte> data, Span<byte> output)
    {
        SHA256.HashData(data, output);
    }

    /// <summary>
    /// Computes double SHA-256: SHA256(SHA256(data)).
    /// Used for Bitcoin transaction hashing, block hashing, and merkle trees.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <returns>A <see cref="UInt256"/> containing the double SHA-256 hash.</returns>
    public static UInt256 Hash256(ReadOnlySpan<byte> data)
    {
        Span<byte> result = stackalloc byte[32];
        Hash256(data, result);
        return new UInt256(result);
    }

    /// <summary>
    /// Computes double SHA-256 into the destination span.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <param name="output">Destination span; must be at least 32 bytes.</param>
    public static void Hash256(ReadOnlySpan<byte> data, Span<byte> output)
    {
        Span<byte> tmp = stackalloc byte[32];
        SHA256.HashData(data, tmp);
        SHA256.HashData(tmp, output);
    }

    /// <summary>
    /// Computes Hash160: RIPEMD160(SHA256(data)).
    /// Used for Bitcoin address generation from public keys.
    /// </summary>
    /// <param name="data">The input data to hash (typically a public key).</param>
    /// <returns>A <see cref="UInt160"/> containing the Hash160 result.</returns>
    public static UInt160 Hash160(ReadOnlySpan<byte> data)
    {
        Span<byte> result = stackalloc byte[20];
        Hash160(data, result);
        return new UInt160(result);
    }

    /// <summary>
    /// Computes Hash160 into the destination span.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <param name="output">Destination span; must be at least 20 bytes.</param>
    public static void Hash160(ReadOnlySpan<byte> data, Span<byte> output)
    {
        Span<byte> sha = stackalloc byte[32];
        SHA256.HashData(data, sha);
        Ripemd160.Hash(sha, output);
    }

    /// <summary>
    /// Computes a BIP-340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || data).
    /// Used for domain separation in Schnorr signatures, Taproot, and other BIP-340/341 constructions.
    /// </summary>
    /// <param name="tag">The tag string (e.g. "BIP0340/challenge", "TapLeaf", "TapBranch").</param>
    /// <param name="data">The data to hash.</param>
    /// <returns>A <see cref="UInt256"/> containing the tagged hash.</returns>
    public static UInt256 TaggedHash(string tag, ReadOnlySpan<byte> data)
    {
        Span<byte> result = stackalloc byte[32];
        TaggedHash(tag, data, result);
        return new UInt256(result);
    }

    /// <summary>
    /// Computes a BIP-340 tagged hash into the destination span.
    /// </summary>
    /// <param name="tag">The tag string.</param>
    /// <param name="data">The data to hash.</param>
    /// <param name="output">Destination span; must be at least 32 bytes.</param>
    public static void TaggedHash(string tag, ReadOnlySpan<byte> data, Span<byte> output)
    {
        // Compute SHA256(tag)
        Span<byte> tagBytes = stackalloc byte[System.Text.Encoding.UTF8.GetByteCount(tag)];
        System.Text.Encoding.UTF8.GetBytes(tag, tagBytes);

        Span<byte> tagHash = stackalloc byte[32];
        SHA256.HashData(tagBytes, tagHash);

        // Build: tagHash || tagHash || data
        int totalLen = 32 + 32 + data.Length;
        Span<byte> buffer = totalLen <= 256 ? stackalloc byte[totalLen] : new byte[totalLen];
        tagHash.CopyTo(buffer);
        tagHash.CopyTo(buffer.Slice(32));
        data.CopyTo(buffer.Slice(64));

        SHA256.HashData(buffer, output);
    }

    /// <summary>
    /// Computes HMAC-SHA512. Used for BIP-32 hierarchical deterministic key derivation.
    /// </summary>
    /// <param name="key">The HMAC key.</param>
    /// <param name="data">The data to authenticate.</param>
    /// <returns>A 64-byte array containing the HMAC-SHA512 result.</returns>
    public static byte[] HmacSha512(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        var result = new byte[64];
        HmacSha512(key, data, result);
        return result;
    }

    /// <summary>
    /// Computes HMAC-SHA512 into the destination span.
    /// </summary>
    /// <param name="key">The HMAC key.</param>
    /// <param name="data">The data to authenticate.</param>
    /// <param name="output">Destination span; must be at least 64 bytes.</param>
    public static void HmacSha512(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data, Span<byte> output)
    {
        HMACSHA512.HashData(key, data, output);
    }
}
