// Copyright (c) BtcSharp contributors
// Ported from libsecp256k1 (MIT/Apache-2.0) via NBitcoin.Secp256k1

using System;

namespace BtcSharp.Secp256k1.Signature;

/// <summary>
/// RFC 6979 deterministic nonce generation for ECDSA signatures.
/// Generates a deterministic k value from the private key and message hash,
/// ensuring that the same inputs always produce the same nonce without
/// requiring a cryptographically secure random number generator.
/// </summary>
/// <remarks>
/// <para>
/// This implementation follows RFC 6979 Section 3.2 using HMAC-SHA256 as the
/// underlying PRF. The algorithm is:
/// </para>
/// <list type="number">
///   <item>Set V = 0x01 repeated 32 times.</item>
///   <item>Set K = 0x00 repeated 32 times.</item>
///   <item>K = HMAC_K(V || 0x00 || private_key || message_hash || [extra_data] || [algo]).</item>
///   <item>V = HMAC_K(V).</item>
///   <item>K = HMAC_K(V || 0x01 || private_key || message_hash || [extra_data] || [algo]).</item>
///   <item>V = HMAC_K(V).</item>
///   <item>Loop: generate candidates V = HMAC_K(V). If the counter-th candidate is reached,
///         output it. Otherwise, re-key: K = HMAC_K(V || 0x00), V = HMAC_K(V) and try again.</item>
/// </list>
/// </remarks>
internal static class Rfc6979NonceFunction
{
    /// <summary>
    /// Generate a deterministic nonce per RFC 6979.
    /// </summary>
    /// <param name="messageHash">32-byte message hash.</param>
    /// <param name="privateKey">32-byte private key.</param>
    /// <param name="algo">Optional algorithm identifier (e.g., UTF-8 bytes of "ECDSA+SHA256"), or empty.</param>
    /// <param name="data">Optional additional entropy data, or empty.</param>
    /// <param name="counter">Retry counter (0 for first attempt). When previous nonce candidates
    /// produced invalid k values, increment this to skip to the next candidate.</param>
    /// <param name="nonce">Output: 32-byte deterministic nonce value.</param>
    /// <returns>True if a nonce was successfully generated; false otherwise.</returns>
    public static bool TryGenerateNonce(
        ReadOnlySpan<byte> messageHash,
        ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> algo,
        ReadOnlySpan<byte> data,
        int counter,
        Span<byte> nonce)
    {
        if (messageHash.Length != 32 || privateKey.Length != 32 || nonce.Length < 32 || counter < 0)
            return false;

        // RFC 6979 Section 3.2

        // Step a-b: V = 0x01 * 32, K = 0x00 * 32
        Span<byte> v = stackalloc byte[32];
        Span<byte> k = stackalloc byte[32];

        v.Fill(0x01);
        k.Fill(0x00);

        // Step d: K = HMAC_K(V || 0x00 || x || hash || extra || algo)
        var hmac = Internal.HmacSha256.Create(k);
        hmac.Write(v);
        hmac.Write(stackalloc byte[1] { 0x00 });
        hmac.Write(privateKey);
        hmac.Write(messageHash);
        if (!data.IsEmpty)
            hmac.Write(data);
        if (!algo.IsEmpty)
            hmac.Write(algo);
        hmac.Finalize(k);

        // Step e: V = HMAC_K(V)
        hmac = Internal.HmacSha256.Create(k);
        hmac.Write(v);
        hmac.Finalize(v);

        // Step f: K = HMAC_K(V || 0x01 || x || hash || extra || algo)
        hmac = Internal.HmacSha256.Create(k);
        hmac.Write(v);
        hmac.Write(stackalloc byte[1] { 0x01 });
        hmac.Write(privateKey);
        hmac.Write(messageHash);
        if (!data.IsEmpty)
            hmac.Write(data);
        if (!algo.IsEmpty)
            hmac.Write(algo);
        hmac.Finalize(k);

        // Step g: V = HMAC_K(V)
        hmac = Internal.HmacSha256.Create(k);
        hmac.Write(v);
        hmac.Finalize(v);

        // Step h: Generate candidate nonces
        for (int attempt = 0; attempt <= counter; attempt++)
        {
            // V = HMAC_K(V) to produce the next candidate
            hmac = Internal.HmacSha256.Create(k);
            hmac.Write(v);
            hmac.Finalize(v);

            if (attempt == counter)
            {
                // This is the candidate we want
                v.CopyTo(nonce);
                return true;
            }

            // Not the candidate we want yet; re-key per RFC 6979 step h.3:
            // K = HMAC_K(V || 0x00)
            hmac = Internal.HmacSha256.Create(k);
            hmac.Write(v);
            hmac.Write(stackalloc byte[1] { 0x00 });
            hmac.Finalize(k);

            // V = HMAC_K(V)
            hmac = Internal.HmacSha256.Create(k);
            hmac.Write(v);
            hmac.Finalize(v);
        }

        return false;
    }
}
