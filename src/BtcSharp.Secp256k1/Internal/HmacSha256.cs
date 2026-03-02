using System;

namespace BtcSharp.Secp256k1.Internal;

/// <summary>
/// HMAC-SHA256 implementation for internal secp256k1 use (RFC6979 nonce generation).
/// </summary>
internal struct HmacSha256
{
    private Sha256 _inner;
    private Sha256 _outer;

    public static HmacSha256 Create(ReadOnlySpan<byte> key)
    {
        var hmac = new HmacSha256();

        Span<byte> paddedKey = stackalloc byte[64];
        paddedKey.Clear();

        if (key.Length > 64)
        {
            // If key is longer than block size, hash it first
            Span<byte> hashedKey = stackalloc byte[32];
            Sha256.Hash(key, hashedKey);
            hashedKey.CopyTo(paddedKey);
        }
        else
        {
            key.CopyTo(paddedKey);
        }

        // Compute key ^ ipad and key ^ opad
        Span<byte> innerKey = stackalloc byte[64];
        Span<byte> outerKey = stackalloc byte[64];

        for (int i = 0; i < 64; i++)
        {
            innerKey[i] = (byte)(paddedKey[i] ^ 0x36);
            outerKey[i] = (byte)(paddedKey[i] ^ 0x5c);
        }

        // Initialize inner and outer SHA-256 contexts
        hmac._inner = Sha256.Create();
        hmac._inner.Write(innerKey);

        hmac._outer = Sha256.Create();
        hmac._outer.Write(outerKey);

        return hmac;
    }

    public void Write(ReadOnlySpan<byte> data)
    {
        _inner.Write(data);
    }

    public void Finalize(Span<byte> output)
    {
        // Hash inner: innerHash = SHA256(key^ipad || data)
        Span<byte> innerHash = stackalloc byte[32];
        _inner.Finalize(innerHash);

        // Hash outer: HMAC = SHA256(key^opad || innerHash)
        _outer.Write(innerHash);
        _outer.Finalize(output);
    }
}
