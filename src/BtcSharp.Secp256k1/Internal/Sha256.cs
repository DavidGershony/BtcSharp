using System;

namespace BtcSharp.Secp256k1.Internal;

/// <summary>
/// Minimal SHA-256 implementation for internal secp256k1 use.
/// For general-purpose hashing, use System.Security.Cryptography.SHA256.
/// </summary>
internal struct Sha256
{
    private uint _s0, _s1, _s2, _s3, _s4, _s5, _s6, _s7; // state
    private readonly byte[] _buf; // 64-byte block buffer
    private int _bufLen;
    private ulong _totalLen;

    // SHA-256 initial hash values
    private const uint H0 = 0x6a09e667;
    private const uint H1 = 0xbb67ae85;
    private const uint H2 = 0x3c6ef372;
    private const uint H3 = 0xa54ff53a;
    private const uint H4 = 0x510e527f;
    private const uint H5 = 0x9b05688c;
    private const uint H6 = 0x1f83d9ab;
    private const uint H7 = 0x5be0cd19;

    // SHA-256 round constants
    private static readonly uint[] K =
    {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    };

    private Sha256(bool _)
    {
        _buf = new byte[64];
        _bufLen = 0;
        _totalLen = 0;
        _s0 = H0;
        _s1 = H1;
        _s2 = H2;
        _s3 = H3;
        _s4 = H4;
        _s5 = H5;
        _s6 = H6;
        _s7 = H7;
    }

    public static Sha256 Create()
    {
        return new Sha256(true);
    }

    /// <summary>Initialize with custom midstate (for tagged hashes).</summary>
    public static Sha256 Create(ReadOnlySpan<byte> midstate, ulong count)
    {
        var sha = new Sha256(true);

        if (midstate.Length >= 32)
        {
            sha._s0 = ReadBE32(midstate);
            sha._s1 = ReadBE32(midstate.Slice(4));
            sha._s2 = ReadBE32(midstate.Slice(8));
            sha._s3 = ReadBE32(midstate.Slice(12));
            sha._s4 = ReadBE32(midstate.Slice(16));
            sha._s5 = ReadBE32(midstate.Slice(20));
            sha._s6 = ReadBE32(midstate.Slice(24));
            sha._s7 = ReadBE32(midstate.Slice(28));
        }

        sha._totalLen = count;
        return sha;
    }

    public void Write(ReadOnlySpan<byte> data)
    {
        _totalLen += (ulong)data.Length;
        int offset = 0;

        // If there is buffered data, try to fill the buffer to 64 bytes
        if (_bufLen > 0)
        {
            int needed = 64 - _bufLen;
            int toCopy = Math.Min(needed, data.Length);
            data.Slice(0, toCopy).CopyTo(_buf.AsSpan(_bufLen));
            _bufLen += toCopy;
            offset += toCopy;

            if (_bufLen == 64)
            {
                Transform(_buf.AsSpan());
                _bufLen = 0;
            }
        }

        // Process full 64-byte blocks directly from input
        while (offset + 64 <= data.Length)
        {
            Transform(data.Slice(offset, 64));
            offset += 64;
        }

        // Buffer remaining bytes
        int remaining = data.Length - offset;
        if (remaining > 0)
        {
            data.Slice(offset, remaining).CopyTo(_buf.AsSpan(_bufLen));
            _bufLen += remaining;
        }
    }

    public void Finalize(Span<byte> hash)
    {
        // Append the 0x80 byte
        _buf[_bufLen++] = 0x80;

        // If we don't have room for the 8-byte length, pad and transform
        if (_bufLen > 56)
        {
            // Zero-fill the rest of this block
            _buf.AsSpan(_bufLen, 64 - _bufLen).Clear();
            Transform(_buf.AsSpan());
            _bufLen = 0;
        }

        // Zero-fill up to byte 56
        _buf.AsSpan(_bufLen, 56 - _bufLen).Clear();

        // Append total length in bits as big-endian 64-bit integer
        ulong totalBits = _totalLen * 8;
        WriteBE32(_buf.AsSpan(56), (uint)(totalBits >> 32));
        WriteBE32(_buf.AsSpan(60), (uint)(totalBits));

        Transform(_buf.AsSpan());

        // Write the final hash value
        WriteBE32(hash, _s0);
        WriteBE32(hash.Slice(4), _s1);
        WriteBE32(hash.Slice(8), _s2);
        WriteBE32(hash.Slice(12), _s3);
        WriteBE32(hash.Slice(16), _s4);
        WriteBE32(hash.Slice(20), _s5);
        WriteBE32(hash.Slice(24), _s6);
        WriteBE32(hash.Slice(28), _s7);
    }

    private void Transform(ReadOnlySpan<byte> block)
    {
        // Prepare message schedule W[0..63]
        Span<uint> w = stackalloc uint[64];
        for (int i = 0; i < 16; i++)
        {
            w[i] = ReadBE32(block.Slice(i * 4));
        }

        for (int i = 16; i < 64; i++)
        {
            uint s0 = RotateRight(w[i - 15], 7) ^ RotateRight(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint s1 = RotateRight(w[i - 2], 17) ^ RotateRight(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        // Initialize working variables
        uint a = _s0;
        uint b = _s1;
        uint c = _s2;
        uint d = _s3;
        uint e = _s4;
        uint f = _s5;
        uint g = _s6;
        uint h = _s7;

        // Compression function main loop (64 rounds)
        for (int i = 0; i < 64; i++)
        {
            uint sigma1 = RotateRight(e, 6) ^ RotateRight(e, 11) ^ RotateRight(e, 25);
            uint ch = (e & f) ^ (~e & g);
            uint temp1 = h + sigma1 + ch + K[i] + w[i];
            uint sigma0 = RotateRight(a, 2) ^ RotateRight(a, 13) ^ RotateRight(a, 22);
            uint maj = (a & b) ^ (a & c) ^ (b & c);
            uint temp2 = sigma0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        // Add the compressed chunk to the current hash value
        _s0 += a;
        _s1 += b;
        _s2 += c;
        _s3 += d;
        _s4 += e;
        _s5 += f;
        _s6 += g;
        _s7 += h;
    }

    /// <summary>Convenience: hash data in one call.</summary>
    public static void Hash(ReadOnlySpan<byte> data, Span<byte> output)
    {
        var sha = Create();
        sha.Write(data);
        sha.Finalize(output);
    }

    /// <summary>
    /// Create a tagged hash context: SHA256(SHA256(tag) || SHA256(tag) || ...).
    /// The tag hash is computed and used as the initial midstate.
    /// </summary>
    public static Sha256 CreateTagged(ReadOnlySpan<byte> tag)
    {
        Span<byte> tagHash = stackalloc byte[32];
        Hash(tag, tagHash);
        var sha = Create();
        sha.Write(tagHash);
        sha.Write(tagHash);
        return sha;
    }

    private static uint RotateRight(uint value, int bits)
    {
        return (value >> bits) | (value << (32 - bits));
    }

    private static uint ReadBE32(ReadOnlySpan<byte> data)
    {
        return ((uint)data[0] << 24)
             | ((uint)data[1] << 16)
             | ((uint)data[2] << 8)
             | data[3];
    }

    private static void WriteBE32(Span<byte> data, uint value)
    {
        data[0] = (byte)(value >> 24);
        data[1] = (byte)(value >> 16);
        data[2] = (byte)(value >> 8);
        data[3] = (byte)value;
    }
}
