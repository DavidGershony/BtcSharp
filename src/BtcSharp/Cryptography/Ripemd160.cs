using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace BtcSharp.Cryptography;

/// <summary>
/// Pure managed C# implementation of the RIPEMD-160 hash algorithm.
/// Produces a 20-byte (160-bit) hash digest.
/// </summary>
/// <remarks>
/// RIPEMD-160 is used in Bitcoin for address generation (Hash160 = RIPEMD160(SHA256(pubkey))).
/// Modern .NET does not include a built-in RIPEMD-160 implementation, so this provides one.
/// Reference: https://homes.esat.kuleuven.be/~bosMDlae/ripemd160.html
/// </remarks>
public static class Ripemd160
{
    /// <summary>Hash size in bytes (160 bits).</summary>
    public const int HashSize = 20;

    // Message word selection for the left line (80 steps).
    private static readonly int[] RL =
    [
        // Round 1
         0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15,
        // Round 2
         7,  4, 13,  1, 10,  6, 15,  3, 12,  0,  9,  5,  2, 14, 11,  8,
        // Round 3
         3, 10, 14,  4,  9, 15,  8,  1,  2,  7,  0,  6, 13, 11,  5, 12,
        // Round 4
         1,  9, 11, 10,  0,  8, 12,  4, 13,  3,  7, 15, 14,  5,  6,  2,
        // Round 5
         4,  0,  5,  9,  7, 12,  2, 10, 14,  1,  3,  8, 11,  6, 15, 13
    ];

    // Message word selection for the right line (80 steps).
    private static readonly int[] RR =
    [
        // Round 1
         5, 14,  7,  0,  9,  2, 11,  4, 13,  6, 15,  8,  1, 10,  3, 12,
        // Round 2
         6, 11,  3,  7,  0, 13,  5, 10, 14, 15,  8, 12,  4,  9,  1,  2,
        // Round 3
        15,  5,  1,  3,  7, 14,  6,  9, 11,  8, 12,  2, 10,  0,  4, 13,
        // Round 4
         8,  6,  4,  1,  3, 11, 15,  0,  5, 12,  2, 13,  9,  7, 10, 14,
        // Round 5
        12, 15, 10,  4,  1,  5,  8,  7,  6,  2, 13, 14,  0,  3,  9, 11
    ];

    // Rotation amounts for the left line (80 steps).
    private static readonly int[] SL =
    [
        // Round 1
        11, 14, 15, 12,  5,  8,  7,  9, 11, 13, 14, 15,  6,  7,  9,  8,
        // Round 2
         7,  6,  8, 13, 11,  9,  7, 15,  7, 12, 15,  9, 11,  7, 13, 12,
        // Round 3
        11, 13,  6,  7, 14,  9, 13, 15, 14,  8, 13,  6,  5, 12,  7,  5,
        // Round 4
        11, 12, 14, 15, 14, 15,  9,  8,  9, 14,  5,  6,  8,  6,  5, 12,
        // Round 5
         9, 15,  5, 11,  6,  8, 13, 12,  5, 12, 13, 14, 11,  8,  5,  6
    ];

    // Rotation amounts for the right line (80 steps).
    private static readonly int[] SR =
    [
        // Round 1
         8,  9,  9, 11, 13, 15, 15,  5,  7,  7,  8, 11, 14, 14, 12,  6,
        // Round 2
         9, 13, 15,  7, 12,  8,  9, 11,  7,  7, 12,  7,  6, 15, 13, 11,
        // Round 3
         9,  7, 15, 11,  8,  6,  6, 14, 12, 13,  5, 14, 13, 13,  7,  5,
        // Round 4
        15,  5,  8, 11, 14, 14,  6, 14,  6,  9, 12,  9, 12,  5, 15,  8,
        // Round 5
         8,  5, 12,  9, 12,  5, 14,  6,  8, 13,  6,  5, 15, 13, 11, 11
    ];

    /// <summary>
    /// Computes the RIPEMD-160 hash of the input data.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <returns>A 20-byte array containing the hash.</returns>
    public static byte[] Hash(ReadOnlySpan<byte> data)
    {
        var result = new byte[HashSize];
        Hash(data, result);
        return result;
    }

    /// <summary>
    /// Computes the RIPEMD-160 hash of the input data into the destination span.
    /// </summary>
    /// <param name="data">The input data to hash.</param>
    /// <param name="output">Destination span; must be at least 20 bytes.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="output"/> is shorter than 20 bytes.</exception>
    public static void Hash(ReadOnlySpan<byte> data, Span<byte> output)
    {
        if (output.Length < HashSize)
            throw new ArgumentException($"Output must be at least {HashSize} bytes.", nameof(output));

        // Initial hash values (IV)
        uint h0 = 0x67452301;
        uint h1 = 0xEFCDAB89;
        uint h2 = 0x98BADCFE;
        uint h3 = 0x10325476;
        uint h4 = 0xC3D2E1F0;

        // Process complete 64-byte blocks
        int offset = 0;
        int remaining = data.Length;

        Span<uint> x = stackalloc uint[16];

        while (remaining >= 64)
        {
            for (int i = 0; i < 16; i++)
                x[i] = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset + i * 4));

            Compress(ref h0, ref h1, ref h2, ref h3, ref h4, x);
            offset += 64;
            remaining -= 64;
        }

        // Padding: append bit '1', then zeros, then 64-bit length in bits (little-endian).
        // The padded message must be a multiple of 64 bytes.
        // If remaining < 56, one padding block suffices; otherwise we need two.
        Span<byte> lastBlock = stackalloc byte[128];
        lastBlock.Clear();
        data.Slice(offset, remaining).CopyTo(lastBlock);
        lastBlock[remaining] = 0x80;

        int padLen = (remaining < 56) ? 64 : 128;
        ulong bitLen = (ulong)data.Length * 8;
        BinaryPrimitives.WriteUInt64LittleEndian(lastBlock.Slice(padLen - 8), bitLen);

        for (int blockStart = 0; blockStart < padLen; blockStart += 64)
        {
            for (int i = 0; i < 16; i++)
                x[i] = BinaryPrimitives.ReadUInt32LittleEndian(lastBlock.Slice(blockStart + i * 4));

            Compress(ref h0, ref h1, ref h2, ref h3, ref h4, x);
        }

        // Write final hash (little-endian)
        BinaryPrimitives.WriteUInt32LittleEndian(output, h0);
        BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(4), h1);
        BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(8), h2);
        BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(12), h3);
        BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(16), h4);
    }

    /// <summary>
    /// RIPEMD-160 compression function. Processes one 512-bit (16-word) block.
    /// </summary>
    /// <remarks>
    /// Each step computes:
    ///   T = rotl(a + f(b,c,d) + X[r[i]] + K, s[i]) + e
    /// Then the state rotates: (a,b,c,d,e) = (e, T, b, rotl(c,10), d)
    ///
    /// Left line uses round functions F,G,H,I,J with constants KL[0..4].
    /// Right line uses round functions J,I,H,G,F with constants KR[0..4].
    /// After all 80 steps on each line, the final addition combines both lines.
    /// </remarks>
    private static void Compress(ref uint h0, ref uint h1, ref uint h2, ref uint h3, ref uint h4, ReadOnlySpan<uint> x)
    {
        // Left-line state
        uint al = h0, bl = h1, cl = h2, dl = h3, el = h4;
        // Right-line state
        uint ar = h0, br = h1, cr = h2, dr = h3, er = h4;

        uint t;

        for (int i = 0; i < 80; i++)
        {
            // --- Left line ---
            uint fl;
            uint kl;
            if (i < 16)
            {
                fl = al + F(bl, cl, dl);
                kl = 0x00000000;
            }
            else if (i < 32)
            {
                fl = al + G(bl, cl, dl);
                kl = 0x5A827999;
            }
            else if (i < 48)
            {
                fl = al + H(bl, cl, dl);
                kl = 0x6ED9EBA1;
            }
            else if (i < 64)
            {
                fl = al + I(bl, cl, dl);
                kl = 0x8F1BBCDC;
            }
            else
            {
                fl = al + J(bl, cl, dl);
                kl = 0xA953FD4E;
            }

            t = Rotl(fl + x[RL[i]] + kl, SL[i]) + el;
            al = el;
            el = dl;
            dl = Rotl(cl, 10);
            cl = bl;
            bl = t;

            // --- Right line ---
            uint fr;
            uint kr;
            if (i < 16)
            {
                fr = ar + J(br, cr, dr);
                kr = 0x50A28BE6;
            }
            else if (i < 32)
            {
                fr = ar + I(br, cr, dr);
                kr = 0x5C4DD124;
            }
            else if (i < 48)
            {
                fr = ar + H(br, cr, dr);
                kr = 0x6D703EF3;
            }
            else if (i < 64)
            {
                fr = ar + G(br, cr, dr);
                kr = 0x7A6D76E9;
            }
            else
            {
                fr = ar + F(br, cr, dr);
                kr = 0x00000000;
            }

            t = Rotl(fr + x[RR[i]] + kr, SR[i]) + er;
            ar = er;
            er = dr;
            dr = Rotl(cr, 10);
            cr = br;
            br = t;
        }

        // Final addition: combine both lines with the chain values
        t = h1 + cl + dr;
        h1 = h2 + dl + er;
        h2 = h3 + el + ar;
        h3 = h4 + al + br;
        h4 = h0 + bl + cr;
        h0 = t;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint Rotl(uint x, int n) => (x << n) | (x >> (32 - n));

    /// <summary>F(x,y,z) = x XOR y XOR z</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint F(uint x, uint y, uint z) => x ^ y ^ z;

    /// <summary>G(x,y,z) = (x AND y) OR (NOT x AND z)</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint G(uint x, uint y, uint z) => (x & y) | (~x & z);

    /// <summary>H(x,y,z) = (x OR NOT y) XOR z</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint H(uint x, uint y, uint z) => (x | ~y) ^ z;

    /// <summary>I(x,y,z) = (x AND z) OR (y AND NOT z)</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint I(uint x, uint y, uint z) => (x & z) | (y & ~z);

    /// <summary>J(x,y,z) = x XOR (y OR NOT z)</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint J(uint x, uint y, uint z) => x ^ (y | ~z);
}
