// Copyright (c) BtcSharp contributors
// Ported from libsecp256k1 (MIT/Apache-2.0) via NBitcoin.Secp256k1
// ecmult_const_impl.h: secp256k1_wnaf_const
// ecmult_impl.h: secp256k1_ecmult_wnaf, secp256k1_wnaf_fixed

using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace BtcSharp.Secp256k1.Internal;

/// <summary>
/// Windowed Non-Adjacent Form (wNAF) for efficient scalar multiplication.
/// Provides three conversion methods:
/// <list type="bullet">
///   <item><see cref="Const"/> - constant-time wNAF for secret scalar * arbitrary point (ecmult_const)</item>
///   <item><see cref="VarTime"/> - variable-time wNAF for public verification (Strauss)</item>
///   <item><see cref="Fixed"/> - fixed-window wNAF for generator multiplication (ecmult_gen)</item>
/// </list>
/// </summary>
internal static class Wnaf
{
    /// <summary>
    /// Maximum number of entries in a wNAF representation for 256-bit scalars.
    /// </summary>
    public const int Size256 = 256;

    /// <summary>
    /// Number of wNAF digits for a given bit size and window width.
    /// Equivalent to the C macro WNAF_SIZE_BITS(bits, w) = ((bits) + (w) - 1) / (w).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int SizeBits(int bits, int w) => (bits + w - 1) / w;

    /// <summary>
    /// Number of wNAF digits for a 256-bit scalar with the given window width.
    /// Equivalent to the C macro WNAF_SIZE(w) = WNAF_SIZE_BITS(256, w).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int Size(int w) => SizeBits(256, w);

    // ----------------------------------------------------------------
    // Const: constant-time wNAF for ecmult_const (secret scalar * arbitrary point)
    // ----------------------------------------------------------------

    /// <summary>
    /// Convert a scalar to a constant-time wNAF representation.
    /// Ported from libsecp256k1 secp256k1_wnaf_const (ecmult_const_impl.h).
    /// <para>
    /// The algorithm ensures the scalar is odd (by conditional negation and skew),
    /// then extracts windows of <paramref name="w"/> bits from LSB to MSB.
    /// Each digit is adjusted to be odd by borrowing from the next window.
    /// All digits are in the range [-(2^w - 1), 2^w - 1] and are always odd.
    /// </para>
    /// </summary>
    /// <param name="wnaf">
    /// Output span for wNAF digits. Must have at least
    /// <see cref="SizeBits"/>(<paramref name="size"/>, <paramref name="w"/>) + 1 elements.
    /// </param>
    /// <param name="scalar">The scalar to convert.</param>
    /// <param name="w">Window width in bits (must be &gt; 0).</param>
    /// <param name="size">Number of bits of the scalar to process (must be &gt; 0, typically 256 or 128).</param>
    /// <returns>The skew value (0 or 1) indicating whether the scalar was adjusted for evenness.</returns>
    public static int Const(Span<int> wnaf, in Scalar scalar, int w, int size)
    {
        Debug.Assert(w > 0);
        Debug.Assert(size > 0);

        // The algorithm from libsecp256k1:
        // 1. flip = is_high(s)
        // 2. skew = flip ^ is_even(s)
        // 3. s += skew (cadd_bit 0)
        // 4. if flip: s = -s
        // 5. global_sign = flip ? -1 : 1
        // 6. Extract windows using shr_int, adjusting each to be odd
        //
        // Since our Scalar is readonly and has no ShrInt, we use GetBitsVariable
        // to extract windows at tracked bit positions instead.

        Scalar s = scalar;

        int flip = s.IsHigh ? 1 : 0;
        int skew = flip ^ s.IsEven;

        // Conditionally add 1 (to make odd after potential negation)
        s = s.CAddBit(0, skew);

        // Conditionally negate: if flip, s = -s; global_sign tracks the sign
        int global_sign;
        if (flip != 0)
        {
            s = s.Negate();
            global_sign = -1;
        }
        else
        {
            global_sign = 1;
        }

        // Now s is odd and positive. Extract wNAF digits by processing
        // windows of w bits from LSB to MSB.
        //
        // u_last = extract w bits from current position
        // loop:
        //   u = extract next w bits
        //   even = (u & 1) == 0
        //   u += even          (borrow from next window to make u_last remain odd)
        //   u_last -= even << w (adjust u_last by subtracting 2^w)
        //   emit u_last * global_sign
        //   u_last = u

        int numWords = SizeBits(size, w);
        int pos = 0;

        // Extract the first window
        int bitsToExtract = Math.Min(w, size - pos);
        int u_last = s.GetBitsVariable(pos, bitsToExtract);
        pos += w;

        int word = 0;
        while (word < numWords - 1)
        {
            bitsToExtract = Math.Min(w, size - pos);
            int u;
            if (bitsToExtract > 0)
            {
                u = s.GetBitsVariable(pos, bitsToExtract);
            }
            else
            {
                u = 0;
            }
            pos += w;

            int even = ((u & 1) == 0) ? 1 : 0;

            Debug.Assert(u_last > 0);
            Debug.Assert((u_last & 1) == 1);

            u += even;
            u_last -= even * (1 << w);

            wnaf[word++] = u_last * global_sign;

            u_last = u;
        }

        wnaf[word] = u_last * global_sign;

        Debug.Assert(word == numWords - 1);

        return skew;
    }

    // ----------------------------------------------------------------
    // VarTime: variable-time wNAF for Strauss multi-multiplication (verification)
    // ----------------------------------------------------------------

    /// <summary>
    /// Convert a scalar to a variable-time wNAF representation.
    /// Ported from libsecp256k1 secp256k1_ecmult_wnaf (ecmult_impl.h).
    /// <para>
    /// This is used for verification (public data) where constant-time is not required.
    /// The output array has one entry per bit position; most entries are zero.
    /// Non-zero entries are odd values in the range [-(2^(w-1) - 1), 2^(w-1) - 1].
    /// </para>
    /// </summary>
    /// <param name="wnaf">
    /// Output span for wNAF digits. Must have at least <paramref name="len"/> elements.
    /// Each position either has 0 or a signed odd digit.
    /// </param>
    /// <param name="len">Length of the output (number of bit positions to consider, 0..256).</param>
    /// <param name="scalar">The scalar to convert.</param>
    /// <param name="w">Window width (must be 2..31).</param>
    /// <returns>The position of the highest set digit + 1 (the "bits" used), or 0 if scalar is zero.</returns>
    public static int VarTime(Span<int> wnaf, int len, in Scalar scalar, int w)
    {
        Debug.Assert(len >= 0 && len <= 256);
        Debug.Assert(w >= 2 && w <= 31);

        int last_set_bit = -1;
        int sign = 1;
        int carry = 0;

        // Clear output
        for (int i = 0; i < len; i++)
        {
            wnaf[i] = 0;
        }

        Scalar s = scalar;

        // If the scalar has the high bit set (i.e. IsHigh / IsNegative in the sense of
        // the original C code which checks bit 255), negate and track the sign.
        // The C code checks secp256k1_scalar_get_bits_limb32(&s, 255, 1).
        if (s.GetBits(255, 1) != 0)
        {
            s = s.Negate();
            sign = -1;
        }

        int bit = 0;
        while (bit < len)
        {
            // Skip zero bits
            if (s.GetBitsVariable(bit, 1) == carry)
            {
                bit++;
                continue;
            }

            // Found a bit that differs from carry
            int now = w;
            if (now > len - bit)
            {
                now = len - bit;
            }

            int word = s.GetBitsVariable(bit, now) + carry;

            carry = (word >> (w - 1)) & 1;
            word -= carry << w;

            wnaf[bit] = sign * word;
            last_set_bit = bit;

            bit += now;
        }

        return last_set_bit + 1;
    }

    // ----------------------------------------------------------------
    // Fixed: fixed-window wNAF for generator multiplication (ecmult_gen)
    // ----------------------------------------------------------------

    /// <summary>
    /// Convert a scalar to a fixed-window wNAF representation for generator multiplication.
    /// Ported from libsecp256k1 secp256k1_wnaf_fixed (ecmult_impl.h).
    /// <para>
    /// The scalar is split into ceil(256/w) windows of w bits each.
    /// Each window value is adjusted to be odd by borrowing from the previous window.
    /// A skew of 1 means the scalar was even and 1 was implicitly added;
    /// the caller must subtract the base point at the end.
    /// </para>
    /// </summary>
    /// <param name="wnaf">
    /// Output span for wNAF digits. Must have at least <see cref="Size"/>(<paramref name="w"/>) elements.
    /// </param>
    /// <param name="scalar">The scalar to convert.</param>
    /// <param name="w">Window width in bits.</param>
    /// <returns>The skew value (0 or 1) indicating if the scalar was adjusted for evenness.</returns>
    public static int Fixed(Span<int> wnaf, in Scalar scalar, int w)
    {
        int size = Size(w);
        int skew = 0;

        if (scalar.IsZero)
        {
            wnaf.Slice(0, size).Clear();
            return 0;
        }

        Scalar s = scalar;

        // If scalar is even, record skew (caller subtracts the base point at end)
        if (s.IsEven != 0)
        {
            skew = 1;
        }

        // Extract the first window, adding skew to make it odd if the scalar was even.
        // Compute last window bit width (relevant when w doesn't divide 256 evenly).
        int lastW = 256 - (size - 1) * w;

        wnaf[0] = s.GetBitsVariable(0, w) + skew;

        // Find the position of the first non-zero word from the top,
        // to allow skipping leading zeros.
        int maxPos = 0;
        for (int pos = size - 1; pos > 0; pos--)
        {
            int ww = (pos == size - 1) ? lastW : w;
            int val = s.GetBitsVariable(pos * w, ww);
            if (val != 0)
            {
                maxPos = pos;
                break;
            }
            wnaf[pos] = 0;
        }

        // Process from position 1 up to maxPos.
        // When a digit is even, borrow from the previous digit:
        //   wnaf[pos-1] -= (1 << w)
        //   wnaf[pos] = val + 1
        // This makes wnaf[pos] odd (and potentially makes wnaf[pos-1] negative).
        for (int pos = 1; pos <= maxPos; pos++)
        {
            int ww = (pos == size - 1) ? lastW : w;
            int val = s.GetBitsVariable(pos * w, ww);

            if ((val & 1) == 0)
            {
                wnaf[pos - 1] -= (1 << w);
                wnaf[pos] = val + 1;
            }
            else
            {
                wnaf[pos] = val;
            }

            // Optimization: if wnaf[pos-1] == 1 and wnaf[pos-2] < 0, or
            // wnaf[pos-1] == -1 and wnaf[pos-2] > 0, absorb wnaf[pos-1]
            // into wnaf[pos-2] and set wnaf[pos-1] = 0.
            if (pos >= 2
                && ((wnaf[pos - 1] == 1 && wnaf[pos - 2] < 0)
                 || (wnaf[pos - 1] == -1 && wnaf[pos - 2] > 0)))
            {
                if (wnaf[pos - 1] == 1)
                {
                    wnaf[pos - 2] += 1 << w;
                }
                else
                {
                    wnaf[pos - 2] -= 1 << w;
                }
                wnaf[pos - 1] = 0;
            }
        }

        return skew;
    }
}
