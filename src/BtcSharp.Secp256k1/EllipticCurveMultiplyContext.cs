// Copyright (c) BtcSharp contributors
// Ported from libsecp256k1 (MIT/Apache-2.0) via NBitcoin.Secp256k1
// Implements constant-time point multiplication using wNAF (ecmult_const)

using System.Diagnostics;
using BtcSharp.Secp256k1.Internal;

namespace BtcSharp.Secp256k1;

/// <summary>
/// Context for multiplying an arbitrary elliptic curve point by a scalar.
/// Uses a signed-digit fixed-window algorithm derived from libsecp256k1's
/// <c>secp256k1_ecmult_const</c>, which provides constant-time behaviour
/// suitable for secret-key operations.
/// <para>
/// The algorithm works as follows:
/// <list type="number">
///   <item>Convert the scalar to a constant-time wNAF representation using
///         <see cref="Wnaf.Const"/>, where every digit is guaranteed to be odd.</item>
///   <item>Build a precomputed table of odd multiples: [1]P, [3]P, [5]P, ..., [(2*T-1)]P
///         where T is the table size.</item>
///   <item>Process the wNAF digits from the most significant group to the least significant,
///         performing doublings per group and one table lookup with conditional negation
///         per group.</item>
/// </list>
/// </para>
/// </summary>
public static class EllipticCurveMultiplyContext
{
    /// <summary>
    /// The window parameter, called WINDOW_A in libsecp256k1.
    /// The table contains <c>2^(W-2)</c> entries, and the effective wNAF window
    /// for bit extraction is <c>W-1</c> bits.
    /// </summary>
    private const int WindowA = 5;

    /// <summary>
    /// The effective window size for wNAF digit extraction: <c>WindowA - 1</c> bits.
    /// Each digit is extracted as this many bits, producing values in the range
    /// [-(2^(WindowA-1)-1), 2^(WindowA-1)-1] = [-15, 15] for WindowA=5.
    /// </summary>
    private const int WnafWindow = WindowA - 1; // 4

    /// <summary>
    /// Number of entries in the precomputed table of odd multiples.
    /// <c>TableSize = 2^(WindowA-2)</c>. The table stores [1]P, [3]P, [5]P, ..., [(2*TableSize-1)]P.
    /// For WindowA=5, this is 8 entries covering odd multiples 1, 3, 5, 7, 9, 11, 13, 15.
    /// </summary>
    private const int TableSize = 1 << (WindowA - 2); // 8

    /// <summary>
    /// The total number of bits in a scalar.
    /// </summary>
    private const int ScalarBits = 256;

    /// <summary>
    /// The number of wNAF digits produced by <see cref="Wnaf.Const"/> for a 256-bit scalar
    /// with window width <see cref="WnafWindow"/>.
    /// </summary>
    private static readonly int NumGroups = Wnaf.SizeBits(ScalarBits, WnafWindow); // 256/4 = 64

    /// <summary>
    /// Multiply a group element by a scalar: result = scalar * point.
    /// <para>
    /// This method uses a fixed-window signed-digit (wNAF-like) algorithm that
    /// processes the scalar in groups from most significant to least significant.
    /// The precomputed table contains only odd multiples of the point; the wNAF
    /// decomposition guarantees that every digit is odd, so every table lookup
    /// produces a valid point (never the identity).
    /// </para>
    /// </summary>
    /// <param name="point">The elliptic curve point to multiply.</param>
    /// <param name="scalar">The scalar to multiply by.</param>
    /// <returns>The product <paramref name="scalar"/> * <paramref name="point"/> in Jacobian coordinates.</returns>
    public static GroupElementJacobian Multiply(in GroupElement point, in Scalar scalar)
    {
        int numWnafDigits = Wnaf.SizeBits(ScalarBits, WnafWindow);

        // Step 1: Convert the scalar to a constant-time wNAF representation.
        // The Wnaf.Const method returns a skew value indicating whether the
        // scalar was adjusted: if skew != 0, we need to subtract the point
        // at the end.
        Span<int> wnaf = stackalloc int[numWnafDigits + 1];
        int skew = Wnaf.Const(wnaf, in scalar, WnafWindow, ScalarBits);

        // Step 2: Build precomputed table of odd multiples in affine form.
        //
        // table[i] = (2*i + 1) * P for i = 0, 1, ..., TableSize-1
        // That is: [1]P, [3]P, [5]P, [7]P, [9]P, [11]P, [13]P, [15]P
        var tableJac = new GroupElementJacobian[TableSize];
        tableJac[0] = point.ToJacobian();

        GroupElementJacobian doublePJac = tableJac[0].DoubleVariable();
        GroupElement doublePAffine = doublePJac.ToAffine();

        for (int i = 1; i < TableSize; i++)
        {
            tableJac[i] = tableJac[i - 1].AddVariable(in doublePAffine, out _);
        }

        // Convert the table to affine coordinates for faster mixed addition
        var affineTable = new GroupElement[TableSize];
        for (int i = 0; i < TableSize; i++)
        {
            affineTable[i] = tableJac[i].ToAffine();
        }

        // Step 3: Process the wNAF from the most significant group to the least significant.
        //
        // Each digit d in wnaf[] is an odd number in [-(2*TableSize-1), 2*TableSize-1].
        // The table index is (|d| - 1) / 2, and we negate the point if d < 0.

        // Initialize with the most significant group
        int firstDigit = wnaf[numWnafDigits - 1];
        GroupElementJacobian result = LookupAndConvert(affineTable, firstDigit);

        // Process remaining groups from most significant to least significant
        for (int i = numWnafDigits - 2; i >= 0; i--)
        {
            // Double WnafWindow times to shift the accumulator left by one window width
            for (int j = 0; j < WnafWindow; j++)
            {
                result = result.DoubleVariable();
            }

            // Look up the table entry for this digit and add it
            int digit = wnaf[i];
            GroupElement tableEntry = LookupPoint(affineTable, digit);
            result = result.AddVariable(in tableEntry, out _);
        }

        // Step 4: Account for the skew.
        // If skew != 0, the Wnaf.Const algorithm added 1 to the (possibly negated)
        // scalar. We need to subtract the point to compensate.
        if (skew != 0)
        {
            GroupElement negPoint = point.Negate();
            result = result.AddVariable(in negPoint, out _);
        }

        return result;
    }

    /// <summary>
    /// Looks up a point from the precomputed table based on a signed odd digit,
    /// and returns it as a Jacobian point. Used for the first (most significant) group.
    /// </summary>
    /// <param name="table">The precomputed affine table of odd multiples.</param>
    /// <param name="digit">The signed odd digit. Must be nonzero and odd.</param>
    /// <returns>The corresponding point in Jacobian coordinates.</returns>
    private static GroupElementJacobian LookupAndConvert(GroupElement[] table, int digit)
    {
        GroupElement p = LookupPoint(table, digit);
        return p.ToJacobian();
    }

    /// <summary>
    /// Looks up a point from the precomputed table based on a signed odd digit.
    /// If the digit is negative, the point is negated.
    /// </summary>
    /// <param name="table">The precomputed affine table of odd multiples.</param>
    /// <param name="digit">The signed odd digit. Must be nonzero and odd.</param>
    /// <returns>The corresponding affine point, negated if <paramref name="digit"/> is negative.</returns>
    private static GroupElement LookupPoint(GroupElement[] table, int digit)
    {
        int abs = digit < 0 ? -digit : digit;
        int index = (abs - 1) >> 1; // [1]->0, [3]->1, [5]->2, ..., [15]->7
        Debug.Assert(index >= 0 && index < TableSize);

        GroupElement p = table[index];
        if (digit < 0)
        {
            p = p.Negate();
        }
        return p;
    }
}
