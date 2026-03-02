// Copyright (c) BtcSharp contributors
// Ported from libsecp256k1 (MIT/Apache-2.0) via NBitcoin.Secp256k1
// Implements generator point multiplication using precomputed tables (ecmult_gen)

using System.Diagnostics;
using BtcSharp.Secp256k1.Internal;

namespace BtcSharp.Secp256k1;

/// <summary>
/// Context for multiplying the secp256k1 generator point G by a scalar.
/// Uses a precomputed table of multiples of G for significantly faster multiplication
/// compared to arbitrary point multiplication via <see cref="EllipticCurveMultiplyContext"/>.
/// <para>
/// The algorithm splits the 256-bit scalar into fixed-width windows using
/// <see cref="Wnaf.Fixed"/> and uses a precomputed table where block <c>i</c> contains
/// odd multiples of <c>2^(w*i) * G</c>. Each window of the scalar directly indexes into
/// the corresponding block, and the results are summed. This avoids the repeated doublings
/// that are needed during evaluation in the arbitrary-point case.
/// </para>
/// <para>
/// The precomputed table is built once (lazily on first use) and reused for
/// all subsequent generator multiplications.
/// </para>
/// </summary>
public sealed class GeneratorMultiplyContext
{
    /// <summary>
    /// The window size for splitting the scalar.
    /// Each window covers this many bits. A window of 4 gives
    /// ceil(256/4) = 64 blocks with 2^(4-1) = 8 entries each,
    /// for a total of 512 precomputed points.
    /// </summary>
    private const int Window = 4;

    /// <summary>
    /// The number of odd multiples stored per block.
    /// For window size W, we store [1]B, [3]B, [5]B, ..., [(2^W - 1)]B,
    /// which is 2^(W-1) entries (8 for W=4).
    /// </summary>
    private const int TableEntries = 1 << (Window - 1); // 8

    /// <summary>
    /// The number of blocks in the precomputed table.
    /// This equals <see cref="Wnaf.Size"/>(<see cref="Window"/>), i.e., ceil(256/Window).
    /// </summary>
    private static readonly int NumBlocks = Wnaf.Size(Window); // ceil(256/4) = 64

    private static readonly Lazy<GeneratorMultiplyContext> s_instance = new(() => new GeneratorMultiplyContext());

    /// <summary>
    /// Gets the singleton instance of the generator multiplication context.
    /// The precomputed table is built on first access.
    /// </summary>
    public static GeneratorMultiplyContext Instance => s_instance.Value;

    /// <summary>
    /// The precomputed table of generator multiples.
    /// <c>_table[block, j]</c> stores <c>(2*j + 1) * 2^(Window * block) * G</c> in compact storage form.
    /// </summary>
    private readonly GroupElementStorage[,] _table;

    /// <summary>
    /// Constructs the context and precomputes the table of generator multiples.
    /// </summary>
    private GeneratorMultiplyContext()
    {
        _table = new GroupElementStorage[NumBlocks, TableEntries];
        Precompute();
    }

    /// <summary>
    /// Builds the precomputed table of odd multiples of shifted generator points.
    /// <para>
    /// For each block <c>i</c> (corresponding to bits <c>[W*i, W*i + W - 1]</c> of the scalar):
    /// <list type="bullet">
    ///   <item>Compute the base point for the block: <c>base = 2^(W*i) * G</c></item>
    ///   <item>Compute and store odd multiples: <c>[1]base, [3]base, [5]base, ..., [(2^W - 1)]base</c></item>
    /// </list>
    /// The base for block 0 is G itself. For block 1, it is <c>2^W * G</c>, and so on.
    /// </para>
    /// </summary>
    private void Precompute()
    {
        // Start with G as the base for block 0
        GroupElementJacobian currentBase = GroupElement.G.ToJacobian();

        for (int block = 0; block < NumBlocks; block++)
        {
            // Compute 2 * base for stepping through odd multiples
            GroupElementJacobian doubleBase = currentBase.DoubleVariable();
            GroupElement doubleBaseAffine = doubleBase.ToAffine();

            // Store [1] * base
            GroupElement baseAffine = currentBase.ToAffine();
            _table[block, 0] = baseAffine.ToStorage();

            // Compute and store [3], [5], [7], ..., [(2^W - 1)] * base
            GroupElementJacobian current = currentBase;
            for (int j = 1; j < TableEntries; j++)
            {
                current = current.AddVariable(in doubleBaseAffine, out _);
                _table[block, j] = current.ToAffine().ToStorage();
            }

            // Advance the base to 2^W * currentBase for the next block
            // (double W times)
            for (int k = 0; k < Window; k++)
            {
                currentBase = currentBase.DoubleVariable();
            }
        }
    }

    /// <summary>
    /// Multiply the generator G by a scalar: result = scalar * G.
    /// <para>
    /// The scalar is decomposed into a fixed-window signed-digit representation using
    /// <see cref="Wnaf.Fixed"/>. Each digit indexes into the precomputed table for the
    /// corresponding block. The contributions from all blocks are summed to produce the
    /// final result. If the scalar was even, a skew correction is applied at the end
    /// by subtracting G.
    /// </para>
    /// </summary>
    /// <param name="scalar">The scalar to multiply the generator by.</param>
    /// <returns>The product <paramref name="scalar"/> * G in Jacobian coordinates.</returns>
    public GroupElementJacobian Multiply(in Scalar scalar)
    {
        // Convert scalar to fixed-window wNAF representation.
        // The skew records whether the scalar was even (and 1 was implicitly added).
        Span<int> wnaf = stackalloc int[NumBlocks];
        int skew = Wnaf.Fixed(wnaf, in scalar, Window);

        // Sum the contributions from each block.
        // Since each block's precomputed table already accounts for the bit position
        // (block i contains multiples of 2^(W*i) * G), we simply look up the digit
        // for each block and add the corresponding precomputed point.
        GroupElementJacobian result = GroupElementJacobian.Infinity;

        for (int block = NumBlocks - 1; block >= 0; block--)
        {
            int digit = wnaf[block];

            // Skip zero digits (can happen in the Fixed representation)
            if (digit == 0)
                continue;

            // Determine sign and absolute value
            int abs = digit;
            bool negate = false;
            if (abs < 0)
            {
                negate = true;
                abs = -abs;
            }

            // Look up the table entry: index = (|digit| - 1) / 2
            int index = (abs - 1) >> 1;
            Debug.Assert(index >= 0 && index < TableEntries);

            GroupElement point = _table[block, index].ToGroupElement();
            if (negate)
            {
                point = point.Negate();
            }

            if (result.IsInfinity)
            {
                result = point.ToJacobian();
            }
            else
            {
                result = result.AddVariable(in point, out _);
            }
        }

        // Apply skew correction: if the original scalar was even, 1 was implicitly
        // added by Wnaf.Fixed. We computed (scalar + 1) * G, so subtract G now.
        if (skew != 0)
        {
            GroupElement negG = GroupElement.G.Negate();
            result = result.AddVariable(in negG, out _);
        }

        return result;
    }
}
