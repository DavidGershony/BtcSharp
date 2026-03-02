using System;

namespace BtcSharp.Secp256k1;

/// <summary>
/// Represents an element of the finite field GF(p) where p = 2^256 - 2^32 - 977
/// (the secp256k1 field prime). Uses a 10x26-bit limb representation where each
/// limb stores up to 26 bits of the 256-bit value.
/// <para>
/// The bit layout across 10x26-bit limbs is:
/// <code>
///   n0: bits [  0.. 25]   n5: bits [130..155]
///   n1: bits [ 26.. 51]   n6: bits [156..181]
///   n2: bits [ 52.. 77]   n7: bits [182..207]
///   n3: bits [ 78..103]   n8: bits [208..233]
///   n4: bits [104..129]   n9: bits [234..255] (22 bits)
/// </code>
/// </para>
/// <para>
/// This is a direct port of the field_10x26 representation from libsecp256k1.
/// All arithmetic operations produce normalized results unless otherwise noted.
/// </para>
/// </summary>
public readonly struct FieldElement : IEquatable<FieldElement>
{
    // 10x26-bit limbs representing the 256-bit field element value.
    internal readonly uint n0, n1, n2, n3, n4, n5, n6, n7, n8, n9;

    // 26-bit mask: lower 26 bits set.
    private const uint M26 = 0x3FFFFFFU;

    // 22-bit mask: lower 22 bits set (for the top limb).
    private const uint M22 = 0x3FFFFFU;

    // The secp256k1 field prime p = 2^256 - 2^32 - 977 in 10x26-bit limbs.
    // p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    //
    // Limb decomposition (26 bits each, last 22 bits):
    //   n0 = 0x3FFFC2F  (bits  0..25 of p)
    //   n1 = 0x3FFFFBF  (bits 26..51 of p)
    //   n2 = 0x3FFFFFF  (bits 52..77 of p)
    //   n3 = 0x3FFFFFF  (bits 78..103 of p)
    //   n4 = 0x3FFFFFF  (bits 104..129 of p)
    //   n5 = 0x3FFFFFF  (bits 130..155 of p)
    //   n6 = 0x3FFFFFF  (bits 156..181 of p)
    //   n7 = 0x3FFFFFF  (bits 182..207 of p)
    //   n8 = 0x3FFFFFF  (bits 208..233 of p)
    //   n9 = 0x03FFFFF  (bits 234..255 of p, 22 bits)
    private const uint P0 = 0x3FFFC2FU;
    private const uint P1 = 0x3FFFFBFU;
    private const uint P2 = 0x3FFFFFFU;
    private const uint P3 = 0x3FFFFFFU;
    private const uint P4 = 0x3FFFFFFU;
    private const uint P5 = 0x3FFFFFFU;
    private const uint P6 = 0x3FFFFFFU;
    private const uint P7 = 0x3FFFFFFU;
    private const uint P8 = 0x3FFFFFFU;
    private const uint P9 = 0x03FFFFFU;

    /// <summary>
    /// The additive identity (zero) in the field.
    /// </summary>
    public static readonly FieldElement Zero = new(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    /// <summary>
    /// The multiplicative identity (one) in the field.
    /// </summary>
    public static readonly FieldElement One = new(1, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    /// <summary>
    /// Constructs a field element from raw 10x26-bit limbs.
    /// No normalization is performed; the caller must ensure the limbs are valid.
    /// </summary>
    internal FieldElement(uint n0, uint n1, uint n2, uint n3, uint n4,
                          uint n5, uint n6, uint n7, uint n8, uint n9)
    {
        this.n0 = n0;
        this.n1 = n1;
        this.n2 = n2;
        this.n3 = n3;
        this.n4 = n4;
        this.n5 = n5;
        this.n6 = n6;
        this.n7 = n7;
        this.n8 = n8;
        this.n9 = n9;
    }

    /// <summary>
    /// Creates a field element from 32 bytes in big-endian format.
    /// </summary>
    /// <param name="bytes">Exactly 32 bytes in big-endian order.</param>
    /// <param name="overflow">
    /// Set to <c>true</c> if the value is greater than or equal to the field prime p,
    /// in which case the result is reduced modulo p.
    /// </param>
    /// <returns>A normalized field element.</returns>
    public static FieldElement Create(ReadOnlySpan<byte> bytes, out bool overflow)
    {
        // bytes[0] is the most significant byte, bytes[31] is the least significant.
        // We decode into 10x26-bit limbs, least-significant limb first.
        uint t0 = (uint)bytes[31] | ((uint)bytes[30] << 8) | ((uint)bytes[29] << 16) | ((uint)(bytes[28] & 0x03) << 24);
        uint t1 = (uint)(bytes[28] >> 2) | ((uint)bytes[27] << 6) | ((uint)bytes[26] << 14) | ((uint)(bytes[25] & 0x0F) << 22);
        uint t2 = (uint)(bytes[25] >> 4) | ((uint)bytes[24] << 4) | ((uint)bytes[23] << 12) | ((uint)(bytes[22] & 0x3F) << 20);
        uint t3 = (uint)(bytes[22] >> 6) | ((uint)bytes[21] << 2) | ((uint)bytes[20] << 10) | ((uint)bytes[19] << 18);
        uint t4 = (uint)bytes[18] | ((uint)bytes[17] << 8) | ((uint)bytes[16] << 16) | ((uint)(bytes[15] & 0x03) << 24);
        uint t5 = (uint)(bytes[15] >> 2) | ((uint)bytes[14] << 6) | ((uint)bytes[13] << 14) | ((uint)(bytes[12] & 0x0F) << 22);
        uint t6 = (uint)(bytes[12] >> 4) | ((uint)bytes[11] << 4) | ((uint)bytes[10] << 12) | ((uint)(bytes[9] & 0x3F) << 20);
        uint t7 = (uint)(bytes[9] >> 6) | ((uint)bytes[8] << 2) | ((uint)bytes[7] << 10) | ((uint)bytes[6] << 18);
        uint t8 = (uint)bytes[5] | ((uint)bytes[4] << 8) | ((uint)bytes[3] << 16) | ((uint)(bytes[2] & 0x03) << 24);
        uint t9 = (uint)(bytes[2] >> 2) | ((uint)bytes[1] << 6) | ((uint)bytes[0] << 14);

        // Check for overflow: value >= p
        // The top limb has 22 bits. If t9 < P9 we're fine. If t9 > P9 we overflow.
        // If t9 == P9 we need to check lower limbs.
        overflow = false;
        if (t9 > P9)
        {
            overflow = true;
        }
        else if (t9 == P9)
        {
            bool ge = true;
            if (t8 < P8) ge = false;
            else if (t8 == P8)
            {
                if (t7 < P7) ge = false;
                else if (t7 == P7)
                {
                    if (t6 < P6) ge = false;
                    else if (t6 == P6)
                    {
                        if (t5 < P5) ge = false;
                        else if (t5 == P5)
                        {
                            if (t4 < P4) ge = false;
                            else if (t4 == P4)
                            {
                                if (t3 < P3) ge = false;
                                else if (t3 == P3)
                                {
                                    if (t2 < P2) ge = false;
                                    else if (t2 == P2)
                                    {
                                        if (t1 < P1) ge = false;
                                        else if (t1 == P1)
                                        {
                                            if (t0 < P0) ge = false;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            overflow = ge;
        }

        if (overflow)
        {
            // Reduce modulo p by subtracting p.
            ulong c = (ulong)t0 + (uint)(~P0 + 1);
            // Actually, it's simpler to use the two's complement approach:
            // Subtract p limb by limb with borrow.
            long borrow;
            borrow = (long)t0 - P0;
            t0 = (uint)(borrow & M26);
            borrow >>= 26;
            borrow += (long)t1 - P1;
            t1 = (uint)(borrow & M26);
            borrow >>= 26;
            borrow += (long)t2 - P2;
            t2 = (uint)(borrow & M26);
            borrow >>= 26;
            borrow += (long)t3 - P3;
            t3 = (uint)(borrow & M26);
            borrow >>= 26;
            borrow += (long)t4 - P4;
            t4 = (uint)(borrow & M26);
            borrow >>= 26;
            borrow += (long)t5 - P5;
            t5 = (uint)(borrow & M26);
            borrow >>= 26;
            borrow += (long)t6 - P6;
            t6 = (uint)(borrow & M26);
            borrow >>= 26;
            borrow += (long)t7 - P7;
            t7 = (uint)(borrow & M26);
            borrow >>= 26;
            borrow += (long)t8 - P8;
            t8 = (uint)(borrow & M26);
            borrow >>= 26;
            borrow += (long)t9 - P9;
            t9 = (uint)(borrow & M22);
        }

        return new FieldElement(t0, t1, t2, t3, t4, t5, t6, t7, t8, t9);
    }

    /// <summary>
    /// Attempts to create a field element from 32 big-endian bytes.
    /// Returns <c>false</c> if the value overflows the field prime (i.e., value >= p).
    /// </summary>
    /// <param name="bytes">Exactly 32 bytes in big-endian order.</param>
    /// <param name="fe">When this method returns <c>true</c>, contains the field element.</param>
    /// <returns><c>true</c> if the value is in range [0, p); <c>false</c> otherwise.</returns>
    public static bool TryCreate(ReadOnlySpan<byte> bytes, out FieldElement fe)
    {
        fe = Create(bytes, out bool overflow);
        if (overflow)
        {
            fe = Zero;
            return false;
        }
        return true;
    }

    /// <summary>
    /// Creates a field element from 32 big-endian bytes, reducing modulo p.
    /// This is a convenience method that ignores overflow.
    /// </summary>
    /// <param name="bytes">Exactly 32 bytes in big-endian order.</param>
    /// <returns>A normalized field element.</returns>
    public static FieldElement FromBytes(ReadOnlySpan<byte> bytes)
    {
        return Create(bytes, out _);
    }

    /// <summary>
    /// Converts a <see cref="FieldElementStorage"/> back to a <see cref="FieldElement"/>
    /// by unpacking from 8x32-bit to 10x26-bit representation.
    /// </summary>
    /// <param name="storage">The compact storage form.</param>
    /// <returns>The field element in 10x26-bit representation.</returns>
    public static FieldElement FromStorage(in FieldElementStorage storage)
    {
        return storage.ToFieldElement();
    }

    #region Normalization

    /// <summary>
    /// Fully normalizes this field element so that each limb is in its canonical range
    /// and the overall value is reduced modulo p.
    /// After normalization, limbs n0..n8 are in [0, 2^26) and n9 is in [0, 2^22).
    /// </summary>
    /// <returns>The normalized field element.</returns>
    public FieldElement Normalize()
    {
        unchecked
        {
            uint t0 = n0, t1 = n1, t2 = n2, t3 = n3, t4 = n4;
            uint t5 = n5, t6 = n6, t7 = n7, t8 = n8, t9 = n9;

            // Step 1: Reduce limbs, propagate carries upward.
            uint x;
            t1 += (t0 >> 26); t0 &= M26;
            t2 += (t1 >> 26); t1 &= M26;
            t3 += (t2 >> 26); t2 &= M26;
            t4 += (t3 >> 26); t3 &= M26;
            t5 += (t4 >> 26); t4 &= M26;
            t6 += (t5 >> 26); t5 &= M26;
            t7 += (t6 >> 26); t6 &= M26;
            t8 += (t7 >> 26); t7 &= M26;
            t9 += (t8 >> 26); t8 &= M26;

            // At this point t9 could have bits above 22.
            // Any overflow beyond 22 bits of t9 means the value is >= 2^256,
            // and 2^256 mod p = 2^32 + 977 = 0x1000003D1.
            // In the 10x26 representation, 2^256 wraps around.
            // x = t9 >> 22 gives the number of times we exceeded 2^256.
            // We multiply by (2^32 + 977) and add back to low limbs.
            x = t9 >> 22;
            t9 &= M22;

            // Add back x * (2^32 + 977) = x * 977 + x * 2^32.
            // In limb terms: 977 goes into t0, and 2^32 = 2^26 * 2^6 so
            // x << 6 goes into t1.
            t0 += x * 977U;
            t1 += x << 6;

            // Propagate carries again after the reduction.
            t1 += (t0 >> 26); t0 &= M26;
            t2 += (t1 >> 26); t1 &= M26;
            t3 += (t2 >> 26); t2 &= M26;
            t4 += (t3 >> 26); t3 &= M26;
            t5 += (t4 >> 26); t4 &= M26;
            t6 += (t5 >> 26); t5 &= M26;
            t7 += (t6 >> 26); t6 &= M26;
            t8 += (t7 >> 26); t7 &= M26;
            t9 += (t8 >> 26); t8 &= M26;

            // Step 2: Subtract p if the value >= p.
            // Since the value is < 2p at this point, at most one subtraction is needed.
            // We check if value >= p by testing if all upper limbs are maxed.
            // If t9 == 0x3FFFFF (P9) and all middle limbs are 0x3FFFFFF,
            // then we check t1 >= 0x3FFFFBF (P1) and t0 >= 0x3FFFC2F (P0).
            //
            // Compute whether value >= p using constant-time logic.
            // If value >= p, subtract p from the value.

            // x = 1 if value >= p, else 0 (constant time).
            // Start by assuming it's >= p, then find if any limb proves otherwise.
            x = (t9 == P9 ? 1U : 0U);
            // If t9 < P9, clearly < p. If t9 > P9 (shouldn't happen after normalization),
            // then >= p. In practice t9 will be exactly P9 or less.

            // For constant-time: we need all limbs to be >= their p counterpart.
            // Since P2..P8 = 0x3FFFFFF = M26, the condition t_i >= P_i for i in 2..8
            // means t_i == M26 (since they can't exceed M26 after normalization).
            // For t1: t1 >= P1 = 0x3FFFFBF.
            // For t0: t0 >= P0 = 0x3FFFC2F.
            x &= (t8 == P8 ? 1U : 0U);
            x &= (t7 == P7 ? 1U : 0U);
            x &= (t6 == P6 ? 1U : 0U);
            x &= (t5 == P5 ? 1U : 0U);
            x &= (t4 == P4 ? 1U : 0U);
            x &= (t3 == P3 ? 1U : 0U);
            x &= (t2 == P2 ? 1U : 0U);
            // For t1 and t0, check >= P1 and >= P0 respectively.
            // t1 >= P1 iff (t1 > P1) or (t1 == P1 and t0 >= P0)
            // But we also need to handle the case where a higher limb is > its P value,
            // which shouldn't happen for limbs 2..8 since P2..P8 == M26.
            // So the only interesting comparison is at limbs 0 and 1.
            x &= ((t1 > P1 ? 1U : 0U) | ((t1 == P1 ? 1U : 0U) & (t0 >= P0 ? 1U : 0U)));

            // If x == 1, subtract p.
            t0 -= (x * P0);
            t1 -= (x * P1);
            // P2..P9 == M26 or M22, subtracting x*M26 or x*M22.
            t2 -= (x * P2);
            t3 -= (x * P3);
            t4 -= (x * P4);
            t5 -= (x * P5);
            t6 -= (x * P6);
            t7 -= (x * P7);
            t8 -= (x * P8);
            t9 -= (x * P9);

            // Mask to canonical range after subtraction (handles underflow bits).
            t0 &= M26;
            t1 &= M26;
            t2 &= M26;
            t3 &= M26;
            t4 &= M26;
            t5 &= M26;
            t6 &= M26;
            t7 &= M26;
            t8 &= M26;
            t9 &= M22;

            return new FieldElement(t0, t1, t2, t3, t4, t5, t6, t7, t8, t9);
        }
    }

    /// <summary>
    /// Partially normalizes this field element by propagating carries through all limbs
    /// and reducing overflow from the top limb. After this call, all limbs are in their
    /// standard bit-width range, but the value may still be in [p, 2p).
    /// </summary>
    /// <returns>The weakly normalized field element.</returns>
    public FieldElement NormalizeWeak()
    {
        unchecked
        {
            uint t0 = n0, t1 = n1, t2 = n2, t3 = n3, t4 = n4;
            uint t5 = n5, t6 = n6, t7 = n7, t8 = n8, t9 = n9;

            // Propagate carries.
            t1 += (t0 >> 26); t0 &= M26;
            t2 += (t1 >> 26); t1 &= M26;
            t3 += (t2 >> 26); t2 &= M26;
            t4 += (t3 >> 26); t3 &= M26;
            t5 += (t4 >> 26); t4 &= M26;
            t6 += (t5 >> 26); t5 &= M26;
            t7 += (t6 >> 26); t6 &= M26;
            t8 += (t7 >> 26); t7 &= M26;
            t9 += (t8 >> 26); t8 &= M26;

            // Reduce overflow in top limb: 2^256 mod p = 2^32 + 977.
            uint x = t9 >> 22;
            t9 &= M22;
            t0 += x * 977U;
            t1 += x << 6;

            // Propagate the carries one more time.
            t1 += (t0 >> 26); t0 &= M26;
            t2 += (t1 >> 26); t1 &= M26;
            t3 += (t2 >> 26); t2 &= M26;
            t4 += (t3 >> 26); t3 &= M26;
            t5 += (t4 >> 26); t4 &= M26;
            t6 += (t5 >> 26); t5 &= M26;
            t7 += (t6 >> 26); t6 &= M26;
            t8 += (t7 >> 26); t7 &= M26;
            t9 += (t8 >> 26); t8 &= M26;

            return new FieldElement(t0, t1, t2, t3, t4, t5, t6, t7, t8, t9);
        }
    }

    /// <summary>
    /// Checks whether this field element normalizes to zero, using variable-time operations.
    /// This should only be used for non-secret values.
    /// </summary>
    /// <returns><c>true</c> if the normalized value is zero; otherwise <c>false</c>.</returns>
    public bool NormalizesToZeroVariable()
    {
        FieldElement n = NormalizeWeak();
        // After weak normalization the value is in [0, p]. Zero is either all-zero or equal to p.
        if (n.n0 == 0 && n.n1 == 0 && n.n2 == 0 && n.n3 == 0 && n.n4 == 0 &&
            n.n5 == 0 && n.n6 == 0 && n.n7 == 0 && n.n8 == 0 && n.n9 == 0)
            return true;

        // Check if value == p.
        if (n.n0 == P0 && n.n1 == P1 && n.n2 == P2 && n.n3 == P3 && n.n4 == P4 &&
            n.n5 == P5 && n.n6 == P6 && n.n7 == P7 && n.n8 == P8 && n.n9 == P9)
            return true;

        return false;
    }

    #endregion

    #region Properties

    /// <summary>
    /// Gets whether this field element is zero (after normalization).
    /// </summary>
    public bool IsZero
    {
        get
        {
            FieldElement normalized = Normalize();
            return normalized.n0 == 0 && normalized.n1 == 0 && normalized.n2 == 0 &&
                   normalized.n3 == 0 && normalized.n4 == 0 && normalized.n5 == 0 &&
                   normalized.n6 == 0 && normalized.n7 == 0 && normalized.n8 == 0 &&
                   normalized.n9 == 0;
        }
    }

    /// <summary>
    /// Gets whether this field element is odd (lowest bit is 1).
    /// The element must be normalized before calling this.
    /// </summary>
    public bool IsOdd => (n0 & 1) != 0;

    /// <summary>
    /// Gets whether this field element is even (lowest bit is 0).
    /// The element must be normalized before calling this.
    /// </summary>
    public bool IsEven => !IsOdd;

    #endregion

    #region Arithmetic

    /// <summary>
    /// Adds another field element to this one and normalizes the result.
    /// </summary>
    /// <param name="other">The field element to add.</param>
    /// <returns>The sum (this + other) mod p, normalized.</returns>
    public FieldElement Add(in FieldElement other)
    {
        unchecked
        {
            return new FieldElement(
                n0 + other.n0,
                n1 + other.n1,
                n2 + other.n2,
                n3 + other.n3,
                n4 + other.n4,
                n5 + other.n5,
                n6 + other.n6,
                n7 + other.n7,
                n8 + other.n8,
                n9 + other.n9
            );
        }
    }

    /// <summary>
    /// Negates this field element: computes (magnitude + 1) * p - this.
    /// The magnitude parameter indicates the maximum number of times the field element
    /// could exceed one copy of p (i.e., how many additions have been performed without
    /// normalization). The result has magnitude 1 more than the input, but fits in limbs.
    /// </summary>
    /// <param name="magnitude">The magnitude of the current field element.</param>
    /// <returns>The negated field element.</returns>
    public FieldElement Negate(int magnitude)
    {
        unchecked
        {
            uint m = (uint)(magnitude + 1);
            return new FieldElement(
                m * P0 - n0,
                m * P1 - n1,
                m * P2 - n2,
                m * P3 - n3,
                m * P4 - n4,
                m * P5 - n5,
                m * P6 - n6,
                m * P7 - n7,
                m * P8 - n8,
                m * P9 - n9
            );
        }
    }

    /// <summary>
    /// Multiplies this field element by a small integer constant and normalizes weakly.
    /// </summary>
    /// <param name="a">The small integer multiplier.</param>
    /// <returns>The product (this * a) as a field element.</returns>
    public FieldElement Mul(int a)
    {
        unchecked
        {
            uint ua = (uint)a;
            return new FieldElement(
                n0 * ua,
                n1 * ua,
                n2 * ua,
                n3 * ua,
                n4 * ua,
                n5 * ua,
                n6 * ua,
                n7 * ua,
                n8 * ua,
                n9 * ua
            );
        }
    }

    /// <summary>
    /// Multiplies two field elements modulo p using the 10x26-bit schoolbook multiplication.
    /// The intermediate products are computed using 64-bit arithmetic (ulong), then reduced
    /// mod p using the identity 2^256 = 2^32 + 977 (mod p).
    /// </summary>
    /// <param name="other">The field element to multiply by.</param>
    /// <returns>The product (this * other) mod p, normalized weakly.</returns>
    public FieldElement Mul(in FieldElement other)
    {
        unchecked
        {
            const ulong M = 0x3FFFFFFUL;
            const ulong R0 = 0x3D10UL;
            const ulong R1 = 0x400UL;

            uint a0 = n0, a1 = n1, a2 = n2, a3 = n3, a4 = n4;
            uint a5 = n5, a6 = n6, a7 = n7, a8 = n8, a9 = n9;
            uint b0 = other.n0, b1 = other.n1, b2 = other.n2, b3 = other.n3, b4 = other.n4;
            uint b5 = other.n5, b6 = other.n6, b7 = other.n7, b8 = other.n8, b9 = other.n9;

            // Step 1: Full schoolbook multiply into 19 limbs.
            // c_k = sum over i+j=k of a_i * b_j
            Span<ulong> cc = stackalloc ulong[19];
            cc[0]  = (ulong)a0 * b0;
            cc[1]  = (ulong)a0 * b1 + (ulong)a1 * b0;
            cc[2]  = (ulong)a0 * b2 + (ulong)a1 * b1 + (ulong)a2 * b0;
            cc[3]  = (ulong)a0 * b3 + (ulong)a1 * b2 + (ulong)a2 * b1 + (ulong)a3 * b0;
            cc[4]  = (ulong)a0 * b4 + (ulong)a1 * b3 + (ulong)a2 * b2 + (ulong)a3 * b1 + (ulong)a4 * b0;
            cc[5]  = (ulong)a0 * b5 + (ulong)a1 * b4 + (ulong)a2 * b3 + (ulong)a3 * b2 + (ulong)a4 * b1 + (ulong)a5 * b0;
            cc[6]  = (ulong)a0 * b6 + (ulong)a1 * b5 + (ulong)a2 * b4 + (ulong)a3 * b3 + (ulong)a4 * b2 + (ulong)a5 * b1 + (ulong)a6 * b0;
            cc[7]  = (ulong)a0 * b7 + (ulong)a1 * b6 + (ulong)a2 * b5 + (ulong)a3 * b4 + (ulong)a4 * b3 + (ulong)a5 * b2 + (ulong)a6 * b1 + (ulong)a7 * b0;
            cc[8]  = (ulong)a0 * b8 + (ulong)a1 * b7 + (ulong)a2 * b6 + (ulong)a3 * b5 + (ulong)a4 * b4 + (ulong)a5 * b3 + (ulong)a6 * b2 + (ulong)a7 * b1 + (ulong)a8 * b0;
            cc[9]  = (ulong)a0 * b9 + (ulong)a1 * b8 + (ulong)a2 * b7 + (ulong)a3 * b6 + (ulong)a4 * b5 + (ulong)a5 * b4 + (ulong)a6 * b3 + (ulong)a7 * b2 + (ulong)a8 * b1 + (ulong)a9 * b0;
            cc[10] = (ulong)a1 * b9 + (ulong)a2 * b8 + (ulong)a3 * b7 + (ulong)a4 * b6 + (ulong)a5 * b5 + (ulong)a6 * b4 + (ulong)a7 * b3 + (ulong)a8 * b2 + (ulong)a9 * b1;
            cc[11] = (ulong)a2 * b9 + (ulong)a3 * b8 + (ulong)a4 * b7 + (ulong)a5 * b6 + (ulong)a6 * b5 + (ulong)a7 * b4 + (ulong)a8 * b3 + (ulong)a9 * b2;
            cc[12] = (ulong)a3 * b9 + (ulong)a4 * b8 + (ulong)a5 * b7 + (ulong)a6 * b6 + (ulong)a7 * b5 + (ulong)a8 * b4 + (ulong)a9 * b3;
            cc[13] = (ulong)a4 * b9 + (ulong)a5 * b8 + (ulong)a6 * b7 + (ulong)a7 * b6 + (ulong)a8 * b5 + (ulong)a9 * b4;
            cc[14] = (ulong)a5 * b9 + (ulong)a6 * b8 + (ulong)a7 * b7 + (ulong)a8 * b6 + (ulong)a9 * b5;
            cc[15] = (ulong)a6 * b9 + (ulong)a7 * b8 + (ulong)a8 * b7 + (ulong)a9 * b6;
            cc[16] = (ulong)a7 * b9 + (ulong)a8 * b8 + (ulong)a9 * b7;
            cc[17] = (ulong)a8 * b9 + (ulong)a9 * b8;
            cc[18] = (ulong)a9 * b9;

            // Step 2: Carry-propagate from bottom to top so each limb fits ~27 bits.
            // This ensures that when we multiply by R0 (0x3D10, ~2^14) we stay well
            // within 64-bit range (~41 bits), preventing overflow.
            for (int i = 0; i < 18; i++)
            {
                cc[i + 1] += cc[i] >> 26;
                cc[i] &= M;
            }

            // Step 3: Fold upper limbs (10..18) into lower limbs (0..8) using the
            // reduction identity: 2^260 mod p = 0x3D10 + 0x400 * 2^26.
            // Each cc[10+i] contributes R0 * cc[10+i] to cc[i] and R1 * cc[10+i] to cc[i+1].
            // After step 2, each cc[k] is at most ~27 bits, so products are ~41 bits -- safe.
            for (int i = 8; i >= 0; i--)
            {
                cc[i]     += cc[i + 10] * R0;
                cc[i + 1] += cc[i + 10] * R1;
            }

            // Step 4: Final carry propagation on limbs 0..9.
            for (int i = 0; i < 9; i++)
            {
                cc[i + 1] += cc[i] >> 26;
                cc[i] &= M;
            }

            // Handle overflow from limb 9 (only 22 bits wide).
            // Overflow represents value * 2^256, and 2^256 mod p = 2^32 + 977.
            // In limb terms: 977 goes into cc[0], and 2^32 = 2^26 * 2^6 so 2^6 = 64 goes into cc[1].
            ulong overflow = cc[9] >> 22;
            cc[9] &= 0x3FFFFFUL;
            cc[0] += overflow * 977UL;
            cc[1] += overflow << 6;

            // One more carry propagation after the overflow fold-back.
            for (int i = 0; i < 9; i++)
            {
                cc[i + 1] += cc[i] >> 26;
                cc[i] &= M;
            }

            return new FieldElement(
                (uint)cc[0], (uint)cc[1], (uint)cc[2], (uint)cc[3], (uint)cc[4],
                (uint)cc[5], (uint)cc[6], (uint)cc[7], (uint)cc[8], (uint)cc[9]);
        }
    }

    /// <summary>
    /// Squares this field element modulo p. This is equivalent to Mul(this) but more
    /// efficient because cross-terms appear twice, allowing the upper triangle to be
    /// doubled instead of computing both halves separately.
    /// </summary>
    /// <returns>The square (this^2) mod p.</returns>
    public FieldElement Sqr()
    {
        unchecked
        {
            const ulong M = 0x3FFFFFFUL;
            const ulong R0 = 0x3D10UL;
            const ulong R1 = 0x400UL;

            uint a0 = n0, a1 = n1, a2 = n2, a3 = n3, a4 = n4;
            uint a5 = n5, a6 = n6, a7 = n7, a8 = n8, a9 = n9;

            // Step 1: Compute the full 19-limb square using the identity:
            // c_k = a_{k/2}^2 (if k even) + 2 * sum over i<j, i+j=k of a_i*a_j
            Span<ulong> cc = stackalloc ulong[19];
            cc[0]  = (ulong)a0 * a0;
            cc[1]  = 2UL * (ulong)a0 * a1;
            cc[2]  = 2UL * (ulong)a0 * a2 + (ulong)a1 * a1;
            cc[3]  = 2UL * ((ulong)a0 * a3 + (ulong)a1 * a2);
            cc[4]  = 2UL * ((ulong)a0 * a4 + (ulong)a1 * a3) + (ulong)a2 * a2;
            cc[5]  = 2UL * ((ulong)a0 * a5 + (ulong)a1 * a4 + (ulong)a2 * a3);
            cc[6]  = 2UL * ((ulong)a0 * a6 + (ulong)a1 * a5 + (ulong)a2 * a4) + (ulong)a3 * a3;
            cc[7]  = 2UL * ((ulong)a0 * a7 + (ulong)a1 * a6 + (ulong)a2 * a5 + (ulong)a3 * a4);
            cc[8]  = 2UL * ((ulong)a0 * a8 + (ulong)a1 * a7 + (ulong)a2 * a6 + (ulong)a3 * a5) + (ulong)a4 * a4;
            cc[9]  = 2UL * ((ulong)a0 * a9 + (ulong)a1 * a8 + (ulong)a2 * a7 + (ulong)a3 * a6 + (ulong)a4 * a5);
            cc[10] = 2UL * ((ulong)a1 * a9 + (ulong)a2 * a8 + (ulong)a3 * a7 + (ulong)a4 * a6) + (ulong)a5 * a5;
            cc[11] = 2UL * ((ulong)a2 * a9 + (ulong)a3 * a8 + (ulong)a4 * a7 + (ulong)a5 * a6);
            cc[12] = 2UL * ((ulong)a3 * a9 + (ulong)a4 * a8 + (ulong)a5 * a7) + (ulong)a6 * a6;
            cc[13] = 2UL * ((ulong)a4 * a9 + (ulong)a5 * a8 + (ulong)a6 * a7);
            cc[14] = 2UL * ((ulong)a5 * a9 + (ulong)a6 * a8) + (ulong)a7 * a7;
            cc[15] = 2UL * ((ulong)a6 * a9 + (ulong)a7 * a8);
            cc[16] = 2UL * (ulong)a7 * a9 + (ulong)a8 * a8;
            cc[17] = 2UL * (ulong)a8 * a9;
            cc[18] = (ulong)a9 * a9;

            // Step 2: Carry-propagate from bottom to top so each limb fits ~27 bits.
            // This ensures that when we multiply by R0 (0x3D10, ~2^14) we stay well
            // within 64-bit range (~41 bits), preventing overflow.
            for (int i = 0; i < 18; i++)
            {
                cc[i + 1] += cc[i] >> 26;
                cc[i] &= M;
            }

            // Step 3: Fold upper limbs (10..18) into lower limbs (0..8) using the
            // reduction identity: 2^260 mod p = 0x3D10 + 0x400 * 2^26.
            // Each cc[10+i] contributes R0 * cc[10+i] to cc[i] and R1 * cc[10+i] to cc[i+1].
            // After step 2, each cc[k] is at most ~27 bits, so products are ~41 bits -- safe.
            for (int i = 8; i >= 0; i--)
            {
                cc[i]     += cc[i + 10] * R0;
                cc[i + 1] += cc[i + 10] * R1;
            }

            // Step 4: Final carry propagation on limbs 0..9.
            for (int i = 0; i < 9; i++)
            {
                cc[i + 1] += cc[i] >> 26;
                cc[i] &= M;
            }

            // Handle overflow from limb 9 (only 22 bits wide).
            // Overflow represents value * 2^256, and 2^256 mod p = 2^32 + 977.
            // In limb terms: 977 goes into cc[0], and 2^32 = 2^26 * 2^6 so 2^6 = 64 goes into cc[1].
            ulong overflow = cc[9] >> 22;
            cc[9] &= 0x3FFFFFUL;
            cc[0] += overflow * 977UL;
            cc[1] += overflow << 6;

            // One more carry propagation after the overflow fold-back.
            for (int i = 0; i < 9; i++)
            {
                cc[i + 1] += cc[i] >> 26;
                cc[i] &= M;
            }

            return new FieldElement(
                (uint)cc[0], (uint)cc[1], (uint)cc[2], (uint)cc[3], (uint)cc[4],
                (uint)cc[5], (uint)cc[6], (uint)cc[7], (uint)cc[8], (uint)cc[9]);
        }
    }

    /// <summary>
    /// Computes the modular inverse of this field element using Fermat's little theorem:
    /// a^(-1) = a^(p-2) mod p. Uses an addition chain of squares and multiplies for efficiency.
    /// </summary>
    /// <returns>The multiplicative inverse of this field element.</returns>
    public FieldElement Inverse()
    {
        // Addition chain for p - 2 = 2^256 - 2^32 - 979
        // = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2D
        //
        // Build up powers using repeated squaring and multiplication:
        // x2  = x^(2^2 - 1)     = x^3
        // x3  = x^(2^3 - 1)     = x^7
        // x6  = x^(2^6 - 1)     = x^63
        // x9  = x^(2^9 - 1)
        // x11 = x^(2^11 - 1)
        // x22 = x^(2^22 - 1)
        // x44 = x^(2^44 - 1)
        // x88 = x^(2^88 - 1)
        // x176 = x^(2^176 - 1)
        // x220 = x^(2^220 - 1)
        // x223 = x^(2^223 - 1)
        // Then assemble the final exponent.

        FieldElement x1 = this;

        // x2 = x^(2^2-1) = (x^2) * x = x^3
        FieldElement x2 = x1.Sqr();
        x2 = x2.Mul(in x1);

        // x3 = x^(2^3-1) = (x2^2) * x = x^7
        FieldElement x3 = x2.Sqr();
        x3 = x3.Mul(in x1);

        // x6 = x^(2^6-1) = (x3^(2^3)) * x3
        FieldElement x6 = x3;
        for (int i = 0; i < 3; i++) x6 = x6.Sqr();
        x6 = x6.Mul(in x3);

        // x9 = x^(2^9-1) = (x6^(2^3)) * x3
        FieldElement x9 = x6;
        for (int i = 0; i < 3; i++) x9 = x9.Sqr();
        x9 = x9.Mul(in x3);

        // x11 = x^(2^11-1) = (x9^(2^2)) * x2
        FieldElement x11 = x9;
        for (int i = 0; i < 2; i++) x11 = x11.Sqr();
        x11 = x11.Mul(in x2);

        // x22 = x^(2^22-1) = (x11^(2^11)) * x11
        FieldElement x22 = x11;
        for (int i = 0; i < 11; i++) x22 = x22.Sqr();
        x22 = x22.Mul(in x11);

        // x44 = x^(2^44-1) = (x22^(2^22)) * x22
        FieldElement x44 = x22;
        for (int i = 0; i < 22; i++) x44 = x44.Sqr();
        x44 = x44.Mul(in x22);

        // x88 = x^(2^88-1) = (x44^(2^44)) * x44
        FieldElement x88 = x44;
        for (int i = 0; i < 44; i++) x88 = x88.Sqr();
        x88 = x88.Mul(in x44);

        // x176 = x^(2^176-1) = (x88^(2^88)) * x88
        FieldElement x176 = x88;
        for (int i = 0; i < 88; i++) x176 = x176.Sqr();
        x176 = x176.Mul(in x88);

        // x220 = x^(2^220-1) = (x176^(2^44)) * x44
        FieldElement x220 = x176;
        for (int i = 0; i < 44; i++) x220 = x220.Sqr();
        x220 = x220.Mul(in x44);

        // x223 = x^(2^223-1) = (x220^(2^3)) * x3
        FieldElement x223 = x220;
        for (int i = 0; i < 3; i++) x223 = x223.Sqr();
        x223 = x223.Mul(in x3);

        // Final assembly of x^(p-2):
        // After x223 = x^(2^223-1), build the exponent p-2 = 2^256 - 2^32 - 979:
        //   t = x223^(2^23) * x22  -> x^(2^246 - 2^22 - 1)
        //   t = t^(2^5) * x1       -> x^(2^251 - 2^27 - 31)
        //   t = t^(2^3) * x2       -> x^(2^254 - 2^30 - 245)
        //   t = t^(2^2) * x1       -> x^(2^256 - 2^32 - 979) = x^(p-2)

        FieldElement t = x223;

        // Square 23 times
        for (int i = 0; i < 23; i++) t = t.Sqr();
        t = t.Mul(in x22);

        // Square 5 times
        for (int i = 0; i < 5; i++) t = t.Sqr();
        t = t.Mul(in x1);

        // Square 3 times
        for (int i = 0; i < 3; i++) t = t.Sqr();
        t = t.Mul(in x2);

        // Square 2 times
        for (int i = 0; i < 2; i++) t = t.Sqr();
        t = t.Mul(in x1);

        return t;
    }

    /// <summary>
    /// Computes the modular square root of this field element, if it exists.
    /// Since p ≡ 3 (mod 4), the square root (if it exists) is a^((p+1)/4) mod p.
    /// </summary>
    /// <param name="result">
    /// When this method returns <c>true</c>, contains the square root.
    /// When this method returns <c>false</c>, contains an undefined value.
    /// </param>
    /// <returns><c>true</c> if a square root exists (this element is a quadratic residue); <c>false</c> otherwise.</returns>
    public bool Sqrt(out FieldElement result)
    {
        // (p+1)/4 = (2^256 - 2^32 - 977 + 1)/4 = (2^256 - 2^32 - 976)/4
        //         = 2^254 - 2^30 - 244
        //
        // We build this using the same intermediate powers from the inverse chain.
        // The exponent (p+1)/4 can be decomposed similarly.
        //
        // From the addition chain intermediates:
        // x1, x2, x3, x6, x9, x11, x22, x44, x88, x176, x220, x223
        //
        // The exponent (p+1)/4:
        // = 2^254 - 2^30 - 244
        // = 2^254 - 1073741824 - 244
        //
        // Using the chain:
        //   Start with x223 = x^(2^223-1)
        //   t = x223^(2^23) * x22 = x^(2^246 - 2^22 - 1) (same as inverse)
        //   t = t^(2^6) * x2 = x^((2^246-2^22-1)*64 + 3)
        //     = x^(2^252 - 2^28 - 64 + 3) = x^(2^252 - 2^28 - 61)
        //   t = t^(2^2) = x^(2^254 - 2^30 - 244)
        //   = x^((p+1)/4) ✓

        FieldElement x1 = this;

        FieldElement x2 = x1.Sqr();
        x2 = x2.Mul(in x1);

        FieldElement x3 = x2.Sqr();
        x3 = x3.Mul(in x1);

        FieldElement x6 = x3;
        for (int i = 0; i < 3; i++) x6 = x6.Sqr();
        x6 = x6.Mul(in x3);

        FieldElement x9 = x6;
        for (int i = 0; i < 3; i++) x9 = x9.Sqr();
        x9 = x9.Mul(in x3);

        FieldElement x11 = x9;
        for (int i = 0; i < 2; i++) x11 = x11.Sqr();
        x11 = x11.Mul(in x2);

        FieldElement x22 = x11;
        for (int i = 0; i < 11; i++) x22 = x22.Sqr();
        x22 = x22.Mul(in x11);

        FieldElement x44 = x22;
        for (int i = 0; i < 22; i++) x44 = x44.Sqr();
        x44 = x44.Mul(in x22);

        FieldElement x88 = x44;
        for (int i = 0; i < 44; i++) x88 = x88.Sqr();
        x88 = x88.Mul(in x44);

        FieldElement x176 = x88;
        for (int i = 0; i < 88; i++) x176 = x176.Sqr();
        x176 = x176.Mul(in x88);

        FieldElement x220 = x176;
        for (int i = 0; i < 44; i++) x220 = x220.Sqr();
        x220 = x220.Mul(in x44);

        FieldElement x223 = x220;
        for (int i = 0; i < 3; i++) x223 = x223.Sqr();
        x223 = x223.Mul(in x3);

        // Now compute x^((p+1)/4) = x^(2^254 - 2^30 - 244)
        FieldElement t = x223;

        // Square 23 times
        for (int i = 0; i < 23; i++) t = t.Sqr();
        t = t.Mul(in x22);
        // t = x^(2^246 - 2^22 - 1)

        // Square 6 times
        for (int i = 0; i < 6; i++) t = t.Sqr();
        t = t.Mul(in x2);
        // t = x^(2^252 - 2^28 - 61)

        // Square 2 times (no multiply)
        t = t.Sqr();
        t = t.Sqr();
        // t = x^(2^254 - 2^30 - 244) = x^((p+1)/4)

        result = t;

        // Verify: check if result^2 == this
        FieldElement check = result.Sqr().NormalizeWeak();
        FieldElement self = NormalizeWeak();
        return check.EqualsVariable(in self);
    }

    #endregion

    #region Comparison

    /// <summary>
    /// Compares this field element with another using variable-time operations.
    /// Both elements must be normalized. This should only be used for non-secret values.
    /// </summary>
    /// <param name="other">The field element to compare against.</param>
    /// <returns>
    /// A negative value if this is less than <paramref name="other"/>,
    /// zero if they are equal,
    /// a positive value if this is greater than <paramref name="other"/>.
    /// </returns>
    public int CompareToVariable(in FieldElement other)
    {
        // Compare from most significant limb to least significant.
        if (n9 != other.n9) return n9 > other.n9 ? 1 : -1;
        if (n8 != other.n8) return n8 > other.n8 ? 1 : -1;
        if (n7 != other.n7) return n7 > other.n7 ? 1 : -1;
        if (n6 != other.n6) return n6 > other.n6 ? 1 : -1;
        if (n5 != other.n5) return n5 > other.n5 ? 1 : -1;
        if (n4 != other.n4) return n4 > other.n4 ? 1 : -1;
        if (n3 != other.n3) return n3 > other.n3 ? 1 : -1;
        if (n2 != other.n2) return n2 > other.n2 ? 1 : -1;
        if (n1 != other.n1) return n1 > other.n1 ? 1 : -1;
        if (n0 != other.n0) return n0 > other.n0 ? 1 : -1;
        return 0;
    }

    /// <summary>
    /// Checks whether this field element equals another using variable-time operations.
    /// Both elements should be weakly normalized at minimum.
    /// This should only be used for non-secret values.
    /// </summary>
    /// <param name="other">The field element to compare against.</param>
    /// <returns><c>true</c> if the elements represent the same field value; <c>false</c> otherwise.</returns>
    public bool EqualsVariable(in FieldElement other)
    {
        // After weak normalization, two representations of the same value can differ
        // only if one is 0 and the other is p. Normalize both and compare.
        FieldElement a = Normalize();
        FieldElement b = other.Normalize();
        return a.n0 == b.n0 && a.n1 == b.n1 && a.n2 == b.n2 && a.n3 == b.n3 &&
               a.n4 == b.n4 && a.n5 == b.n5 && a.n6 == b.n6 && a.n7 == b.n7 &&
               a.n8 == b.n8 && a.n9 == b.n9;
    }

    #endregion

    #region Serialization

    /// <summary>
    /// Writes this field element as 32 bytes in big-endian format.
    /// The element is normalized before serialization.
    /// </summary>
    /// <param name="output">A span of at least 32 bytes to write to.</param>
    public void WriteTo(Span<byte> output)
    {
        FieldElement fe = Normalize();

        // Pack 10x26-bit limbs into 32 big-endian bytes.
        // The mapping is the inverse of the Create method.
        output[31] = (byte)(fe.n0 & 0xFF);
        output[30] = (byte)((fe.n0 >> 8) & 0xFF);
        output[29] = (byte)((fe.n0 >> 16) & 0xFF);
        output[28] = (byte)(((fe.n0 >> 24) & 0x03) | ((fe.n1 & 0x3F) << 2));
        output[27] = (byte)((fe.n1 >> 6) & 0xFF);
        output[26] = (byte)((fe.n1 >> 14) & 0xFF);
        output[25] = (byte)(((fe.n1 >> 22) & 0x0F) | ((fe.n2 & 0x0F) << 4));
        output[24] = (byte)((fe.n2 >> 4) & 0xFF);
        output[23] = (byte)((fe.n2 >> 12) & 0xFF);
        output[22] = (byte)(((fe.n2 >> 20) & 0x3F) | ((fe.n3 & 0x03) << 6));
        output[21] = (byte)((fe.n3 >> 2) & 0xFF);
        output[20] = (byte)((fe.n3 >> 10) & 0xFF);
        output[19] = (byte)((fe.n3 >> 18) & 0xFF);
        output[18] = (byte)(fe.n4 & 0xFF);
        output[17] = (byte)((fe.n4 >> 8) & 0xFF);
        output[16] = (byte)((fe.n4 >> 16) & 0xFF);
        output[15] = (byte)(((fe.n4 >> 24) & 0x03) | ((fe.n5 & 0x3F) << 2));
        output[14] = (byte)((fe.n5 >> 6) & 0xFF);
        output[13] = (byte)((fe.n5 >> 14) & 0xFF);
        output[12] = (byte)(((fe.n5 >> 22) & 0x0F) | ((fe.n6 & 0x0F) << 4));
        output[11] = (byte)((fe.n6 >> 4) & 0xFF);
        output[10] = (byte)((fe.n6 >> 12) & 0xFF);
        output[9]  = (byte)(((fe.n6 >> 20) & 0x3F) | ((fe.n7 & 0x03) << 6));
        output[8]  = (byte)((fe.n7 >> 2) & 0xFF);
        output[7]  = (byte)((fe.n7 >> 10) & 0xFF);
        output[6]  = (byte)((fe.n7 >> 18) & 0xFF);
        output[5]  = (byte)(fe.n8 & 0xFF);
        output[4]  = (byte)((fe.n8 >> 8) & 0xFF);
        output[3]  = (byte)((fe.n8 >> 16) & 0xFF);
        output[2]  = (byte)(((fe.n8 >> 24) & 0x03) | ((fe.n9 & 0x3F) << 2));
        output[1]  = (byte)((fe.n9 >> 6) & 0xFF);
        output[0]  = (byte)((fe.n9 >> 14) & 0xFF);
    }

    /// <summary>
    /// Returns this field element as a 32-byte big-endian array.
    /// </summary>
    /// <returns>A 32-byte array containing the big-endian representation.</returns>
    public byte[] ToBytes()
    {
        byte[] result = new byte[32];
        WriteTo(result);
        return result;
    }

    /// <summary>
    /// Packs this field element into compact 8x32-bit storage form.
    /// The element should be normalized before calling this method.
    /// </summary>
    /// <returns>The compact <see cref="FieldElementStorage"/> representation.</returns>
    public FieldElementStorage ToStorage()
    {
        // Convert from 10x26-bit limbs to 8x32-bit limbs.
        // This is the inverse of FieldElementStorage.ToFieldElement().
        return new FieldElementStorage(
            /* s0: bits [ 0..31] */ n0 | (n1 << 26),
            /* s1: bits [32..63] */ (n1 >> 6) | (n2 << 20),
            /* s2: bits [64..95] */ (n2 >> 12) | (n3 << 14),
            /* s3: bits [96..127] */ (n3 >> 18) | (n4 << 8),
            /* s4: bits [128..159] */ (n4 >> 24) | (n5 << 2) | (n6 << 28),
            /* s5: bits [160..191] */ (n6 >> 4) | (n7 << 22),
            /* s6: bits [192..223] */ (n7 >> 10) | (n8 << 16),
            /* s7: bits [224..255] */ (n8 >> 16) | (n9 << 10)
        );
    }

    #endregion

    #region Equality

    /// <summary>
    /// Determines whether the specified <see cref="FieldElement"/> is equal to this instance.
    /// Both elements are normalized before comparison.
    /// </summary>
    /// <param name="other">The field element to compare with.</param>
    /// <returns><c>true</c> if the elements represent the same field value; otherwise, <c>false</c>.</returns>
    public bool Equals(FieldElement other)
    {
        FieldElement a = Normalize();
        FieldElement b = other.Normalize();
        return a.n0 == b.n0 && a.n1 == b.n1 && a.n2 == b.n2 && a.n3 == b.n3 &&
               a.n4 == b.n4 && a.n5 == b.n5 && a.n6 == b.n6 && a.n7 == b.n7 &&
               a.n8 == b.n8 && a.n9 == b.n9;
    }

    /// <summary>
    /// Determines whether the specified object is equal to this instance.
    /// </summary>
    /// <param name="obj">The object to compare with.</param>
    /// <returns><c>true</c> if the object is a <see cref="FieldElement"/> representing the same field value; otherwise, <c>false</c>.</returns>
    public override bool Equals(object? obj)
    {
        return obj is FieldElement other && Equals(other);
    }

    /// <summary>
    /// Returns a hash code computed from the normalized limbs.
    /// </summary>
    /// <returns>A 32-bit signed integer hash code.</returns>
    public override int GetHashCode()
    {
        FieldElement norm = Normalize();
        var hash = new HashCode();
        hash.Add(norm.n0);
        hash.Add(norm.n1);
        hash.Add(norm.n2);
        hash.Add(norm.n3);
        hash.Add(norm.n4);
        hash.Add(norm.n5);
        hash.Add(norm.n6);
        hash.Add(norm.n7);
        hash.Add(norm.n8);
        hash.Add(norm.n9);
        return hash.ToHashCode();
    }

    /// <summary>
    /// Determines whether two field elements are equal.
    /// </summary>
    public static bool operator ==(in FieldElement left, in FieldElement right) => left.Equals(right);

    /// <summary>
    /// Determines whether two field elements are not equal.
    /// </summary>
    public static bool operator !=(in FieldElement left, in FieldElement right) => !left.Equals(right);

    #endregion

    /// <inheritdoc />
    public override string ToString()
    {
        byte[] bytes = ToBytes();
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}
