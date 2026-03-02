namespace BtcSharp.Secp256k1;

/// <summary>
/// Compact storage form of a field element using 8x32-bit limbs.
/// <para>
/// The standard <see cref="FieldElement"/> uses a 10x26-bit limb representation
/// which is optimized for arithmetic operations. This storage type packs the same
/// 256-bit value into 8x32-bit limbs to reduce memory usage in precomputed
/// multiplication tables (e.g., for EC multiplication with wNAF).
/// </para>
/// <para>
/// The conversion between representations is a pure bit-packing operation:
/// 10 limbs of 26 bits (260 total, top limb uses fewer) are repacked into
/// 8 limbs of 32 bits (256 total).
/// </para>
/// </summary>
public readonly struct FieldElementStorage : IEquatable<FieldElementStorage>
{
    internal readonly uint n0, n1, n2, n3, n4, n5, n6, n7;

    /// <summary>
    /// Initializes a new <see cref="FieldElementStorage"/> with the specified 8x32-bit limbs.
    /// </summary>
    /// <param name="n0">Limb 0 (bits 0..31).</param>
    /// <param name="n1">Limb 1 (bits 32..63).</param>
    /// <param name="n2">Limb 2 (bits 64..95).</param>
    /// <param name="n3">Limb 3 (bits 96..127).</param>
    /// <param name="n4">Limb 4 (bits 128..159).</param>
    /// <param name="n5">Limb 5 (bits 160..191).</param>
    /// <param name="n6">Limb 6 (bits 192..223).</param>
    /// <param name="n7">Limb 7 (bits 224..255).</param>
    internal FieldElementStorage(uint n0, uint n1, uint n2, uint n3, uint n4, uint n5, uint n6, uint n7)
    {
        this.n0 = n0;
        this.n1 = n1;
        this.n2 = n2;
        this.n3 = n3;
        this.n4 = n4;
        this.n5 = n5;
        this.n6 = n6;
        this.n7 = n7;
    }

    /// <summary>
    /// Converts this compact 8x32-bit storage back to a full 10x26-bit <see cref="FieldElement"/>.
    /// </summary>
    /// <returns>A <see cref="FieldElement"/> containing the same 256-bit value.</returns>
    /// <remarks>
    /// The bit layout of 256 bits across 8x32-bit limbs (storage) is:
    /// <code>
    ///   n0: bits [  0.. 31]   n4: bits [128..159]
    ///   n1: bits [ 32.. 63]   n5: bits [160..191]
    ///   n2: bits [ 64.. 95]   n6: bits [192..223]
    ///   n3: bits [ 96..127]   n7: bits [224..255]
    /// </code>
    /// The bit layout across 10x26-bit limbs (field element) is:
    /// <code>
    ///   d0: bits [  0.. 25]   d5: bits [130..155]
    ///   d1: bits [ 26.. 51]   d6: bits [156..181]
    ///   d2: bits [ 52.. 77]   d7: bits [182..207]
    ///   d3: bits [ 78..103]   d8: bits [208..233]
    ///   d4: bits [104..129]   d9: bits [234..255] (22 bits)
    /// </code>
    /// </remarks>
    public FieldElement ToFieldElement()
    {
        // Convert from 8x32 to 10x26 representation.
        // Each 26-bit output limb is assembled from the appropriate bits
        // of the 32-bit storage limbs.
        return new FieldElement(
            /* d0: bits [  0.. 25] */ n0 & 0x3FFFFFFU,
            /* d1: bits [ 26.. 51] */ ((n0 >> 26) | (n1 << 6)) & 0x3FFFFFFU,
            /* d2: bits [ 52.. 77] */ ((n1 >> 20) | (n2 << 12)) & 0x3FFFFFFU,
            /* d3: bits [ 78..103] */ ((n2 >> 14) | (n3 << 18)) & 0x3FFFFFFU,
            /* d4: bits [104..129] */ ((n3 >> 8) | (n4 << 24)) & 0x3FFFFFFU,
            /* d5: bits [130..155] */ (n4 >> 2) & 0x3FFFFFFU,
            /* d6: bits [156..181] */ ((n4 >> 28) | (n5 << 4)) & 0x3FFFFFFU,
            /* d7: bits [182..207] */ ((n5 >> 22) | (n6 << 10)) & 0x3FFFFFFU,
            /* d8: bits [208..233] */ ((n6 >> 16) | (n7 << 16)) & 0x3FFFFFFU,
            /* d9: bits [234..255] */ n7 >> 10
        );
    }

    /// <summary>
    /// Determines whether the specified <see cref="FieldElementStorage"/> is equal to this instance.
    /// Comparison is performed by checking all 8 limbs for exact equality.
    /// </summary>
    /// <param name="other">The <see cref="FieldElementStorage"/> to compare with this instance.</param>
    /// <returns><c>true</c> if all 8 limbs are equal; otherwise, <c>false</c>.</returns>
    public bool Equals(FieldElementStorage other)
    {
        return n0 == other.n0
            && n1 == other.n1
            && n2 == other.n2
            && n3 == other.n3
            && n4 == other.n4
            && n5 == other.n5
            && n6 == other.n6
            && n7 == other.n7;
    }

    /// <summary>
    /// Determines whether the specified object is equal to this instance.
    /// </summary>
    /// <param name="obj">The object to compare with this instance.</param>
    /// <returns><c>true</c> if the object is a <see cref="FieldElementStorage"/> with identical limbs; otherwise, <c>false</c>.</returns>
    public override bool Equals(object? obj)
    {
        return obj is FieldElementStorage other && Equals(other);
    }

    /// <summary>
    /// Returns a hash code for this instance, computed from all 8 limbs.
    /// </summary>
    /// <returns>A 32-bit signed integer hash code.</returns>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(n0);
        hash.Add(n1);
        hash.Add(n2);
        hash.Add(n3);
        hash.Add(n4);
        hash.Add(n5);
        hash.Add(n6);
        hash.Add(n7);
        return hash.ToHashCode();
    }

    /// <summary>
    /// Determines whether two <see cref="FieldElementStorage"/> values are equal.
    /// </summary>
    /// <param name="left">The first value to compare.</param>
    /// <param name="right">The second value to compare.</param>
    /// <returns><c>true</c> if the values are equal; otherwise, <c>false</c>.</returns>
    public static bool operator ==(FieldElementStorage left, FieldElementStorage right)
    {
        return left.Equals(right);
    }

    /// <summary>
    /// Determines whether two <see cref="FieldElementStorage"/> values are not equal.
    /// </summary>
    /// <param name="left">The first value to compare.</param>
    /// <param name="right">The second value to compare.</param>
    /// <returns><c>true</c> if the values are not equal; otherwise, <c>false</c>.</returns>
    public static bool operator !=(FieldElementStorage left, FieldElementStorage right)
    {
        return !left.Equals(right);
    }
}
