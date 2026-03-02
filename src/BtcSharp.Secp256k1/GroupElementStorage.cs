namespace BtcSharp.Secp256k1;

/// <summary>
/// Compact storage form of a group element (affine point on the secp256k1 curve).
/// <para>
/// Stores the affine coordinates (X, Y) using <see cref="FieldElementStorage"/> values,
/// which use 8x32-bit limbs instead of the 10x26-bit limbs used by <see cref="FieldElement"/>.
/// This reduces memory usage when storing large numbers of precomputed points in
/// EC multiplication tables.
/// </para>
/// </summary>
public readonly struct GroupElementStorage : IEquatable<GroupElementStorage>
{
    /// <summary>
    /// The X coordinate of the affine point, stored in compact 8x32-bit form.
    /// </summary>
    internal readonly FieldElementStorage X;

    /// <summary>
    /// The Y coordinate of the affine point, stored in compact 8x32-bit form.
    /// </summary>
    internal readonly FieldElementStorage Y;

    /// <summary>
    /// Initializes a new <see cref="GroupElementStorage"/> with the specified compact coordinates.
    /// </summary>
    /// <param name="x">The X coordinate in compact storage form.</param>
    /// <param name="y">The Y coordinate in compact storage form.</param>
    internal GroupElementStorage(in FieldElementStorage x, in FieldElementStorage y)
    {
        X = x;
        Y = y;
    }

    /// <summary>
    /// Converts this compact storage back to a full <see cref="GroupElement"/> in affine coordinates.
    /// </summary>
    /// <returns>
    /// A <see cref="GroupElement"/> with the X and Y coordinates converted from
    /// 8x32-bit storage form to the full 10x26-bit field element representation.
    /// </returns>
    public GroupElement ToGroupElement()
    {
        return new GroupElement(X.ToFieldElement(), Y.ToFieldElement());
    }

    /// <summary>
    /// Creates a compact <see cref="GroupElementStorage"/> from a full <see cref="GroupElement"/>.
    /// </summary>
    /// <param name="ge">The group element to convert. Must be in affine coordinates.</param>
    /// <returns>A <see cref="GroupElementStorage"/> containing the compacted X and Y coordinates.</returns>
    public static GroupElementStorage Create(in GroupElement ge)
    {
        return new GroupElementStorage(ge.X.ToStorage(), ge.Y.ToStorage());
    }

    /// <summary>
    /// Determines whether the specified <see cref="GroupElementStorage"/> is equal to this instance.
    /// Two stored group elements are equal if both their X and Y coordinates are equal.
    /// </summary>
    /// <param name="other">The <see cref="GroupElementStorage"/> to compare with this instance.</param>
    /// <returns><c>true</c> if both coordinates are equal; otherwise, <c>false</c>.</returns>
    public bool Equals(GroupElementStorage other)
    {
        return X.Equals(other.X) && Y.Equals(other.Y);
    }

    /// <summary>
    /// Determines whether the specified object is equal to this instance.
    /// </summary>
    /// <param name="obj">The object to compare with this instance.</param>
    /// <returns><c>true</c> if the object is a <see cref="GroupElementStorage"/> with identical coordinates; otherwise, <c>false</c>.</returns>
    public override bool Equals(object? obj)
    {
        return obj is GroupElementStorage other && Equals(other);
    }

    /// <summary>
    /// Returns a hash code for this instance, computed from both coordinates.
    /// </summary>
    /// <returns>A 32-bit signed integer hash code.</returns>
    public override int GetHashCode()
    {
        return HashCode.Combine(X.GetHashCode(), Y.GetHashCode());
    }

    /// <summary>
    /// Determines whether two <see cref="GroupElementStorage"/> values are equal.
    /// </summary>
    /// <param name="left">The first value to compare.</param>
    /// <param name="right">The second value to compare.</param>
    /// <returns><c>true</c> if the values are equal; otherwise, <c>false</c>.</returns>
    public static bool operator ==(GroupElementStorage left, GroupElementStorage right)
    {
        return left.Equals(right);
    }

    /// <summary>
    /// Determines whether two <see cref="GroupElementStorage"/> values are not equal.
    /// </summary>
    /// <param name="left">The first value to compare.</param>
    /// <param name="right">The second value to compare.</param>
    /// <returns><c>true</c> if the values are not equal; otherwise, <c>false</c>.</returns>
    public static bool operator !=(GroupElementStorage left, GroupElementStorage right)
    {
        return !left.Equals(right);
    }
}
