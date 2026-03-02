namespace BtcSharp.Secp256k1;

/// <summary>
/// Represents a point on the secp256k1 elliptic curve in affine coordinates (x, y).
/// The curve equation is y^2 = x^3 + 7 over the finite field F_p where
/// p = 2^256 - 2^32 - 977.
/// </summary>
public readonly struct GroupElement : IEquatable<GroupElement>
{
    /// <summary>
    /// The x-coordinate of the point.
    /// </summary>
    public readonly FieldElement X;

    /// <summary>
    /// The y-coordinate of the point.
    /// </summary>
    public readonly FieldElement Y;

    /// <summary>
    /// Whether this point represents the point at infinity (the group identity element).
    /// </summary>
    public readonly bool Infinity;

    /// <summary>
    /// The point at infinity, which serves as the identity element for the group operation.
    /// </summary>
    public static readonly GroupElement InfinityPoint = new(FieldElement.Zero, FieldElement.Zero, infinity: true);

    /// <summary>
    /// The generator point G of the secp256k1 curve.
    /// Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    /// Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
    /// </summary>
    public static readonly GroupElement G = CreateGenerator();

    /// <summary>
    /// The constant B = 7 in the secp256k1 curve equation y^2 = x^3 + 7.
    /// </summary>
    private static readonly FieldElement CurveB = new(7, 0, 0, 0, 0, 0, 0, 0, 0, 0);

    /// <summary>
    /// Constructs a group element from its coordinates and infinity flag.
    /// No validation is performed; callers must ensure the point is on the curve.
    /// </summary>
    /// <param name="x">The x-coordinate.</param>
    /// <param name="y">The y-coordinate.</param>
    /// <param name="infinity">Whether this is the point at infinity.</param>
    public GroupElement(in FieldElement x, in FieldElement y, bool infinity = false)
    {
        X = x;
        Y = y;
        Infinity = infinity;
    }

    /// <summary>
    /// Gets whether this point is the point at infinity (the identity element).
    /// </summary>
    public bool IsInfinity => Infinity;

    /// <summary>
    /// Creates a validated group element from the given coordinates.
    /// Verifies that the point lies on the secp256k1 curve.
    /// </summary>
    /// <param name="x">The x-coordinate, must be normalized.</param>
    /// <param name="y">The y-coordinate, must be normalized.</param>
    /// <returns>A validated group element.</returns>
    /// <exception cref="ArgumentException">Thrown if the point is not on the curve.</exception>
    public static GroupElement Create(in FieldElement x, in FieldElement y)
    {
        var ge = new GroupElement(x, y);
        if (!ge.IsValidVariable())
            throw new ArgumentException("The point (x, y) is not on the secp256k1 curve.");
        return ge;
    }

    /// <summary>
    /// Creates a group element from an x-coordinate and the desired parity of y.
    /// Computes y = sqrt(x^3 + 7) and selects the root matching the requested parity.
    /// </summary>
    /// <param name="x">The x-coordinate of the point.</param>
    /// <param name="yOdd">If true, the y-coordinate with odd parity is selected; otherwise even.</param>
    /// <returns>The group element with the specified x-coordinate and y-parity.</returns>
    /// <exception cref="ArgumentException">Thrown if x^3 + 7 is not a quadratic residue.</exception>
    public static GroupElement CreateXOnly(in FieldElement x, bool yOdd)
    {
        // Compute x^3 + 7
        FieldElement x3 = x.Sqr();
        x3 = x3.Mul(in x);
        x3 = x3.Add(in CurveB);
        x3 = x3.Normalize();

        // Compute the square root of x^3 + 7
        if (!x3.Sqrt(out FieldElement y))
            throw new ArgumentException("No valid y-coordinate exists for the given x-coordinate.");

        y = y.Normalize();

        // If the parity doesn't match, negate y
        if (y.IsOdd != yOdd)
            y = y.Negate(1).Normalize();

        return new GroupElement(x, y);
    }

    /// <summary>
    /// Checks whether this point lies on the secp256k1 curve by verifying y^2 = x^3 + 7.
    /// This method uses variable-time operations and should only be used with public data.
    /// </summary>
    /// <returns>True if the point is on the curve or is the point at infinity; false otherwise.</returns>
    public bool IsValidVariable()
    {
        if (Infinity)
            return false;

        // Compute y^2
        FieldElement y2 = Y.Sqr();

        // Compute x^3
        FieldElement x3 = X.Sqr();
        x3 = x3.Mul(in X);

        // Compute x^3 + 7
        x3 = x3.Add(in CurveB);

        // Normalize both sides and compare
        y2 = y2.NormalizeWeak();
        x3 = x3.NormalizeWeak();

        return y2.EqualsVariable(in x3);
    }

    /// <summary>
    /// Returns the negation of this point. For a point (x, y), the negation is (x, -y).
    /// The point at infinity negates to itself.
    /// </summary>
    /// <returns>The negated group element.</returns>
    public GroupElement Negate()
    {
        FieldElement negY = Y.Negate(1).NormalizeWeak();
        return new GroupElement(X, negY, Infinity);
    }

    /// <summary>
    /// Converts this affine group element to Jacobian coordinates (X, Y, 1).
    /// </summary>
    /// <returns>The point in Jacobian coordinates.</returns>
    public GroupElementJacobian ToJacobian()
    {
        return new GroupElementJacobian(X, Y, Infinity ? FieldElement.Zero : FieldElement.One);
    }

    /// <summary>
    /// Packs this group element into compact storage form.
    /// The point must not be the point at infinity.
    /// </summary>
    /// <returns>The compact storage representation.</returns>
    public GroupElementStorage ToStorage()
    {
        return new GroupElementStorage(X.ToStorage(), Y.ToStorage());
    }

    /// <summary>
    /// Unpacks a group element from compact storage form.
    /// </summary>
    /// <param name="storage">The compact storage representation.</param>
    /// <returns>The group element in affine coordinates.</returns>
    public static GroupElement FromStorage(in GroupElementStorage storage)
    {
        return new GroupElement(
            FieldElement.FromStorage(in storage.X),
            FieldElement.FromStorage(in storage.Y));
    }

    /// <inheritdoc />
    public bool Equals(GroupElement other)
    {
        if (Infinity && other.Infinity)
            return true;
        if (Infinity != other.Infinity)
            return false;

        FieldElement x1 = X.Normalize();
        FieldElement x2 = other.X.Normalize();
        FieldElement y1 = Y.Normalize();
        FieldElement y2 = other.Y.Normalize();

        return x1.EqualsVariable(in x2) && y1.EqualsVariable(in y2);
    }

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is GroupElement other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode()
    {
        if (Infinity)
            return 0;

        FieldElement nx = X.Normalize();
        FieldElement ny = Y.Normalize();
        return HashCode.Combine(nx.GetHashCode(), ny.GetHashCode());
    }

    /// <summary>
    /// Determines whether two group elements are equal.
    /// </summary>
    public static bool operator ==(in GroupElement left, in GroupElement right) => left.Equals(right);

    /// <summary>
    /// Determines whether two group elements are not equal.
    /// </summary>
    public static bool operator !=(in GroupElement left, in GroupElement right) => !left.Equals(right);

    /// <inheritdoc />
    public override string ToString()
    {
        if (Infinity)
            return "GroupElement(Infinity)";
        return $"GroupElement(X={X}, Y={Y})";
    }

    /// <summary>
    /// Creates the generator point G from its known coordinates.
    /// </summary>
    private static GroupElement CreateGenerator()
    {
        ReadOnlySpan<byte> gxBytes =
        [
            0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC,
            0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B, 0x07,
            0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9,
            0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17, 0x98
        ];

        ReadOnlySpan<byte> gyBytes =
        [
            0x48, 0x3A, 0xDA, 0x77, 0x26, 0xA3, 0xC4, 0x65,
            0x5D, 0xA4, 0xFB, 0xFC, 0x0E, 0x11, 0x08, 0xA8,
            0xFD, 0x17, 0xB4, 0x48, 0xA6, 0x85, 0x54, 0x19,
            0x9C, 0x47, 0xD0, 0x8F, 0xFB, 0x10, 0xD4, 0xB8
        ];

        FieldElement gx = FieldElement.FromBytes(gxBytes);
        FieldElement gy = FieldElement.FromBytes(gyBytes);

        return new GroupElement(gx, gy);
    }
}
