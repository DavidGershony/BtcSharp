namespace BtcSharp.Secp256k1;

/// <summary>
/// Represents a point on the secp256k1 elliptic curve in Jacobian projective coordinates
/// (X, Y, Z), where the corresponding affine point is (X/Z^2, Y/Z^3).
/// Jacobian coordinates allow point addition and doubling without expensive field inversions.
/// </summary>
public readonly struct GroupElementJacobian
{
    /// <summary>
    /// The X-coordinate in Jacobian representation. Affine x = X / Z^2.
    /// </summary>
    public readonly FieldElement X;

    /// <summary>
    /// The Y-coordinate in Jacobian representation. Affine y = Y / Z^3.
    /// </summary>
    public readonly FieldElement Y;

    /// <summary>
    /// The Z-coordinate in Jacobian representation. The point is at infinity when Z = 0.
    /// </summary>
    public readonly FieldElement Z;

    /// <summary>
    /// The point at infinity in Jacobian coordinates, serving as the group identity element.
    /// Represented as (0, 0, 0).
    /// </summary>
    public static readonly GroupElementJacobian Infinity = new(FieldElement.Zero, FieldElement.Zero, FieldElement.Zero);

    /// <summary>
    /// Constructs a Jacobian group element from three field element coordinates.
    /// </summary>
    /// <param name="x">The X-coordinate.</param>
    /// <param name="y">The Y-coordinate.</param>
    /// <param name="z">The Z-coordinate.</param>
    public GroupElementJacobian(in FieldElement x, in FieldElement y, in FieldElement z)
    {
        X = x;
        Y = y;
        Z = z;
    }

    /// <summary>
    /// Constructs a Jacobian group element from affine-like coordinates with Z = 1.
    /// </summary>
    /// <param name="x">The X-coordinate (equal to the affine x-coordinate).</param>
    /// <param name="y">The Y-coordinate (equal to the affine y-coordinate).</param>
    public GroupElementJacobian(in FieldElement x, in FieldElement y)
    {
        X = x;
        Y = y;
        Z = FieldElement.One;
    }

    /// <summary>
    /// Gets whether this point is the point at infinity (the identity element).
    /// A Jacobian point is at infinity when Z is zero.
    /// </summary>
    public bool IsInfinity => Z.NormalizesToZeroVariable();

    /// <summary>
    /// Returns the negation of this point. For a Jacobian point (X, Y, Z),
    /// the negation is (X, -Y, Z).
    /// </summary>
    /// <returns>The negated point in Jacobian coordinates.</returns>
    public GroupElementJacobian Negate()
    {
        FieldElement negY = Y.Negate(1).NormalizeWeak();
        return new GroupElementJacobian(X, negY, Z);
    }

    /// <summary>
    /// Doubles this point using variable-time operations.
    /// Implements the standard Jacobian doubling formula for the curve y^2 = x^3 + 7 (a = 0).
    /// This method should only be used with public data since it does not run in constant time.
    /// </summary>
    /// <returns>The doubled point 2*P in Jacobian coordinates.</returns>
    public GroupElementJacobian DoubleVariable()
    {
        // Point at infinity doubles to infinity
        if (IsInfinity)
            return Infinity;

        // Standard Jacobian doubling for a=0 curve (y^2 = x^3 + 7):
        //   S = 4*X*Y^2
        //   M = 3*X^2
        //   X3 = M^2 - 2*S
        //   Y3 = M*(S - X3) - 8*Y^4
        //   Z3 = 2*Y*Z

        // t1 = y^2 [mag 1]
        FieldElement t1 = Y.Sqr();

        // t2 = 4 * x * y^2 = S [mag 4]
        FieldElement t2 = t1.Mul(in X);
        t2 = t2.Mul(4);

        // t3 = 8 * y^4 [mag 8]
        FieldElement t3 = t1.Sqr();
        t3 = t3.Mul(8);

        // t4 = 3 * x^2 = M [mag 3]
        FieldElement t4 = X.Sqr();
        t4 = t4.Mul(3);

        // X3 = t4^2 - 2 * t2 = M^2 - 2*S
        FieldElement x3 = t4.Sqr();           // [mag 1]
        x3 = x3.Add(t2.Negate(4));            // [mag 1+5=6]
        x3 = x3.Add(t2.Negate(4));            // [mag 6+5=11]
        x3 = x3.NormalizeWeak();               // [mag ~1]

        // Y3 = t4 * (t2 - X3) - t3 = M*(S - X3) - 8*Y^4
        FieldElement y3 = t2.Add(x3.Negate(1));  // S - X3 [mag 4+2=6]
        y3 = y3.NormalizeWeak();                   // [mag ~1]
        y3 = y3.Mul(in t4);                       // [mag 1]
        y3 = y3.Add(t3.Negate(8));                 // [mag 1+9=10]
        y3 = y3.NormalizeWeak();                   // [mag ~1]

        // Z3 = 2 * Y * Z
        FieldElement z3 = Y.Mul(in Z);
        z3 = z3.Mul(2);
        z3 = z3.NormalizeWeak();                   // [mag ~1]

        return new GroupElementJacobian(x3, y3, z3);
    }

    /// <summary>
    /// Adds an affine point to this Jacobian point using variable-time mixed addition.
    /// Mixed addition is faster than full Jacobian addition because the affine point has Z = 1.
    /// This method should only be used with public data since it does not run in constant time.
    /// </summary>
    /// <param name="other">The affine point to add.</param>
    /// <param name="rzr">
    /// Output: the Z ratio Z3/Z1, which can be used for batch normalization.
    /// This is equal to h in the addition formula.
    /// </param>
    /// <returns>The sum P + Q in Jacobian coordinates.</returns>
    public GroupElementJacobian AddVariable(in GroupElement other, out FieldElement rzr)
    {
        // Handle infinity cases
        if (IsInfinity)
        {
            rzr = FieldElement.Zero;
            return other.ToJacobian();
        }
        if (other.IsInfinity)
        {
            rzr = FieldElement.One;
            return this;
        }

        // u1 = X1 (since Z2 = 1 for affine point)
        // u2 = X2 * Z1^2
        FieldElement z12 = Z.Sqr();
        FieldElement u2 = other.X.Mul(in z12);

        // s1 = Y1 (since Z2 = 1 for affine point)
        // s2 = Y2 * Z1^3
        FieldElement z13 = z12.Mul(in Z);
        FieldElement s2 = other.Y.Mul(in z13);

        // h = u2 - u1
        FieldElement h = u2.Add(X.Negate(1));
        h = h.NormalizeWeak();

        // i = s2 - s1
        FieldElement i = s2.Add(Y.Negate(1));
        i = i.NormalizeWeak();

        // Check for special cases
        if (h.NormalizesToZeroVariable())
        {
            if (i.NormalizesToZeroVariable())
            {
                // Points are equal: P + P = 2P
                rzr = FieldElement.Zero;
                return DoubleVariable();
            }
            else
            {
                // Points are inverses: P + (-P) = O
                rzr = FieldElement.Zero;
                return Infinity;
            }
        }

        // h2 = h^2
        FieldElement h2 = h.Sqr();

        // h3 = h * h^2
        FieldElement h3 = h.Mul(in h2);

        // t = u1 * h^2
        FieldElement t = X.Mul(in h2);

        // X3 = i^2 - h3 - 2*t
        FieldElement x3 = i.Sqr();               // [mag 1]
        x3 = x3.Add(h3.Negate(1));               // [mag 1+2=3]
        x3 = x3.Add(t.Negate(1));                // [mag 3+2=5]
        x3 = x3.Add(t.Negate(1));                // [mag 5+2=7]
        x3 = x3.NormalizeWeak();                   // [mag ~1]

        // Y3 = i * (t - X3) - s1 * h3
        FieldElement y3 = t.Add(x3.Negate(1));    // [mag 1+2=3]
        y3 = y3.Mul(in i);                        // [mag 1]
        FieldElement s1h3 = Y.Mul(in h3);          // [mag 1]
        y3 = y3.Add(s1h3.Negate(1));              // [mag 1+2=3]
        y3 = y3.NormalizeWeak();                   // [mag ~1]

        // Z3 = Z1 * h
        FieldElement z3 = Z.Mul(in h);

        // rzr = h (the Z ratio)
        rzr = h;

        return new GroupElementJacobian(x3, y3, z3);
    }

    /// <summary>
    /// Adds another Jacobian point to this point using variable-time full Jacobian addition.
    /// This method should only be used with public data since it does not run in constant time.
    /// </summary>
    /// <param name="other">The Jacobian point to add.</param>
    /// <returns>The sum P + Q in Jacobian coordinates.</returns>
    public GroupElementJacobian AddVariable(in GroupElementJacobian other)
    {
        // Handle infinity cases
        if (IsInfinity)
            return other;
        if (other.IsInfinity)
            return this;

        // u1 = X1 * Z2^2
        FieldElement z22 = other.Z.Sqr();
        FieldElement u1 = X.Mul(in z22);

        // u2 = X2 * Z1^2
        FieldElement z12 = Z.Sqr();
        FieldElement u2 = other.X.Mul(in z12);

        // s1 = Y1 * Z2^3
        FieldElement z23 = z22.Mul(in other.Z);
        FieldElement s1 = Y.Mul(in z23);

        // s2 = Y2 * Z1^3
        FieldElement z13 = z12.Mul(in Z);
        FieldElement s2 = other.Y.Mul(in z13);

        // h = u2 - u1
        FieldElement h = u2.Add(u1.Negate(1));
        h = h.NormalizeWeak();

        // i = s2 - s1
        FieldElement i = s2.Add(s1.Negate(1));
        i = i.NormalizeWeak();

        // Check for special cases
        if (h.NormalizesToZeroVariable())
        {
            if (i.NormalizesToZeroVariable())
            {
                // Points are equal: P + P = 2P
                return DoubleVariable();
            }
            else
            {
                // Points are inverses: P + (-P) = O
                return Infinity;
            }
        }

        // h2 = h^2
        FieldElement h2 = h.Sqr();

        // h3 = h * h^2
        FieldElement h3 = h.Mul(in h2);

        // t = u1 * h^2
        FieldElement t = u1.Mul(in h2);

        // X3 = i^2 - h3 - 2*t
        FieldElement x3 = i.Sqr();               // [mag 1]
        x3 = x3.Add(h3.Negate(1));               // [mag 1+2=3]
        x3 = x3.Add(t.Negate(1));                // [mag 3+2=5]
        x3 = x3.Add(t.Negate(1));                // [mag 5+2=7]
        x3 = x3.NormalizeWeak();                   // [mag ~1]

        // Y3 = i * (t - X3) - s1 * h3
        FieldElement y3 = t.Add(x3.Negate(1));    // [mag 1+2=3]
        y3 = y3.Mul(in i);                        // [mag 1]
        FieldElement s1h3 = s1.Mul(in h3);         // [mag 1]
        y3 = y3.Add(s1h3.Negate(1));              // [mag 1+2=3]
        y3 = y3.NormalizeWeak();                   // [mag ~1]

        // Z3 = Z1 * Z2 * h
        FieldElement z3 = Z.Mul(in other.Z);
        z3 = z3.Mul(in h);

        return new GroupElementJacobian(x3, y3, z3);
    }

    /// <summary>
    /// Converts this Jacobian point to affine coordinates by computing the inverse of Z.
    /// The affine coordinates are (X/Z^2, Y/Z^3).
    /// </summary>
    /// <returns>The point in affine coordinates.</returns>
    public GroupElement ToAffine()
    {
        if (IsInfinity)
            return GroupElement.InfinityPoint;

        // zinv = Z^(-1)
        FieldElement zinv = Z.Inverse();

        // zinv2 = zinv^2
        FieldElement zinv2 = zinv.Sqr();

        // zinv3 = zinv^3
        FieldElement zinv3 = zinv2.Mul(in zinv);

        // x = X * zinv^2
        FieldElement x = X.Mul(in zinv2);

        // y = Y * zinv^3
        FieldElement y = Y.Mul(in zinv3);

        return new GroupElement(x, y);
    }

    /// <summary>
    /// Rescales the Jacobian representation by multiplying Z by the given scalar factor s.
    /// The resulting point represents the same affine point but with Z' = Z * s,
    /// X' = X * s^2, and Y' = Y * s^3.
    /// This is useful for batch normalization operations.
    /// This method uses variable-time operations.
    /// </summary>
    /// <param name="s">The scaling factor. Must be non-zero.</param>
    /// <returns>The rescaled point in Jacobian coordinates.</returns>
    public GroupElementJacobian RescaleVariable(in FieldElement s)
    {
        // s2 = s^2
        FieldElement s2 = s.Sqr();

        // s3 = s^3
        FieldElement s3 = s2.Mul(in s);

        // X' = X * s^2
        FieldElement x = X.Mul(in s2);

        // Y' = Y * s^3
        FieldElement y = Y.Mul(in s3);

        // Z' = Z * s
        FieldElement z = Z.Mul(in s);

        return new GroupElementJacobian(x, y, z);
    }

    /// <inheritdoc />
    public override string ToString()
    {
        if (IsInfinity)
            return "GroupElementJacobian(Infinity)";
        return $"GroupElementJacobian(X={X}, Y={Y}, Z={Z})";
    }
}
