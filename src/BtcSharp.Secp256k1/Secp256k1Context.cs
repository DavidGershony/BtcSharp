// Copyright (c) BtcSharp contributors
// Ported from libsecp256k1 (MIT/Apache-2.0) via NBitcoin.Secp256k1

namespace BtcSharp.Secp256k1;

/// <summary>
/// Main context for secp256k1 elliptic curve operations.
/// Provides access to generator multiplication, arbitrary point multiplication,
/// and combined multiply-and-sum operations used in ECDSA verification.
/// <para>
/// This class is a singleton that lazily initializes the precomputed generator
/// multiplication table on first use. All public methods are safe to call from
/// multiple threads concurrently after initialization.
/// </para>
/// </summary>
public sealed class Secp256k1Context
{
    private static readonly Lazy<Secp256k1Context> s_instance = new(() => new Secp256k1Context());

    /// <summary>
    /// Gets the singleton context instance. The precomputed generator table
    /// is built on first access.
    /// </summary>
    public static Secp256k1Context Instance => s_instance.Value;

    /// <summary>
    /// The precomputed generator multiplication context used for fast <c>scalar * G</c>.
    /// </summary>
    private readonly GeneratorMultiplyContext _generatorContext;

    /// <summary>
    /// Initializes the context, which triggers precomputation of the generator table.
    /// </summary>
    private Secp256k1Context()
    {
        _generatorContext = GeneratorMultiplyContext.Instance;
    }

    /// <summary>
    /// The secp256k1 generator point G.
    /// <para>
    /// Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    /// </para>
    /// <para>
    /// Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
    /// </para>
    /// </summary>
    public static GroupElement Generator => GroupElement.G;

    /// <summary>
    /// Multiply the generator point G by a scalar: result = scalar * G.
    /// <para>
    /// This is optimized using a precomputed table of generator multiples,
    /// making it significantly faster than <see cref="Multiply"/> for the
    /// generator point. This is the primary operation used in ECDSA signing
    /// and public key derivation.
    /// </para>
    /// </summary>
    /// <param name="scalar">The scalar to multiply the generator by.</param>
    /// <returns>The resulting point <paramref name="scalar"/> * G in affine coordinates.</returns>
    public GroupElement GeneratorMultiply(in Scalar scalar)
    {
        return _generatorContext.Multiply(in scalar).ToAffine();
    }

    /// <summary>
    /// Multiply the generator point G by a scalar: result = scalar * G.
    /// Returns the result in Jacobian coordinates to avoid the cost of
    /// affine conversion when further group operations will follow.
    /// </summary>
    /// <param name="scalar">The scalar to multiply the generator by.</param>
    /// <returns>The resulting point <paramref name="scalar"/> * G in Jacobian coordinates.</returns>
    public GroupElementJacobian GeneratorMultiplyJacobian(in Scalar scalar)
    {
        return _generatorContext.Multiply(in scalar);
    }

    /// <summary>
    /// Multiply an arbitrary point by a scalar: result = scalar * point.
    /// <para>
    /// This uses a fixed-window signed-digit algorithm that is suitable for
    /// constant-time operations with secret scalars. It is slower than
    /// <see cref="GeneratorMultiply"/> because it cannot leverage precomputed tables.
    /// </para>
    /// </summary>
    /// <param name="point">The elliptic curve point to multiply.</param>
    /// <param name="scalar">The scalar to multiply by.</param>
    /// <returns>The resulting point <paramref name="scalar"/> * <paramref name="point"/> in affine coordinates.</returns>
    public static GroupElement Multiply(in GroupElement point, in Scalar scalar)
    {
        return EllipticCurveMultiplyContext.Multiply(in point, in scalar).ToAffine();
    }

    /// <summary>
    /// Multiply an arbitrary point by a scalar: result = scalar * point.
    /// Returns the result in Jacobian coordinates to avoid the cost of
    /// affine conversion when further group operations will follow.
    /// </summary>
    /// <param name="point">The elliptic curve point to multiply.</param>
    /// <param name="scalar">The scalar to multiply by.</param>
    /// <returns>The resulting point <paramref name="scalar"/> * <paramref name="point"/> in Jacobian coordinates.</returns>
    public static GroupElementJacobian MultiplyJacobian(in GroupElement point, in Scalar scalar)
    {
        return EllipticCurveMultiplyContext.Multiply(in point, in scalar);
    }

    /// <summary>
    /// Compute scalar1 * G + scalar2 * point.
    /// <para>
    /// This combined operation is the core of ECDSA signature verification,
    /// where <paramref name="scalar1"/> = <c>u1 = e * s^(-1) mod n</c> and
    /// <paramref name="scalar2"/> = <c>u2 = r * s^(-1) mod n</c>.
    /// </para>
    /// <para>
    /// The two multiplications are performed independently and then summed.
    /// The generator multiplication uses the precomputed table for speed.
    /// </para>
    /// </summary>
    /// <param name="scalar1">The scalar to multiply the generator G by.</param>
    /// <param name="point">The arbitrary point (e.g., the public key).</param>
    /// <param name="scalar2">The scalar to multiply <paramref name="point"/> by.</param>
    /// <returns>
    /// The resulting point <paramref name="scalar1"/> * G + <paramref name="scalar2"/> * <paramref name="point"/>
    /// in affine coordinates.
    /// </returns>
    public GroupElement MultiplySumGeneratorAndPoint(in Scalar scalar1, in GroupElement point, in Scalar scalar2)
    {
        GroupElementJacobian r1 = _generatorContext.Multiply(in scalar1);
        GroupElementJacobian r2 = EllipticCurveMultiplyContext.Multiply(in point, in scalar2);
        GroupElementJacobian sum = r1.AddVariable(in r2);
        return sum.ToAffine();
    }

    /// <summary>
    /// Compute scalar1 * G + scalar2 * point, returning the result in Jacobian coordinates.
    /// <para>
    /// This is the same as <see cref="MultiplySumGeneratorAndPoint"/> but avoids the final
    /// affine conversion, which is useful when additional group operations will follow.
    /// </para>
    /// </summary>
    /// <param name="scalar1">The scalar to multiply the generator G by.</param>
    /// <param name="point">The arbitrary point (e.g., the public key).</param>
    /// <param name="scalar2">The scalar to multiply <paramref name="point"/> by.</param>
    /// <returns>
    /// The resulting point <paramref name="scalar1"/> * G + <paramref name="scalar2"/> * <paramref name="point"/>
    /// in Jacobian coordinates.
    /// </returns>
    public GroupElementJacobian MultiplySumGeneratorAndPointJacobian(in Scalar scalar1, in GroupElement point, in Scalar scalar2)
    {
        GroupElementJacobian r1 = _generatorContext.Multiply(in scalar1);
        GroupElementJacobian r2 = EllipticCurveMultiplyContext.Multiply(in point, in scalar2);
        return r1.AddVariable(in r2);
    }
}
