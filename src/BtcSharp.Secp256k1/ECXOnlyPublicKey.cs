namespace BtcSharp.Secp256k1;

/// <summary>
/// An x-only elliptic curve public key for BIP-340 Schnorr signatures and Taproot.
/// Stores only the x-coordinate; the y-coordinate is implicitly even.
/// </summary>
/// <remarks>
/// <para>
/// BIP-340 specifies that public keys are represented as 32-byte x-only values.
/// When the full curve point is needed (e.g., for signature verification), the
/// y-coordinate is recovered by solving <c>y^2 = x^3 + 7</c> and selecting the
/// even root.
/// </para>
/// <para>
/// During construction from a full <see cref="GroupElement"/>, the
/// <see cref="Create(in GroupElement, out bool)"/> method reports whether the original
/// y-coordinate was odd. This parity information is needed for key tweaking
/// operations such as Taproot commitments (BIP-341).
/// </para>
/// </remarks>
public sealed class ECXOnlyPublicKey : IEquatable<ECXOnlyPublicKey>
{
    private readonly FieldElement _x;

    private ECXOnlyPublicKey(in FieldElement x) { _x = x; }

    /// <summary>
    /// Creates an <see cref="ECXOnlyPublicKey"/> from a <see cref="GroupElement"/>, extracting the x-coordinate.
    /// </summary>
    /// <param name="point">The curve point. Must not be the point at infinity.</param>
    /// <param name="yWasOdd">Set to true if the original y-coordinate was odd.
    /// This is needed for key tweaking operations (e.g., Taproot key path spending
    /// requires knowing the parity to determine whether to negate the tweak).</param>
    /// <returns>A new <see cref="ECXOnlyPublicKey"/> containing the x-coordinate of the point.</returns>
    /// <exception cref="ArgumentException">Thrown if <paramref name="point"/> is the point at infinity.</exception>
    public static ECXOnlyPublicKey Create(in GroupElement point, out bool yWasOdd)
    {
        if (point.IsInfinity) throw new ArgumentException("Cannot create x-only key from point at infinity.", nameof(point));
        yWasOdd = point.Y.IsOdd;
        return new ECXOnlyPublicKey(point.X);
    }

    /// <summary>
    /// Attempts to parse an <see cref="ECXOnlyPublicKey"/> from a 32-byte x-coordinate.
    /// </summary>
    /// <param name="x32">Exactly 32 bytes representing the x-coordinate in big-endian byte order.</param>
    /// <param name="publicKey">When this method returns true, contains the parsed x-only public key;
    /// otherwise, null.</param>
    /// <returns>True if the x-coordinate is valid (a valid field element with a corresponding point
    /// on the curve); false if the input is the wrong length, overflows the field modulus,
    /// or does not correspond to any point on the secp256k1 curve.</returns>
    public static bool TryParse(ReadOnlySpan<byte> x32, out ECXOnlyPublicKey? publicKey)
    {
        publicKey = null;
        if (x32.Length != 32) return false;

        var x = FieldElement.Create(x32, out bool overflow);
        if (overflow) return false;

        // Verify there exists a point with this x-coordinate
        // by attempting to recover y (choosing even parity)
        var point = GroupElement.CreateXOnly(in x, false);
        if (point.IsInfinity) return false;

        publicKey = new ECXOnlyPublicKey(x);
        return true;
    }

    /// <summary>
    /// Reconstructs the full <see cref="GroupElement"/> with the even y-coordinate.
    /// </summary>
    /// <returns>A <see cref="GroupElement"/> with the stored x-coordinate and the even y root.</returns>
    /// <remarks>
    /// Per BIP-340, x-only public keys always lift to the point with even y.
    /// If the original key had odd y, the caller must handle negation separately
    /// (e.g., using the <c>yWasOdd</c> output from <see cref="Create"/>).
    /// </remarks>
    public GroupElement ToGroupElement()
    {
        return GroupElement.CreateXOnly(in _x, false); // always even y
    }

    /// <summary>
    /// Writes the 32-byte big-endian x-coordinate to the given span.
    /// </summary>
    /// <param name="output">A span of at least 32 bytes to receive the x-coordinate.</param>
    public void WriteToSpan(Span<byte> output) => _x.WriteTo(output);

    /// <summary>
    /// Returns the x-coordinate as a 32-byte big-endian array.
    /// </summary>
    /// <returns>A new 32-byte array containing the x-coordinate.</returns>
    public byte[] ToBytes()
    {
        var result = new byte[32];
        WriteToSpan(result);
        return result;
    }

    /// <summary>
    /// Determines whether this x-only public key equals another by comparing the x-coordinates.
    /// </summary>
    /// <param name="other">The other x-only public key to compare.</param>
    /// <returns>True if both keys have the same x-coordinate.</returns>
    public bool Equals(ECXOnlyPublicKey? other) => other is not null && _x.Equals(other._x);

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is ECXOnlyPublicKey other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => _x.GetHashCode();

    /// <summary>Equality operator.</summary>
    public static bool operator ==(ECXOnlyPublicKey? left, ECXOnlyPublicKey? right) => left is null ? right is null : left.Equals(right);

    /// <summary>Inequality operator.</summary>
    public static bool operator !=(ECXOnlyPublicKey? left, ECXOnlyPublicKey? right) => !(left == right);
}
