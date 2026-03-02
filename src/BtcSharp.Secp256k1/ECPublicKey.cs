namespace BtcSharp.Secp256k1;

/// <summary>
/// An elliptic curve public key on the secp256k1 curve.
/// Stores the affine point and provides serialization in both compressed (33-byte) and
/// uncompressed (65-byte) SEC 1 formats.
/// </summary>
/// <remarks>
/// <para>
/// Compressed encoding uses the format: <c>02 || x</c> (even y) or <c>03 || x</c> (odd y),
/// where <c>x</c> is the 32-byte big-endian x-coordinate.
/// </para>
/// <para>
/// Uncompressed encoding uses the format: <c>04 || x || y</c>,
/// where both coordinates are 32-byte big-endian values.
/// </para>
/// <para>
/// The point at infinity is not a valid public key and will be rejected during construction.
/// </para>
/// </remarks>
public sealed class ECPublicKey : IEquatable<ECPublicKey>
{
    private readonly GroupElement _point;

    private ECPublicKey(in GroupElement point) { _point = point; }

    /// <summary>
    /// The underlying secp256k1 curve point in affine coordinates.
    /// </summary>
    public ref readonly GroupElement Point => ref _point;

    /// <summary>
    /// Creates an <see cref="ECPublicKey"/> from a validated <see cref="GroupElement"/>.
    /// </summary>
    /// <param name="point">A non-infinity point on the secp256k1 curve.</param>
    /// <returns>A new <see cref="ECPublicKey"/> wrapping the given point.</returns>
    /// <exception cref="ArgumentException">Thrown if <paramref name="point"/> is the point at infinity.</exception>
    public static ECPublicKey Create(in GroupElement point)
    {
        if (point.IsInfinity) throw new ArgumentException("Public key cannot be the point at infinity.", nameof(point));
        return new ECPublicKey(point);
    }

    /// <summary>
    /// Attempts to parse a public key from its SEC 1 encoding.
    /// </summary>
    /// <param name="data">Either 33 bytes (compressed: <c>02/03 || x</c>)
    /// or 65 bytes (uncompressed: <c>04 || x || y</c>).</param>
    /// <param name="publicKey">When this method returns true, contains the parsed public key;
    /// otherwise, null.</param>
    /// <returns>True if the data was a valid encoded public key; false otherwise.</returns>
    /// <remarks>
    /// For compressed keys, the y-coordinate is recovered from x by solving the curve equation
    /// <c>y^2 = x^3 + 7</c> and selecting the root with parity matching the prefix byte
    /// (<c>02</c> = even, <c>03</c> = odd).
    /// For uncompressed keys, both coordinates are parsed and the point is validated to be on the curve.
    /// </remarks>
    public static bool TryParse(ReadOnlySpan<byte> data, out ECPublicKey? publicKey)
    {
        publicKey = null;

        if (data.Length == 33 && (data[0] == 0x02 || data[0] == 0x03))
        {
            // Compressed: 02/03 || x
            bool yOdd = data[0] == 0x03;
            var x = FieldElement.Create(data.Slice(1, 32), out bool overflow);
            if (overflow) return false;

            var point = GroupElement.CreateXOnly(in x, yOdd);
            if (point.IsInfinity) return false;

            publicKey = new ECPublicKey(point);
            return true;
        }
        else if (data.Length == 65 && data[0] == 0x04)
        {
            // Uncompressed: 04 || x || y
            var x = FieldElement.Create(data.Slice(1, 32), out bool xOverflow);
            var y = FieldElement.Create(data.Slice(33, 32), out bool yOverflow);
            if (xOverflow || yOverflow) return false;

            var point = new GroupElement(x, y);
            if (!point.IsValidVariable()) return false;

            publicKey = new ECPublicKey(point);
            return true;
        }

        return false;
    }

    /// <summary>
    /// Writes the public key in 33-byte compressed SEC 1 format: <c>02/03 || x</c>.
    /// </summary>
    /// <param name="output">A span of at least 33 bytes to receive the compressed encoding.</param>
    public void WriteCompressed(Span<byte> output)
    {
        output[0] = _point.Y.IsOdd ? (byte)0x03 : (byte)0x02;
        _point.X.WriteTo(output.Slice(1, 32));
    }

    /// <summary>
    /// Writes the public key in 65-byte uncompressed SEC 1 format: <c>04 || x || y</c>.
    /// </summary>
    /// <param name="output">A span of at least 65 bytes to receive the uncompressed encoding.</param>
    public void WriteUncompressed(Span<byte> output)
    {
        output[0] = 0x04;
        _point.X.WriteTo(output.Slice(1, 32));
        _point.Y.WriteTo(output.Slice(33, 32));
    }

    /// <summary>
    /// Returns the public key as a 33-byte compressed byte array.
    /// </summary>
    /// <returns>A new 33-byte array in compressed SEC 1 format.</returns>
    public byte[] ToCompressedBytes()
    {
        var result = new byte[33];
        WriteCompressed(result);
        return result;
    }

    /// <summary>
    /// Converts this full public key to an x-only public key (BIP-340 / Taproot format).
    /// </summary>
    /// <param name="yWasOdd">Set to true if the original y-coordinate was odd.
    /// This information is needed for key tweaking operations (e.g., Taproot key path spending).</param>
    /// <returns>An <see cref="ECXOnlyPublicKey"/> containing only the x-coordinate.</returns>
    public ECXOnlyPublicKey ToXOnlyPublicKey(out bool yWasOdd)
    {
        return ECXOnlyPublicKey.Create(in _point, out yWasOdd);
    }

    /// <summary>
    /// Determines whether this public key equals another by comparing the underlying curve points.
    /// </summary>
    /// <param name="other">The other public key to compare.</param>
    /// <returns>True if both keys represent the same point on the curve.</returns>
    public bool Equals(ECPublicKey? other) => other is not null && _point.Equals(other._point);

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is ECPublicKey other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => _point.GetHashCode();

    /// <summary>Equality operator.</summary>
    public static bool operator ==(ECPublicKey? left, ECPublicKey? right) => left is null ? right is null : left.Equals(right);

    /// <summary>Inequality operator.</summary>
    public static bool operator !=(ECPublicKey? left, ECPublicKey? right) => !(left == right);
}
