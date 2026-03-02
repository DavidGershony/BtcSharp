namespace BtcSharp.Secp256k1;

/// <summary>
/// An elliptic curve private key on the secp256k1 curve.
/// Wraps a 32-byte secret scalar value. Implements <see cref="IDisposable"/> to zeroize
/// the key material when no longer needed.
/// </summary>
/// <remarks>
/// <para>
/// The private key is a scalar value in the range [1, N-1] where N is the secp256k1 group order.
/// Zero and values >= N are rejected during construction.
/// </para>
/// <para>
/// When disposed, the internal byte array holding the key material is securely zeroed using
/// <see cref="System.Security.Cryptography.CryptographicOperations.ZeroMemory"/>.
/// After disposal, all methods that access the key material will throw <see cref="ObjectDisposedException"/>.
/// </para>
/// </remarks>
public sealed class ECPrivateKey : IDisposable, IEquatable<ECPrivateKey>
{
    private byte[] _keyData; // 32 bytes, mutable for zeroization
    private bool _disposed;

    private ECPrivateKey(byte[] keyData)
    {
        _keyData = keyData;
    }

    /// <summary>
    /// Attempts to create an <see cref="ECPrivateKey"/> from a 32-byte big-endian encoding.
    /// </summary>
    /// <param name="key32">Exactly 32 bytes representing the private key in big-endian byte order.</param>
    /// <param name="privateKey">When this method returns true, contains the created private key;
    /// otherwise, null.</param>
    /// <returns>True if the key was valid (in the range [1, N-1]); false if the input is the wrong
    /// length, is zero, or is >= N (the secp256k1 group order).</returns>
    public static bool TryCreate(ReadOnlySpan<byte> key32, out ECPrivateKey? privateKey)
    {
        privateKey = null;
        if (key32.Length != 32) return false;

        // Validate: must be in [1, N-1]
        var scalar = Scalar.Create(key32, out int overflow);
        if (overflow != 0 || scalar.IsZero) return false;

        var data = new byte[32];
        key32.CopyTo(data);
        privateKey = new ECPrivateKey(data);
        return true;
    }

    /// <summary>
    /// Creates an <see cref="ECPrivateKey"/> from a non-zero <see cref="Scalar"/> value.
    /// </summary>
    /// <param name="scalar">A non-zero scalar value in [1, N-1].</param>
    /// <returns>A new <see cref="ECPrivateKey"/> wrapping the scalar value.</returns>
    /// <exception cref="ArgumentException">Thrown if <paramref name="scalar"/> is zero.</exception>
    public static ECPrivateKey Create(in Scalar scalar)
    {
        if (scalar.IsZero) throw new ArgumentException("Private key cannot be zero.", nameof(scalar));
        var data = new byte[32];
        scalar.WriteTo(data);
        return new ECPrivateKey(data);
    }

    /// <summary>
    /// Gets the private key as a <see cref="Scalar"/> value.
    /// </summary>
    /// <returns>The scalar representation of this private key.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this key has been disposed.</exception>
    public Scalar ToScalar()
    {
        ThrowIfDisposed();
        return Scalar.Create(_keyData, out _);
    }

    /// <summary>
    /// Derives the corresponding compressed/uncompressed public key by computing
    /// the scalar multiplication of the private key with the generator point G.
    /// </summary>
    /// <returns>The <see cref="ECPublicKey"/> corresponding to this private key.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this key has been disposed.</exception>
    public ECPublicKey CreatePublicKey()
    {
        ThrowIfDisposed();
        var scalar = ToScalar();
        var point = Secp256k1Context.Instance.GeneratorMultiply(in scalar);
        return ECPublicKey.Create(in point);
    }

    /// <summary>
    /// Derives the x-only public key (BIP-340 / Taproot format) by computing
    /// the scalar multiplication and extracting only the x-coordinate.
    /// </summary>
    /// <returns>The <see cref="ECXOnlyPublicKey"/> corresponding to this private key.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this key has been disposed.</exception>
    public ECXOnlyPublicKey CreateXOnlyPublicKey()
    {
        ThrowIfDisposed();
        var scalar = ToScalar();
        var point = Secp256k1Context.Instance.GeneratorMultiply(in scalar);
        return ECXOnlyPublicKey.Create(in point, out _);
    }

    /// <summary>
    /// Writes the 32-byte big-endian private key to the given span.
    /// </summary>
    /// <param name="output">A span of at least 32 bytes to receive the key data.</param>
    /// <exception cref="ObjectDisposedException">Thrown if this key has been disposed.</exception>
    public void WriteToSpan(Span<byte> output)
    {
        ThrowIfDisposed();
        _keyData.CopyTo(output);
    }

    /// <summary>
    /// Returns a copy of the private key as a 32-byte big-endian array.
    /// </summary>
    /// <returns>A new 32-byte array containing the private key.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this key has been disposed.</exception>
    public byte[] ToBytes()
    {
        ThrowIfDisposed();
        return (byte[])_keyData.Clone();
    }

    /// <summary>
    /// Securely zeroizes the private key material. After disposal, any attempt
    /// to use the key will throw <see cref="ObjectDisposedException"/>.
    /// </summary>
    public void Dispose()
    {
        if (!_disposed)
        {
            if (_keyData != null)
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(_keyData);
            }
            _disposed = true;
        }
    }

    /// <summary>
    /// Throws <see cref="ObjectDisposedException"/> if this key has been disposed.
    /// </summary>
    private void ThrowIfDisposed()
    {
        if (_disposed) throw new ObjectDisposedException(nameof(ECPrivateKey));
    }

    /// <summary>
    /// Determines whether this private key equals another private key using constant-time comparison
    /// to prevent timing side-channel attacks.
    /// </summary>
    /// <param name="other">The other private key to compare.</param>
    /// <returns>True if both keys contain the same scalar value; false if either key is null or disposed.</returns>
    public bool Equals(ECPrivateKey? other)
    {
        if (other is null) return false;
        if (_disposed || other._disposed) return false;
        return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(_keyData, other._keyData);
    }

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is ECPrivateKey other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => _disposed ? 0 : HashCode.Combine(_keyData[0], _keyData[1], _keyData[2], _keyData[3]);

    /// <summary>Determines whether two <see cref="ECPrivateKey"/> instances are equal.</summary>
    public static bool operator ==(ECPrivateKey? left, ECPrivateKey? right)
    {
        if (left is null) return right is null;
        return left.Equals(right);
    }

    /// <summary>Determines whether two <see cref="ECPrivateKey"/> instances are not equal.</summary>
    public static bool operator !=(ECPrivateKey? left, ECPrivateKey? right) => !(left == right);
}
