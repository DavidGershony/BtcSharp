namespace BtcSharp.Secp256k1.Signature;

/// <summary>
/// A BIP-340 Schnorr signature consisting of a 32-byte R x-coordinate and a 32-byte s value.
/// Total: 64 bytes.
/// </summary>
public readonly struct SchnorrSignature : IEquatable<SchnorrSignature>
{
    private readonly byte[] _data; // 64 bytes: R.x (32) || s (32)

    private SchnorrSignature(byte[] data)
    {
        _data = data;
    }

    /// <summary>Parse a 64-byte Schnorr signature.</summary>
    /// <param name="sig64">A span of exactly 64 bytes containing the signature.</param>
    /// <param name="signature">When this method returns true, contains the parsed signature.</param>
    /// <returns>True if the signature was successfully parsed; false if the length is wrong
    /// or R.x is not a valid field element or s is not a valid scalar.</returns>
    public static bool TryParse(ReadOnlySpan<byte> sig64, out SchnorrSignature signature)
    {
        signature = default;
        if (sig64.Length != 64) return false;

        // Validate that R.x is a valid field element (< p)
        // and s is a valid scalar (< n)
        var rx = FieldElement.Create(sig64.Slice(0, 32), out bool feOverflow);
        if (feOverflow) return false;

        var s = Scalar.Create(sig64.Slice(32, 32), out int scOverflow);
        if (scOverflow != 0) return false;

        var data = new byte[64];
        sig64.CopyTo(data);
        signature = new SchnorrSignature(data);
        return true;
    }

    /// <summary>Create from raw r and s byte arrays (32 bytes each).</summary>
    /// <param name="r32">The 32-byte R.x component.</param>
    /// <param name="s32">The 32-byte s component.</param>
    /// <returns>A new <see cref="SchnorrSignature"/> containing the concatenated components.</returns>
    public static SchnorrSignature Create(ReadOnlySpan<byte> r32, ReadOnlySpan<byte> s32)
    {
        var data = new byte[64];
        r32.CopyTo(data);
        s32.CopyTo(data.AsSpan(32));
        return new SchnorrSignature(data);
    }

    /// <summary>The 64-byte signature data.</summary>
    public ReadOnlySpan<byte> Data => _data;

    /// <summary>The 32-byte R.x component.</summary>
    public ReadOnlySpan<byte> RBytes => _data.AsSpan(0, 32);

    /// <summary>The 32-byte s component.</summary>
    public ReadOnlySpan<byte> SBytes => _data.AsSpan(32, 32);

    /// <summary>Write the 64-byte signature to the given span.</summary>
    /// <param name="output">A span of at least 64 bytes to receive the signature data.</param>
    public void WriteTo(Span<byte> output) => _data.CopyTo(output);

    /// <summary>Return a copy of the signature as a 64-byte array.</summary>
    /// <returns>A new 64-byte array containing the signature.</returns>
    public byte[] ToBytes() => (byte[])_data.Clone();

    /// <summary>Determines whether this signature equals another signature by comparing all 64 bytes.</summary>
    /// <param name="other">The other signature to compare.</param>
    /// <returns>True if both signatures contain identical bytes.</returns>
    public bool Equals(SchnorrSignature other) => _data != null && other._data != null && _data.AsSpan().SequenceEqual(other._data);

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is SchnorrSignature other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode()
    {
        if (_data == null) return 0;
        var h = new HashCode();
        for (int i = 0; i < 8; i++) h.Add(BitConverter.ToInt64(_data, i * 8));
        return h.ToHashCode();
    }

    /// <summary>Equality operator.</summary>
    public static bool operator ==(SchnorrSignature left, SchnorrSignature right) => left.Equals(right);

    /// <summary>Inequality operator.</summary>
    public static bool operator !=(SchnorrSignature left, SchnorrSignature right) => !left.Equals(right);
}
