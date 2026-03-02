using System.Buffers.Binary;
using BtcSharp.Cryptography;
using BtcSharp.Encodings;

namespace BtcSharp.Transactions;

/// <summary>
/// Represents a reference to a specific output of a previous transaction.
/// Consists of a transaction hash and an output index.
/// </summary>
public readonly struct OutPoint : IEquatable<OutPoint>
{
    /// <summary>The null outpoint used in coinbase transactions.</summary>
    public static readonly OutPoint Null = new(UInt256.Zero, 0xFFFFFFFF);

    /// <summary>The hash of the referenced transaction (txid in internal byte order).</summary>
    public readonly UInt256 Hash;

    /// <summary>The zero-based index of the output in the referenced transaction.</summary>
    public readonly uint Index;

    /// <summary>
    /// Creates a new <see cref="OutPoint"/> referencing a specific output of a transaction.
    /// </summary>
    /// <param name="hash">The hash of the referenced transaction.</param>
    /// <param name="index">The zero-based index of the output.</param>
    public OutPoint(UInt256 hash, uint index)
    {
        Hash = hash;
        Index = index;
    }

    /// <summary>
    /// Gets a value indicating whether this is a null/coinbase outpoint
    /// (zero hash and index 0xFFFFFFFF).
    /// </summary>
    public bool IsNull => Hash.IsZero && Index == 0xFFFFFFFF;

    /// <summary>
    /// The serialized size of an outpoint in bytes (32-byte hash + 4-byte index).
    /// </summary>
    public static int SerializedSize => 36;

    /// <summary>
    /// Writes this outpoint to the destination span in Bitcoin wire format.
    /// </summary>
    /// <param name="destination">A span of at least 36 bytes.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="destination"/> is smaller than 36 bytes.</exception>
    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < SerializedSize)
            throw new ArgumentException($"Destination must be at least {SerializedSize} bytes.", nameof(destination));

        Hash.WriteTo(destination);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(32), Index);
    }

    /// <summary>
    /// Reads an outpoint from the data span, advancing the offset past the bytes consumed.
    /// </summary>
    /// <param name="data">The source data.</param>
    /// <param name="offset">The current read position; advanced by 36 bytes.</param>
    /// <returns>The deserialized <see cref="OutPoint"/>.</returns>
    /// <exception cref="FormatException">Thrown when there are not enough bytes remaining.</exception>
    public static OutPoint Read(ReadOnlySpan<byte> data, ref int offset)
    {
        if (offset + SerializedSize > data.Length)
            throw new FormatException("Unexpected end of data reading OutPoint.");

        var hash = new UInt256(data.Slice(offset, 32));
        offset += 32;

        uint index = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset));
        offset += 4;

        return new OutPoint(hash, index);
    }

    /// <inheritdoc/>
    public bool Equals(OutPoint other) => Hash == other.Hash && Index == other.Index;

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is OutPoint other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode() => HashCode.Combine(Hash, Index);

    /// <summary>Determines whether two <see cref="OutPoint"/> values are equal.</summary>
    public static bool operator ==(OutPoint left, OutPoint right) => left.Equals(right);

    /// <summary>Determines whether two <see cref="OutPoint"/> values are not equal.</summary>
    public static bool operator !=(OutPoint left, OutPoint right) => !left.Equals(right);

    /// <summary>
    /// Returns a string representation in the format "hash:index".
    /// </summary>
    public override string ToString() => $"{Hash}:{Index}";
}
