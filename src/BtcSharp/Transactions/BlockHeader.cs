using System.Buffers.Binary;
using BtcSharp.Cryptography;
using BtcSharp.Encodings;

namespace BtcSharp.Transactions;

/// <summary>
/// Represents a Bitcoin block header (80 bytes).
/// </summary>
public sealed class BlockHeader
{
    /// <summary>The serialized size of a block header in bytes.</summary>
    public const int HeaderSize = 80;

    /// <summary>Block version number.</summary>
    public int Version { get; }

    /// <summary>Hash of the previous block header (internal byte order).</summary>
    public UInt256 PreviousBlockHash { get; }

    /// <summary>Merkle root hash of all transactions in the block.</summary>
    public UInt256 MerkleRoot { get; }

    /// <summary>Unix timestamp of the block.</summary>
    public uint Timestamp { get; }

    /// <summary>Compact representation of the target threshold (nBits).</summary>
    public uint Bits { get; }

    /// <summary>Nonce value used for proof of work.</summary>
    public uint Nonce { get; }

    /// <summary>
    /// Creates a new <see cref="BlockHeader"/>.
    /// </summary>
    /// <param name="version">The block version number.</param>
    /// <param name="previousBlockHash">The hash of the previous block header.</param>
    /// <param name="merkleRoot">The merkle root hash of all transactions.</param>
    /// <param name="timestamp">The Unix timestamp of the block.</param>
    /// <param name="bits">The compact target representation (nBits).</param>
    /// <param name="nonce">The nonce value used for proof of work.</param>
    public BlockHeader(int version, UInt256 previousBlockHash, UInt256 merkleRoot, uint timestamp, uint bits, uint nonce)
    {
        Version = version;
        PreviousBlockHash = previousBlockHash;
        MerkleRoot = merkleRoot;
        Timestamp = timestamp;
        Bits = bits;
        Nonce = nonce;
    }

    /// <summary>
    /// Serializes the block header to the destination span (80 bytes).
    /// </summary>
    /// <param name="destination">A span of at least 80 bytes.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="destination"/> is too small.</exception>
    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < HeaderSize)
            throw new ArgumentException($"Destination must be at least {HeaderSize} bytes.", nameof(destination));

        int offset = 0;

        BinaryPrimitives.WriteInt32LittleEndian(destination.Slice(offset), Version);
        offset += 4;

        PreviousBlockHash.WriteTo(destination.Slice(offset));
        offset += 32;

        MerkleRoot.WriteTo(destination.Slice(offset));
        offset += 32;

        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(offset), Timestamp);
        offset += 4;

        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(offset), Bits);
        offset += 4;

        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(offset), Nonce);
    }

    /// <summary>
    /// Serializes the block header to a new byte array (80 bytes).
    /// </summary>
    /// <returns>A byte array containing the serialized block header.</returns>
    public byte[] ToBytes()
    {
        var buffer = new byte[HeaderSize];
        WriteTo(buffer);
        return buffer;
    }

    /// <summary>
    /// Computes the block hash (double SHA-256 of the 80-byte header) in internal byte order.
    /// </summary>
    /// <returns>The block hash as a <see cref="UInt256"/>.</returns>
    public UInt256 GetHash()
    {
        Span<byte> headerBytes = stackalloc byte[HeaderSize];
        WriteTo(headerBytes);
        return BitcoinHash.Hash256(headerBytes);
    }

    /// <summary>
    /// Returns the block hash as a hex string in display order (reversed, as shown by block explorers).
    /// </summary>
    /// <returns>A 64-character lowercase hex string of the block hash in display order.</returns>
    public string GetHashString()
    {
        Span<byte> headerBytes = stackalloc byte[HeaderSize];
        WriteTo(headerBytes);

        Span<byte> hash = stackalloc byte[32];
        BitcoinHash.Hash256(headerBytes, hash);

        // Reverse for display convention.
        Span<byte> reversed = stackalloc byte[32];
        for (int i = 0; i < 32; i++)
        {
            reversed[i] = hash[31 - i];
        }

        return HexEncoding.Encode(reversed);
    }

    /// <summary>
    /// Decodes the nBits compact target representation to a full <see cref="UInt256"/> target value.
    /// </summary>
    /// <returns>The target threshold as a <see cref="UInt256"/>.</returns>
    /// <remarks>
    /// The nBits format uses the first byte as the exponent and the remaining 3 bytes as the mantissa.
    /// target = mantissa * 2^(8*(exponent-3))
    /// </remarks>
    public UInt256 GetTarget()
    {
        int exponent = (int)(Bits >> 24);
        uint mantissa = Bits & 0x007FFFFF;

        // If the sign bit (0x00800000) is set in the original nBits, the mantissa is negative.
        // Bitcoin Core treats negative targets as zero.
        if ((Bits & 0x00800000) != 0)
            return UInt256.Zero;

        if (exponent == 0)
            return UInt256.Zero;

        // Build the target as a 32-byte big-endian value, then store it.
        // target = mantissa << (8 * (exponent - 3))
        Span<byte> target = stackalloc byte[32];
        target.Clear();

        if (exponent <= 3)
        {
            // Mantissa shifted right
            int shift = 3 - exponent;
            mantissa >>= (8 * shift);
            if (mantissa == 0)
                return UInt256.Zero;

            // Place the mantissa at the end of the big-endian array (least significant position)
            target[29] = (byte)(mantissa >> 16);
            target[30] = (byte)(mantissa >> 8);
            target[31] = (byte)mantissa;
        }
        else
        {
            // The mantissa occupies 3 bytes starting at position (32 - exponent) in big-endian.
            int startPos = 32 - exponent;
            if (startPos >= 0 && startPos < 32)
                target[startPos] = (byte)(mantissa >> 16);
            if (startPos + 1 >= 0 && startPos + 1 < 32)
                target[startPos + 1] = (byte)(mantissa >> 8);
            if (startPos + 2 >= 0 && startPos + 2 < 32)
                target[startPos + 2] = (byte)mantissa;
        }

        // UInt256 stores bytes in the order read from the wire (little-endian byte order for the value).
        // We have big-endian bytes, so reverse them for UInt256.
        Span<byte> leTarget = stackalloc byte[32];
        for (int i = 0; i < 32; i++)
        {
            leTarget[i] = target[31 - i];
        }

        return new UInt256(leTarget);
    }

    /// <summary>
    /// Computes the mining difficulty as a ratio of the genesis block target to the current target.
    /// </summary>
    /// <returns>The difficulty as a <see cref="double"/>.</returns>
    /// <remarks>
    /// difficulty = genesis_target / current_target
    /// The genesis target corresponds to nBits = 0x1d00ffff.
    /// </remarks>
    public double GetDifficulty()
    {
        int exponent = (int)(Bits >> 24);
        uint mantissa = Bits & 0x00FFFFFF;

        if (mantissa == 0 || (Bits & 0x00800000) != 0)
            return 0.0;

        // Genesis nBits = 0x1d00ffff => exponent=0x1d(29), mantissa=0x00ffff(65535)
        // difficulty = (genesis_mantissa * 2^(8*(genesis_exp-3))) / (mantissa * 2^(8*(exp-3)))
        //            = (genesis_mantissa / mantissa) * 2^(8*(genesis_exp - exp))
        const int genesisExponent = 0x1D;
        const double genesisMantissa = 0x00FFFF;

        double diff = genesisMantissa / mantissa;
        int shift = 8 * (genesisExponent - exponent);
        diff *= Math.Pow(2.0, shift);

        return diff;
    }

    /// <summary>
    /// Gets the serialized size of the block header (always 80 bytes).
    /// </summary>
    /// <returns>The value 80.</returns>
    public int GetSerializedSize() => HeaderSize;

    /// <summary>
    /// Deserializes a block header from Bitcoin wire format.
    /// </summary>
    /// <param name="data">A span containing at least 80 bytes of block header data.</param>
    /// <returns>The deserialized <see cref="BlockHeader"/>.</returns>
    /// <exception cref="FormatException">Thrown when the data is too short.</exception>
    public static BlockHeader Read(ReadOnlySpan<byte> data)
    {
        int offset = 0;
        return Read(data, ref offset);
    }

    /// <summary>
    /// Deserializes a block header from Bitcoin wire format, advancing the offset.
    /// </summary>
    /// <param name="data">The raw data bytes.</param>
    /// <param name="offset">The current read position; advanced by 80 bytes.</param>
    /// <returns>The deserialized <see cref="BlockHeader"/>.</returns>
    /// <exception cref="FormatException">Thrown when there are not enough bytes remaining.</exception>
    public static BlockHeader Read(ReadOnlySpan<byte> data, ref int offset)
    {
        if (offset + HeaderSize > data.Length)
            throw new FormatException("Unexpected end of data reading block header.");

        int version = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(offset));
        offset += 4;

        var previousBlockHash = new UInt256(data.Slice(offset, 32));
        offset += 32;

        var merkleRoot = new UInt256(data.Slice(offset, 32));
        offset += 32;

        uint timestamp = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset));
        offset += 4;

        uint bits = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset));
        offset += 4;

        uint nonce = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset));
        offset += 4;

        return new BlockHeader(version, previousBlockHash, merkleRoot, timestamp, bits, nonce);
    }

    /// <summary>
    /// Parses a block header from a hexadecimal string (160 hex characters = 80 bytes).
    /// </summary>
    /// <param name="hex">A hex string representing the serialized block header.</param>
    /// <returns>The parsed <see cref="BlockHeader"/>.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="hex"/> is <c>null</c>.</exception>
    /// <exception cref="FormatException">Thrown when <paramref name="hex"/> is not valid.</exception>
    public static BlockHeader Parse(string hex)
    {
        ArgumentNullException.ThrowIfNull(hex);
        byte[] data = HexEncoding.Decode(hex);
        return Read(data);
    }

    /// <summary>
    /// Tries to parse a block header from a hexadecimal string.
    /// </summary>
    /// <param name="hex">A hex string representing the serialized block header, or <c>null</c>.</param>
    /// <param name="result">When this method returns <c>true</c>, contains the parsed block header.</param>
    /// <returns><c>true</c> if parsing succeeded; otherwise <c>false</c>.</returns>
    public static bool TryParse(string? hex, out BlockHeader? result)
    {
        result = null;
        if (hex is null) return false;

        try
        {
            byte[] data = HexEncoding.Decode(hex);
            result = Read(data);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Returns the block header as a lowercase hexadecimal string (160 characters).
    /// </summary>
    /// <returns>A hex string of the serialized block header.</returns>
    public override string ToString()
    {
        return HexEncoding.Encode(ToBytes());
    }
}
