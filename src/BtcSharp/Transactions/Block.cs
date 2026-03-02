using BtcSharp.Cryptography;
using BtcSharp.Encodings;

namespace BtcSharp.Transactions;

/// <summary>
/// Represents a Bitcoin block (header + transactions).
/// </summary>
public sealed class Block
{
    /// <summary>The block header.</summary>
    public BlockHeader Header { get; }

    /// <summary>The transactions in this block.</summary>
    public IReadOnlyList<Transaction> Transactions { get; }

    /// <summary>
    /// Creates a new <see cref="Block"/>.
    /// </summary>
    /// <param name="header">The block header.</param>
    /// <param name="transactions">The transactions in this block (array is stored directly; do not modify after passing).</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="header"/> or <paramref name="transactions"/> is <c>null</c>.</exception>
    public Block(BlockHeader header, Transaction[] transactions)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(transactions);
        Header = header;
        Transactions = transactions;
    }

    /// <summary>
    /// Computes the block hash (delegates to <see cref="BlockHeader.GetHash"/>).
    /// </summary>
    /// <returns>The block hash as a <see cref="UInt256"/>.</returns>
    public UInt256 GetHash() => Header.GetHash();

    /// <summary>
    /// Returns the block hash as a hex string in display order (delegates to <see cref="BlockHeader.GetHashString"/>).
    /// </summary>
    /// <returns>A 64-character lowercase hex string of the block hash in display order.</returns>
    public string GetHashString() => Header.GetHashString();

    /// <summary>
    /// Serializes the block to the destination span (header + CompactSize + transactions).
    /// </summary>
    /// <param name="destination">A span large enough to hold the serialized block.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="destination"/> is too small.</exception>
    public void WriteTo(Span<byte> destination)
    {
        int offset = 0;

        // Header
        Header.WriteTo(destination.Slice(offset));
        offset += BlockHeader.HeaderSize;

        // Transaction count
        offset += CompactSize.Write(destination.Slice(offset), (ulong)Transactions.Count);

        // Transactions
        for (int i = 0; i < Transactions.Count; i++)
        {
            int txSize = Transactions[i].GetSerializedSize();
            Transactions[i].WriteTo(destination.Slice(offset));
            offset += txSize;
        }
    }

    /// <summary>
    /// Serializes the block to a new byte array.
    /// </summary>
    /// <returns>A byte array containing the serialized block.</returns>
    public byte[] ToBytes()
    {
        var buffer = new byte[GetSerializedSize()];
        WriteTo(buffer);
        return buffer;
    }

    /// <summary>
    /// Gets the total serialized size of the block (header + CompactSize + transactions).
    /// </summary>
    /// <returns>The number of bytes needed to serialize this block.</returns>
    public int GetSerializedSize()
    {
        int size = BlockHeader.HeaderSize;
        size += CompactSize.GetEncodedSize((ulong)Transactions.Count);
        for (int i = 0; i < Transactions.Count; i++)
        {
            size += Transactions[i].GetSerializedSize();
        }
        return size;
    }

    /// <summary>
    /// Deserializes a block from Bitcoin wire format.
    /// </summary>
    /// <param name="data">The raw block bytes.</param>
    /// <returns>The deserialized <see cref="Block"/>.</returns>
    /// <exception cref="FormatException">Thrown when the data is malformed.</exception>
    public static Block Read(ReadOnlySpan<byte> data)
    {
        int offset = 0;
        return Read(data, ref offset);
    }

    /// <summary>
    /// Deserializes a block from Bitcoin wire format, advancing the offset.
    /// </summary>
    /// <param name="data">The raw block bytes.</param>
    /// <param name="offset">The current read position; advanced past the block data.</param>
    /// <returns>The deserialized <see cref="Block"/>.</returns>
    /// <exception cref="FormatException">Thrown when the data is malformed.</exception>
    public static Block Read(ReadOnlySpan<byte> data, ref int offset)
    {
        var header = BlockHeader.Read(data, ref offset);

        int txCount = (int)CompactSize.Read(data, ref offset);
        var transactions = new Transaction[txCount];
        for (int i = 0; i < txCount; i++)
        {
            transactions[i] = Transaction.Read(data, ref offset);
        }

        return new Block(header, transactions);
    }

    /// <summary>
    /// Parses a block from a hexadecimal string.
    /// </summary>
    /// <param name="hex">A hex string representing the serialized block.</param>
    /// <returns>The parsed <see cref="Block"/>.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="hex"/> is <c>null</c>.</exception>
    /// <exception cref="FormatException">Thrown when <paramref name="hex"/> is not valid.</exception>
    public static Block Parse(string hex)
    {
        ArgumentNullException.ThrowIfNull(hex);
        byte[] data = HexEncoding.Decode(hex);
        return Read(data);
    }

    /// <summary>
    /// Tries to parse a block from a hexadecimal string.
    /// </summary>
    /// <param name="hex">A hex string representing the serialized block, or <c>null</c>.</param>
    /// <param name="result">When this method returns <c>true</c>, contains the parsed block.</param>
    /// <returns><c>true</c> if parsing succeeded; otherwise <c>false</c>.</returns>
    public static bool TryParse(string? hex, out Block? result)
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
    /// Returns the block as a lowercase hexadecimal string (wire format).
    /// </summary>
    /// <returns>A hex string of the serialized block.</returns>
    public override string ToString()
    {
        return HexEncoding.Encode(ToBytes());
    }
}
