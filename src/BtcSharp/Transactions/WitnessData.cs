using BtcSharp.Encodings;

namespace BtcSharp.Transactions;

/// <summary>
/// Represents witness data for a single transaction input.
/// The witness consists of a stack of byte arrays.
/// </summary>
public sealed class WitnessData
{
    /// <summary>Empty witness (no items).</summary>
    public static readonly WitnessData Empty = new(Array.Empty<byte[]>());

    private readonly byte[][] _items;

    /// <summary>
    /// Creates a new <see cref="WitnessData"/> with the given stack items.
    /// The items array is copied defensively.
    /// </summary>
    /// <param name="items">The witness stack items.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="items"/> is <c>null</c>.</exception>
    public WitnessData(byte[][] items)
    {
        ArgumentNullException.ThrowIfNull(items);
        _items = new byte[items.Length][];
        for (int i = 0; i < items.Length; i++)
        {
            _items[i] = (byte[])items[i].Clone();
        }
    }

    /// <summary>
    /// The witness stack items.
    /// </summary>
    public IReadOnlyList<byte[]> Items => _items;

    /// <summary>
    /// The number of items in the witness stack.
    /// </summary>
    public int Count => _items.Length;

    /// <summary>
    /// Gets a value indicating whether this witness is empty (no items).
    /// </summary>
    public bool IsEmpty => _items.Length == 0;

    /// <summary>
    /// Gets the serialized size of this witness data in bytes.
    /// </summary>
    /// <returns>The number of bytes needed to serialize this witness data.</returns>
    public int GetSerializedSize()
    {
        int size = CompactSize.GetEncodedSize((ulong)_items.Length);
        for (int i = 0; i < _items.Length; i++)
        {
            size += CompactSize.GetEncodedSize((ulong)_items[i].Length);
            size += _items[i].Length;
        }
        return size;
    }

    /// <summary>
    /// Writes this witness data to the destination span in Bitcoin wire format.
    /// </summary>
    /// <param name="destination">A span large enough to hold the serialized witness data.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="destination"/> is too small.</exception>
    public void WriteTo(Span<byte> destination)
    {
        int offset = 0;
        offset += CompactSize.Write(destination.Slice(offset), (ulong)_items.Length);
        for (int i = 0; i < _items.Length; i++)
        {
            offset += CompactSize.Write(destination.Slice(offset), (ulong)_items[i].Length);
            _items[i].AsSpan().CopyTo(destination.Slice(offset));
            offset += _items[i].Length;
        }
    }

    /// <summary>
    /// Reads witness data from the data span, advancing the offset past the bytes consumed.
    /// </summary>
    /// <param name="data">The source data.</param>
    /// <param name="offset">The current read position; advanced past the witness data.</param>
    /// <returns>The deserialized <see cref="WitnessData"/>.</returns>
    /// <exception cref="FormatException">Thrown when the data is malformed.</exception>
    public static WitnessData Read(ReadOnlySpan<byte> data, ref int offset)
    {
        int itemCount = (int)CompactSize.Read(data, ref offset);
        var items = new byte[itemCount][];
        for (int i = 0; i < itemCount; i++)
        {
            int itemLen = (int)CompactSize.Read(data, ref offset);
            if (offset + itemLen > data.Length)
                throw new FormatException("Unexpected end of data reading witness item.");
            items[i] = data.Slice(offset, itemLen).ToArray();
            offset += itemLen;
        }
        return new WitnessData(items);
    }
}
