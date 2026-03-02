using System.Buffers.Binary;
using BtcSharp.Encodings;
using BitcoinScript = global::BtcSharp.Script.Script;

namespace BtcSharp.Transactions;

/// <summary>
/// Represents an output of a Bitcoin transaction, locking value behind a script.
/// </summary>
public sealed class TxOutput
{
    /// <summary>
    /// The value in satoshis.
    /// </summary>
    public long Value { get; }

    /// <summary>
    /// The locking script (scriptPubKey).
    /// </summary>
    public BitcoinScript ScriptPubKey { get; }

    /// <summary>
    /// Creates a new <see cref="TxOutput"/>.
    /// </summary>
    /// <param name="value">The value in satoshis.</param>
    /// <param name="scriptPubKey">The locking script.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="scriptPubKey"/> is <c>null</c>.</exception>
    public TxOutput(long value, BitcoinScript scriptPubKey)
    {
        ArgumentNullException.ThrowIfNull(scriptPubKey);
        Value = value;
        ScriptPubKey = scriptPubKey;
    }

    /// <summary>
    /// Gets the serialized size of this output in bytes.
    /// </summary>
    /// <returns>The number of bytes needed to serialize this output.</returns>
    public int GetSerializedSize()
    {
        return 8 // value (int64 LE)
               + CompactSize.GetEncodedSize((ulong)ScriptPubKey.Length)
               + ScriptPubKey.Length;
    }

    /// <summary>
    /// Writes this output to the destination span in Bitcoin wire format.
    /// </summary>
    /// <param name="destination">A span large enough to hold the serialized output.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="destination"/> is too small.</exception>
    public void WriteTo(Span<byte> destination)
    {
        int offset = 0;

        BinaryPrimitives.WriteInt64LittleEndian(destination, Value);
        offset += 8;

        offset += CompactSize.Write(destination.Slice(offset), (ulong)ScriptPubKey.Length);

        ScriptPubKey.AsSpan().CopyTo(destination.Slice(offset));
    }

    /// <summary>
    /// Reads an output from the data span, advancing the offset past the bytes consumed.
    /// </summary>
    /// <param name="data">The source data.</param>
    /// <param name="offset">The current read position; advanced past the output data.</param>
    /// <returns>The deserialized <see cref="TxOutput"/>.</returns>
    /// <exception cref="FormatException">Thrown when the data is malformed.</exception>
    public static TxOutput Read(ReadOnlySpan<byte> data, ref int offset)
    {
        if (offset + 8 > data.Length)
            throw new FormatException("Unexpected end of data reading output value.");
        long value = BinaryPrimitives.ReadInt64LittleEndian(data.Slice(offset));
        offset += 8;

        int scriptLen = (int)CompactSize.Read(data, ref offset);
        if (offset + scriptLen > data.Length)
            throw new FormatException("Unexpected end of data reading scriptPubKey.");
        var scriptPubKey = new BitcoinScript(data.Slice(offset, scriptLen));
        offset += scriptLen;

        return new TxOutput(value, scriptPubKey);
    }
}
