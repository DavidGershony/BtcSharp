using System.Buffers.Binary;
using BtcSharp.Encodings;
using BitcoinScript = global::BtcSharp.Script.Script;

namespace BtcSharp.Transactions;

/// <summary>
/// Represents an input to a Bitcoin transaction, spending a previous output.
/// </summary>
public sealed class TxInput
{
    /// <summary>The default sequence number (0xFFFFFFFF), indicating no relative locktime and no RBF.</summary>
    public const uint DefaultSequence = 0xFFFFFFFF;

    /// <summary>If this flag is set in the sequence number, the relative locktime is disabled (BIP 68).</summary>
    public const uint SequenceLockTimeDisableFlag = 0x80000000;

    /// <summary>Mask for the relative locktime value in the sequence number (BIP 68).</summary>
    public const uint SequenceLockTimeMask = 0x0000FFFF;

    /// <summary>If this flag is set (and disable flag is not), the locktime is measured in 512-second intervals rather than blocks (BIP 68).</summary>
    public const uint SequenceLockTimeTypeFlag = 0x00400000;

    /// <summary>
    /// Reference to the output being spent.
    /// </summary>
    public OutPoint PreviousOutput { get; }

    /// <summary>
    /// The unlocking script (scriptSig).
    /// </summary>
    public BitcoinScript ScriptSig { get; }

    /// <summary>
    /// The sequence number (used for relative locktime, RBF signaling).
    /// </summary>
    public uint Sequence { get; }

    /// <summary>
    /// Witness data for SegWit inputs. Defaults to <see cref="WitnessData.Empty"/>.
    /// </summary>
    public WitnessData Witness { get; set; }

    /// <summary>
    /// Creates a new <see cref="TxInput"/>.
    /// </summary>
    /// <param name="previousOutput">The outpoint referencing the output being spent.</param>
    /// <param name="scriptSig">The unlocking script.</param>
    /// <param name="sequence">The sequence number.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="scriptSig"/> is <c>null</c>.</exception>
    public TxInput(OutPoint previousOutput, BitcoinScript scriptSig, uint sequence)
    {
        ArgumentNullException.ThrowIfNull(scriptSig);
        PreviousOutput = previousOutput;
        ScriptSig = scriptSig;
        Sequence = sequence;
        Witness = WitnessData.Empty;
    }

    /// <summary>
    /// Gets a value indicating whether RBF (replace-by-fee) is signaled.
    /// RBF is signaled when the sequence number is less than 0xFFFFFFFE (BIP 125).
    /// </summary>
    public bool IsRbfSignaled => Sequence < 0xFFFFFFFE;

    /// <summary>
    /// Gets the serialized size of this input in bytes (without witness data).
    /// </summary>
    /// <returns>The number of bytes needed to serialize this input.</returns>
    public int GetSerializedSize()
    {
        return OutPoint.SerializedSize
               + CompactSize.GetEncodedSize((ulong)ScriptSig.Length)
               + ScriptSig.Length
               + 4; // sequence
    }

    /// <summary>
    /// Writes this input to the destination span in Bitcoin wire format (without witness data).
    /// </summary>
    /// <param name="destination">A span large enough to hold the serialized input.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="destination"/> is too small.</exception>
    public void WriteTo(Span<byte> destination)
    {
        int offset = 0;

        PreviousOutput.WriteTo(destination);
        offset += OutPoint.SerializedSize;

        offset += CompactSize.Write(destination.Slice(offset), (ulong)ScriptSig.Length);

        ScriptSig.AsSpan().CopyTo(destination.Slice(offset));
        offset += ScriptSig.Length;

        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(offset), Sequence);
    }

    /// <summary>
    /// Reads an input from the data span, advancing the offset past the bytes consumed.
    /// Witness data is not read here; it is read separately during transaction deserialization.
    /// </summary>
    /// <param name="data">The source data.</param>
    /// <param name="offset">The current read position; advanced past the input data.</param>
    /// <returns>The deserialized <see cref="TxInput"/>.</returns>
    /// <exception cref="FormatException">Thrown when the data is malformed.</exception>
    public static TxInput Read(ReadOnlySpan<byte> data, ref int offset)
    {
        var prevOut = OutPoint.Read(data, ref offset);

        int scriptLen = (int)CompactSize.Read(data, ref offset);
        if (offset + scriptLen > data.Length)
            throw new FormatException("Unexpected end of data reading scriptSig.");
        var scriptSig = new BitcoinScript(data.Slice(offset, scriptLen));
        offset += scriptLen;

        if (offset + 4 > data.Length)
            throw new FormatException("Unexpected end of data reading sequence.");
        uint sequence = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset));
        offset += 4;

        return new TxInput(prevOut, scriptSig, sequence);
    }
}
