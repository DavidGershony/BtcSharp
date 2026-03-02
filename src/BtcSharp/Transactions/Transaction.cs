using System.Buffers.Binary;
using BtcSharp.Cryptography;
using BtcSharp.Encodings;

namespace BtcSharp.Transactions;

/// <summary>
/// Represents a Bitcoin transaction. Supports both legacy and SegWit (BIP144) formats.
/// </summary>
public sealed class Transaction
{
    /// <summary>
    /// The transaction version (typically 1 or 2).
    /// </summary>
    public int Version { get; }

    /// <summary>
    /// The transaction inputs.
    /// </summary>
    public IReadOnlyList<TxInput> Inputs { get; }

    /// <summary>
    /// The transaction outputs.
    /// </summary>
    public IReadOnlyList<TxOutput> Outputs { get; }

    /// <summary>
    /// The locktime value. If non-zero, the transaction is not valid until the specified
    /// block height (if less than 500,000,000) or Unix timestamp (if greater or equal).
    /// </summary>
    public uint LockTime { get; }

    /// <summary>
    /// Gets a value indicating whether this transaction has any witness data.
    /// </summary>
    public bool HasWitness { get; }

    /// <summary>
    /// Creates a new <see cref="Transaction"/>.
    /// </summary>
    /// <param name="version">The transaction version.</param>
    /// <param name="inputs">The transaction inputs (array is stored directly; do not modify after passing).</param>
    /// <param name="outputs">The transaction outputs (array is stored directly; do not modify after passing).</param>
    /// <param name="lockTime">The locktime value.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="inputs"/> or <paramref name="outputs"/> is <c>null</c>.</exception>
    public Transaction(int version, TxInput[] inputs, TxOutput[] outputs, uint lockTime)
    {
        ArgumentNullException.ThrowIfNull(inputs);
        ArgumentNullException.ThrowIfNull(outputs);
        Version = version;
        Inputs = inputs;
        Outputs = outputs;
        LockTime = lockTime;

        // Determine if any input has non-empty witness data.
        HasWitness = false;
        for (int i = 0; i < inputs.Length; i++)
        {
            if (!inputs[i].Witness.IsEmpty)
            {
                HasWitness = true;
                break;
            }
        }
    }

    /// <summary>
    /// Gets a value indicating whether this is a coinbase transaction.
    /// A coinbase transaction has exactly one input with a null outpoint.
    /// </summary>
    public bool IsCoinbase => Inputs.Count == 1 && Inputs[0].PreviousOutput.IsNull;

    /// <summary>
    /// Computes the transaction ID (txid).
    /// The txid is the double SHA-256 of the non-witness serialization, with the
    /// resulting 32 bytes reversed for display convention.
    /// </summary>
    /// <returns>The transaction ID as a <see cref="UInt256"/>.</returns>
    public UInt256 GetTxId()
    {
        byte[] nonWitnessBytes = ToNonWitnessBytes();
        Span<byte> hash = stackalloc byte[32];
        BitcoinHash.Hash256(nonWitnessBytes, hash);

        // Reverse bytes for display convention.
        Span<byte> reversed = stackalloc byte[32];
        for (int i = 0; i < 32; i++)
        {
            reversed[i] = hash[31 - i];
        }

        return new UInt256(reversed);
    }

    /// <summary>
    /// Computes the witness transaction ID (wtxid).
    /// The wtxid is the double SHA-256 of the full witness serialization, with the
    /// resulting 32 bytes reversed for display convention.
    /// For non-witness transactions, wtxid equals txid.
    /// </summary>
    /// <returns>The witness transaction ID as a <see cref="UInt256"/>.</returns>
    public UInt256 GetWtxId()
    {
        byte[] bytes = ToBytes();
        Span<byte> hash = stackalloc byte[32];
        BitcoinHash.Hash256(bytes, hash);

        // Reverse bytes for display convention.
        Span<byte> reversed = stackalloc byte[32];
        for (int i = 0; i < 32; i++)
        {
            reversed[i] = hash[31 - i];
        }

        return new UInt256(reversed);
    }

    /// <summary>
    /// Serializes the transaction in Bitcoin wire format (with witness data if present).
    /// </summary>
    /// <returns>A byte array containing the serialized transaction.</returns>
    public byte[] ToBytes()
    {
        var buffer = new byte[GetSerializedSize()];
        WriteTo(buffer);
        return buffer;
    }

    /// <summary>
    /// Serializes the transaction to the destination span (with witness data if present).
    /// </summary>
    /// <param name="destination">A span large enough to hold the serialized transaction.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="destination"/> is too small.</exception>
    public void WriteTo(Span<byte> destination)
    {
        int offset = 0;

        // Version
        BinaryPrimitives.WriteInt32LittleEndian(destination.Slice(offset), Version);
        offset += 4;

        if (HasWitness)
        {
            // Marker and flag
            destination[offset++] = 0x00;
            destination[offset++] = 0x01;
        }

        // Inputs
        offset += CompactSize.Write(destination.Slice(offset), (ulong)Inputs.Count);
        for (int i = 0; i < Inputs.Count; i++)
        {
            int inputSize = Inputs[i].GetSerializedSize();
            Inputs[i].WriteTo(destination.Slice(offset));
            offset += inputSize;
        }

        // Outputs
        offset += CompactSize.Write(destination.Slice(offset), (ulong)Outputs.Count);
        for (int i = 0; i < Outputs.Count; i++)
        {
            int outputSize = Outputs[i].GetSerializedSize();
            Outputs[i].WriteTo(destination.Slice(offset));
            offset += outputSize;
        }

        // Witness data (if present)
        if (HasWitness)
        {
            for (int i = 0; i < Inputs.Count; i++)
            {
                int witnessSize = Inputs[i].Witness.GetSerializedSize();
                Inputs[i].Witness.WriteTo(destination.Slice(offset));
                offset += witnessSize;
            }
        }

        // Locktime
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(offset), LockTime);
    }

    /// <summary>
    /// Gets the total serialized size of the transaction (with witness data if present).
    /// </summary>
    /// <returns>The number of bytes needed to serialize this transaction.</returns>
    public int GetSerializedSize()
    {
        int size = 4; // version

        if (HasWitness)
        {
            size += 2; // marker + flag
        }

        size += CompactSize.GetEncodedSize((ulong)Inputs.Count);
        for (int i = 0; i < Inputs.Count; i++)
        {
            size += Inputs[i].GetSerializedSize();
        }

        size += CompactSize.GetEncodedSize((ulong)Outputs.Count);
        for (int i = 0; i < Outputs.Count; i++)
        {
            size += Outputs[i].GetSerializedSize();
        }

        if (HasWitness)
        {
            for (int i = 0; i < Inputs.Count; i++)
            {
                size += Inputs[i].Witness.GetSerializedSize();
            }
        }

        size += 4; // locktime

        return size;
    }

    /// <summary>
    /// Serializes the transaction without witness data (used for txid computation).
    /// </summary>
    /// <returns>A byte array containing the non-witness serialization.</returns>
    public byte[] ToNonWitnessBytes()
    {
        int size = GetNonWitnessSize();
        var buffer = new byte[size];
        WriteNonWitnessTo(buffer);
        return buffer;
    }

    /// <summary>
    /// Deserializes a transaction from Bitcoin wire format.
    /// </summary>
    /// <param name="data">The raw transaction bytes.</param>
    /// <returns>The deserialized <see cref="Transaction"/>.</returns>
    /// <exception cref="FormatException">Thrown when the data is malformed.</exception>
    public static Transaction Read(ReadOnlySpan<byte> data)
    {
        int offset = 0;
        return Read(data, ref offset);
    }

    /// <summary>
    /// Deserializes a transaction from Bitcoin wire format, advancing the offset.
    /// </summary>
    /// <param name="data">The raw transaction bytes.</param>
    /// <param name="offset">The current read position; advanced past the transaction data.</param>
    /// <returns>The deserialized <see cref="Transaction"/>.</returns>
    /// <exception cref="FormatException">Thrown when the data is malformed.</exception>
    public static Transaction Read(ReadOnlySpan<byte> data, ref int offset)
    {
        if (offset + 4 > data.Length)
            throw new FormatException("Unexpected end of data reading transaction version.");

        int version = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(offset));
        offset += 4;

        // Check for SegWit marker (0x00) followed by flag (0x01).
        bool hasWitness = false;
        if (offset + 2 <= data.Length && data[offset] == 0x00 && data[offset + 1] == 0x01)
        {
            hasWitness = true;
            offset += 2;
        }

        // Read inputs
        int inputCount = (int)CompactSize.Read(data, ref offset);
        var inputs = new TxInput[inputCount];
        for (int i = 0; i < inputCount; i++)
        {
            inputs[i] = TxInput.Read(data, ref offset);
        }

        // Read outputs
        int outputCount = (int)CompactSize.Read(data, ref offset);
        var outputs = new TxOutput[outputCount];
        for (int i = 0; i < outputCount; i++)
        {
            outputs[i] = TxOutput.Read(data, ref offset);
        }

        // Read witness data if present
        if (hasWitness)
        {
            for (int i = 0; i < inputCount; i++)
            {
                inputs[i].Witness = WitnessData.Read(data, ref offset);
            }
        }

        // Read locktime
        if (offset + 4 > data.Length)
            throw new FormatException("Unexpected end of data reading locktime.");
        uint lockTime = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset));
        offset += 4;

        return new Transaction(version, inputs, outputs, lockTime);
    }

    /// <summary>
    /// Parses a transaction from a hexadecimal string.
    /// </summary>
    /// <param name="hex">A hex string representing the serialized transaction.</param>
    /// <returns>The parsed <see cref="Transaction"/>.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="hex"/> is <c>null</c>.</exception>
    /// <exception cref="FormatException">Thrown when <paramref name="hex"/> is not valid.</exception>
    public static Transaction Parse(string hex)
    {
        ArgumentNullException.ThrowIfNull(hex);
        byte[] data = HexEncoding.Decode(hex);
        return Read(data);
    }

    /// <summary>
    /// Tries to parse a transaction from a hexadecimal string.
    /// </summary>
    /// <param name="hex">A hex string representing the serialized transaction, or <c>null</c>.</param>
    /// <param name="result">When this method returns <c>true</c>, contains the parsed transaction.</param>
    /// <returns><c>true</c> if parsing succeeded; otherwise <c>false</c>.</returns>
    public static bool TryParse(string? hex, out Transaction? result)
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
    /// Returns the transaction as a lowercase hexadecimal string (wire format).
    /// </summary>
    /// <returns>A hex string of the serialized transaction.</returns>
    public override string ToString()
    {
        return HexEncoding.Encode(ToBytes());
    }

    /// <summary>
    /// Computes the transaction weight in weight units (BIP141).
    /// Weight = base_size * 3 + total_size, where base_size is the non-witness
    /// serialized size and total_size includes witness data.
    /// </summary>
    /// <returns>The transaction weight in weight units.</returns>
    public int GetWeight()
    {
        int baseSize = GetNonWitnessSize();
        int totalSize = GetSerializedSize();
        return baseSize * 3 + totalSize;
    }

    /// <summary>
    /// Computes the virtual size (vsize) for fee calculation (BIP141).
    /// VSize = ceil(Weight / 4).
    /// </summary>
    /// <returns>The virtual size in virtual bytes.</returns>
    public int GetVirtualSize()
    {
        int weight = GetWeight();
        return (weight + 3) / 4; // ceiling division
    }

    /// <summary>
    /// Gets the serialized size of the transaction without any witness data.
    /// </summary>
    private int GetNonWitnessSize()
    {
        int size = 4; // version

        size += CompactSize.GetEncodedSize((ulong)Inputs.Count);
        for (int i = 0; i < Inputs.Count; i++)
        {
            size += Inputs[i].GetSerializedSize();
        }

        size += CompactSize.GetEncodedSize((ulong)Outputs.Count);
        for (int i = 0; i < Outputs.Count; i++)
        {
            size += Outputs[i].GetSerializedSize();
        }

        size += 4; // locktime

        return size;
    }

    /// <summary>
    /// Writes the non-witness serialization to the destination span.
    /// </summary>
    private void WriteNonWitnessTo(Span<byte> destination)
    {
        int offset = 0;

        // Version
        BinaryPrimitives.WriteInt32LittleEndian(destination.Slice(offset), Version);
        offset += 4;

        // Inputs (no marker/flag)
        offset += CompactSize.Write(destination.Slice(offset), (ulong)Inputs.Count);
        for (int i = 0; i < Inputs.Count; i++)
        {
            int inputSize = Inputs[i].GetSerializedSize();
            Inputs[i].WriteTo(destination.Slice(offset));
            offset += inputSize;
        }

        // Outputs
        offset += CompactSize.Write(destination.Slice(offset), (ulong)Outputs.Count);
        for (int i = 0; i < Outputs.Count; i++)
        {
            int outputSize = Outputs[i].GetSerializedSize();
            Outputs[i].WriteTo(destination.Slice(offset));
            offset += outputSize;
        }

        // Locktime
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(offset), LockTime);
    }
}
