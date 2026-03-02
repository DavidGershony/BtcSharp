using System.Buffers.Binary;
using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BitcoinScript = global::BtcSharp.Script.Script;

namespace BtcSharp.Transactions;

/// <summary>
/// Static methods for computing Bitcoin signature hashes (sighashes) across all
/// script types: legacy (pre-SegWit), BIP143 SegWit v0, and BIP341 Taproot.
/// </summary>
public static class SignatureHash
{
    // ── Legacy signature hash (pre-SegWit) ───────────────────────

    /// <summary>
    /// Computes the legacy signature hash for signing the input at the given index.
    /// </summary>
    /// <param name="tx">The transaction to compute the hash for.</param>
    /// <param name="inputIndex">The zero-based index of the input being signed.</param>
    /// <param name="scriptCode">The script code (typically the previous output's scriptPubKey).</param>
    /// <param name="sigHashType">The sighash type controlling which parts of the transaction are signed.</param>
    /// <returns>A <see cref="UInt256"/> containing the double-SHA256 signature hash.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="tx"/> or <paramref name="scriptCode"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="inputIndex"/> is negative or beyond the input count.</exception>
    public static UInt256 ComputeLegacy(
        Transaction tx,
        int inputIndex,
        BitcoinScript scriptCode,
        SigHashType sigHashType)
    {
        ArgumentNullException.ThrowIfNull(tx);
        ArgumentNullException.ThrowIfNull(scriptCode);
        if (inputIndex < 0 || inputIndex >= tx.Inputs.Count)
            throw new ArgumentOutOfRangeException(nameof(inputIndex));

        var baseType = sigHashType.BaseType();
        bool anyoneCanPay = sigHashType.IsAnyoneCanPay();

        // SIGHASH_SINGLE bug: if inputIndex >= outputs count, return the special hash.
        if (baseType == SigHashType.Single && inputIndex >= tx.Outputs.Count)
        {
            Span<byte> one = stackalloc byte[32];
            one.Clear();
            one[0] = 0x01;
            return new UInt256(one);
        }

        // Serialize the modified transaction to a MemoryStream.
        using var ms = new MemoryStream();

        // Version (4 bytes LE)
        Span<byte> buf4 = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(buf4, tx.Version);
        ms.Write(buf4);

        // Determine which inputs to include.
        int inputCount = anyoneCanPay ? 1 : tx.Inputs.Count;

        // Write input count as CompactSize.
        WriteCompactSize(ms, (ulong)inputCount);

        Span<byte> outpointBuf = stackalloc byte[OutPoint.SerializedSize];
        for (int i = 0; i < tx.Inputs.Count; i++)
        {
            if (anyoneCanPay && i != inputIndex)
                continue;

            var input = tx.Inputs[i];

            // Outpoint (36 bytes)
            input.PreviousOutput.WriteTo(outpointBuf);
            ms.Write(outpointBuf);

            // ScriptSig: empty for all inputs except the one being signed.
            int actualInputIndex = anyoneCanPay ? inputIndex : i;
            if (actualInputIndex == inputIndex)
            {
                WriteCompactSizeAndData(ms, scriptCode.AsSpan());
            }
            else
            {
                // Empty script.
                WriteCompactSize(ms, 0);
            }

            // Sequence: for SIGHASH_NONE and SIGHASH_SINGLE, other inputs get sequence 0.
            uint sequence = input.Sequence;
            if ((baseType == SigHashType.None || baseType == SigHashType.Single) && actualInputIndex != inputIndex)
            {
                sequence = 0;
            }

            BinaryPrimitives.WriteUInt32LittleEndian(buf4, sequence);
            ms.Write(buf4);
        }

        // Outputs
        if (baseType == SigHashType.None)
        {
            // No outputs.
            WriteCompactSize(ms, 0);
        }
        else if (baseType == SigHashType.Single)
        {
            // Outputs up to inputIndex (inclusive). Outputs before inputIndex are blank.
            int outputCount = inputIndex + 1;
            WriteCompactSize(ms, (ulong)outputCount);

            Span<byte> buf8 = stackalloc byte[8];
            for (int i = 0; i < outputCount; i++)
            {
                if (i < inputIndex)
                {
                    // Blank output: value = -1 (0xFFFFFFFFFFFFFFFF), empty script.
                    BinaryPrimitives.WriteInt64LittleEndian(buf8, -1L);
                    ms.Write(buf8);
                    WriteCompactSize(ms, 0);
                }
                else
                {
                    // The actual output at inputIndex.
                    WriteOutput(ms, tx.Outputs[i]);
                }
            }
        }
        else
        {
            // SIGHASH_ALL: all outputs.
            WriteCompactSize(ms, (ulong)tx.Outputs.Count);
            for (int i = 0; i < tx.Outputs.Count; i++)
            {
                WriteOutput(ms, tx.Outputs[i]);
            }
        }

        // Locktime (4 bytes LE)
        BinaryPrimitives.WriteUInt32LittleEndian(buf4, tx.LockTime);
        ms.Write(buf4);

        // Sighash type (4 bytes LE)
        BinaryPrimitives.WriteUInt32LittleEndian(buf4, (uint)sigHashType);
        ms.Write(buf4);

        // Double SHA-256 the serialized data.
        byte[] preimage = ms.ToArray();
        return BitcoinHash.Hash256(preimage);
    }

    // ── BIP143 SegWit v0 signature hash ──────────────────────────

    /// <summary>
    /// Computes the BIP143 signature hash for SegWit v0 inputs (P2WPKH, P2WSH).
    /// </summary>
    /// <param name="tx">The transaction to compute the hash for.</param>
    /// <param name="inputIndex">The zero-based index of the input being signed.</param>
    /// <param name="scriptCode">The script code (for P2WPKH: OP_DUP OP_HASH160 &lt;20-byte-hash&gt; OP_EQUALVERIFY OP_CHECKSIG).</param>
    /// <param name="amount">The value in satoshis of the output being spent.</param>
    /// <param name="sigHashType">The sighash type.</param>
    /// <returns>A <see cref="UInt256"/> containing the double-SHA256 signature hash.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="tx"/> or <paramref name="scriptCode"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="inputIndex"/> is negative or beyond the input count.</exception>
    public static UInt256 ComputeSegWitV0(
        Transaction tx,
        int inputIndex,
        BitcoinScript scriptCode,
        long amount,
        SigHashType sigHashType)
    {
        ArgumentNullException.ThrowIfNull(tx);
        ArgumentNullException.ThrowIfNull(scriptCode);
        if (inputIndex < 0 || inputIndex >= tx.Inputs.Count)
            throw new ArgumentOutOfRangeException(nameof(inputIndex));

        var baseType = sigHashType.BaseType();
        bool anyoneCanPay = sigHashType.IsAnyoneCanPay();

        // 1. hashPrevouts
        UInt256 hashPrevouts;
        if (!anyoneCanPay)
        {
            using var ms = new MemoryStream();
            Span<byte> outBuf = stackalloc byte[OutPoint.SerializedSize];
            for (int i = 0; i < tx.Inputs.Count; i++)
            {
                tx.Inputs[i].PreviousOutput.WriteTo(outBuf);
                ms.Write(outBuf);
            }
            hashPrevouts = BitcoinHash.Hash256(ms.ToArray());
        }
        else
        {
            hashPrevouts = UInt256.Zero;
        }

        // 2. hashSequence
        UInt256 hashSequence;
        if (!anyoneCanPay && baseType == SigHashType.All)
        {
            using var ms = new MemoryStream();
            Span<byte> buf4 = stackalloc byte[4];
            for (int i = 0; i < tx.Inputs.Count; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(buf4, tx.Inputs[i].Sequence);
                ms.Write(buf4);
            }
            hashSequence = BitcoinHash.Hash256(ms.ToArray());
        }
        else
        {
            hashSequence = UInt256.Zero;
        }

        // 3. hashOutputs
        UInt256 hashOutputs;
        if (baseType == SigHashType.All)
        {
            using var ms = new MemoryStream();
            for (int i = 0; i < tx.Outputs.Count; i++)
            {
                WriteOutput(ms, tx.Outputs[i]);
            }
            hashOutputs = BitcoinHash.Hash256(ms.ToArray());
        }
        else if (baseType == SigHashType.Single && inputIndex < tx.Outputs.Count)
        {
            using var ms = new MemoryStream();
            WriteOutput(ms, tx.Outputs[inputIndex]);
            hashOutputs = BitcoinHash.Hash256(ms.ToArray());
        }
        else
        {
            hashOutputs = UInt256.Zero;
        }

        // Build the BIP143 preimage.
        // nVersion(4) + hashPrevouts(32) + hashSequence(32) + outpoint(36) +
        // scriptCode(varint+len) + value(8) + nSequence(4) + hashOutputs(32) +
        // nLocktime(4) + nHashType(4)
        int scriptCodeSerLen = CompactSize.GetEncodedSize((ulong)scriptCode.Length) + scriptCode.Length;
        int preimageLen = 4 + 32 + 32 + 36 + scriptCodeSerLen + 8 + 4 + 32 + 4 + 4;
        byte[] preimage = new byte[preimageLen];
        int offset = 0;

        // nVersion
        BinaryPrimitives.WriteInt32LittleEndian(preimage.AsSpan(offset), tx.Version);
        offset += 4;

        // hashPrevouts
        hashPrevouts.WriteTo(preimage.AsSpan(offset));
        offset += 32;

        // hashSequence
        hashSequence.WriteTo(preimage.AsSpan(offset));
        offset += 32;

        // outpoint being signed
        tx.Inputs[inputIndex].PreviousOutput.WriteTo(preimage.AsSpan(offset));
        offset += 36;

        // scriptCode (CompactSize-prefixed)
        offset += CompactSize.Write(preimage.AsSpan(offset), (ulong)scriptCode.Length);
        scriptCode.AsSpan().CopyTo(preimage.AsSpan(offset));
        offset += scriptCode.Length;

        // value
        BinaryPrimitives.WriteInt64LittleEndian(preimage.AsSpan(offset), amount);
        offset += 8;

        // nSequence
        BinaryPrimitives.WriteUInt32LittleEndian(preimage.AsSpan(offset), tx.Inputs[inputIndex].Sequence);
        offset += 4;

        // hashOutputs
        hashOutputs.WriteTo(preimage.AsSpan(offset));
        offset += 32;

        // nLocktime
        BinaryPrimitives.WriteUInt32LittleEndian(preimage.AsSpan(offset), tx.LockTime);
        offset += 4;

        // nHashType
        BinaryPrimitives.WriteUInt32LittleEndian(preimage.AsSpan(offset), (uint)sigHashType);

        return BitcoinHash.Hash256(preimage);
    }

    // ── BIP341 Taproot signature hash ────────────────────────────

    /// <summary>
    /// Computes the BIP341 Taproot signature hash for key path spending.
    /// </summary>
    /// <param name="tx">The transaction to compute the hash for.</param>
    /// <param name="inputIndex">The zero-based index of the input being signed.</param>
    /// <param name="spentOutputs">
    /// An array of <see cref="TxOutput"/> representing the outputs being spent by ALL inputs,
    /// ordered to match the inputs. Required for sha_amounts and sha_scriptpubkeys computation.
    /// </param>
    /// <param name="sigHashType">The sighash type. Use <see cref="SigHashType.Default"/> (0x00) for the standard Taproot sighash.</param>
    /// <returns>A <see cref="UInt256"/> containing the tagged signature hash.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="tx"/> or <paramref name="spentOutputs"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="spentOutputs"/> length does not match the input count.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="inputIndex"/> is out of range.</exception>
    public static UInt256 ComputeTaproot(
        Transaction tx,
        int inputIndex,
        TxOutput[] spentOutputs,
        SigHashType sigHashType)
    {
        return ComputeTaprootInternal(tx, inputIndex, spentOutputs, sigHashType, isScriptPath: false,
            tapLeafHash: default, keyVersion: 0, codeSeparatorPosition: 0);
    }

    /// <summary>
    /// Computes the BIP341 Taproot signature hash for script path (tapscript) spending.
    /// </summary>
    /// <param name="tx">The transaction to compute the hash for.</param>
    /// <param name="inputIndex">The zero-based index of the input being signed.</param>
    /// <param name="spentOutputs">
    /// An array of <see cref="TxOutput"/> representing the outputs being spent by ALL inputs.
    /// </param>
    /// <param name="sigHashType">The sighash type.</param>
    /// <param name="tapLeafHash">The tapleaf hash for the script being executed.</param>
    /// <param name="keyVersion">The key version (0x00 for the initial tapscript key version).</param>
    /// <param name="codeSeparatorPosition">
    /// The position of the last executed OP_CODESEPARATOR, or 0xFFFFFFFF if none has been executed.
    /// </param>
    /// <returns>A <see cref="UInt256"/> containing the tagged signature hash.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="tx"/> or <paramref name="spentOutputs"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="spentOutputs"/> length does not match the input count.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="inputIndex"/> is out of range.</exception>
    public static UInt256 ComputeTapscript(
        Transaction tx,
        int inputIndex,
        TxOutput[] spentOutputs,
        SigHashType sigHashType,
        UInt256 tapLeafHash,
        byte keyVersion,
        uint codeSeparatorPosition)
    {
        return ComputeTaprootInternal(tx, inputIndex, spentOutputs, sigHashType, isScriptPath: true,
            tapLeafHash, keyVersion, codeSeparatorPosition);
    }

    // ── Private helpers ──────────────────────────────────────────

    private static UInt256 ComputeTaprootInternal(
        Transaction tx,
        int inputIndex,
        TxOutput[] spentOutputs,
        SigHashType sigHashType,
        bool isScriptPath,
        UInt256 tapLeafHash,
        byte keyVersion,
        uint codeSeparatorPosition)
    {
        ArgumentNullException.ThrowIfNull(tx);
        ArgumentNullException.ThrowIfNull(spentOutputs);
        if (spentOutputs.Length != tx.Inputs.Count)
            throw new ArgumentException("spentOutputs length must match the number of transaction inputs.", nameof(spentOutputs));
        if (inputIndex < 0 || inputIndex >= tx.Inputs.Count)
            throw new ArgumentOutOfRangeException(nameof(inputIndex));

        // Treat Default (0x00) as All for the base type.
        var effectiveType = sigHashType == SigHashType.Default ? SigHashType.All : sigHashType;
        var baseType = effectiveType.BaseType();
        bool anyoneCanPay = effectiveType.IsAnyoneCanPay();

        using var ms = new MemoryStream();
        Span<byte> buf = stackalloc byte[36]; // reusable buffer

        // Epoch byte (0x00)
        ms.WriteByte(0x00);

        // sigHashType (1 byte) - the original value, not the effective one
        ms.WriteByte((byte)sigHashType);

        // nVersion (4 bytes LE)
        BinaryPrimitives.WriteInt32LittleEndian(buf, tx.Version);
        ms.Write(buf.Slice(0, 4));

        // nLocktime (4 bytes LE)
        BinaryPrimitives.WriteUInt32LittleEndian(buf, tx.LockTime);
        ms.Write(buf.Slice(0, 4));

        // If not ANYONECANPAY, include sha_prevouts, sha_amounts, sha_scriptpubkeys, sha_sequences
        if (!anyoneCanPay)
        {
            // sha_prevouts = SHA256(all outpoints)
            ms.Write(ComputeShaPrevouts(tx));

            // sha_amounts = SHA256(all input amounts as 8-byte LE)
            ms.Write(ComputeShaAmounts(spentOutputs));

            // sha_scriptpubkeys = SHA256(all input scriptPubKeys as CompactSize+bytes)
            ms.Write(ComputeShaScriptPubKeys(spentOutputs));

            // sha_sequences = SHA256(all input sequences as 4-byte LE)
            ms.Write(ComputeShaSequences(tx));
        }

        // If not NONE and not SINGLE: sha_outputs = SHA256(all outputs serialized)
        if (baseType != SigHashType.None && baseType != SigHashType.Single)
        {
            ms.Write(ComputeShaOutputs(tx));
        }

        // spend_type: bit 0 = annex present (we don't support annex, so 0), bit 1 = script path
        byte spendType = 0x00;
        if (isScriptPath) spendType |= 0x02;
        // Note: annex support would set bit 0 - not implemented.
        ms.WriteByte(spendType);

        // Input data
        if (!anyoneCanPay)
        {
            // input_index (4 bytes LE)
            BinaryPrimitives.WriteUInt32LittleEndian(buf, (uint)inputIndex);
            ms.Write(buf.Slice(0, 4));
        }
        else
        {
            // outpoint (36 bytes)
            tx.Inputs[inputIndex].PreviousOutput.WriteTo(buf);
            ms.Write(buf.Slice(0, 36));

            // amount (8 bytes LE)
            Span<byte> buf8 = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(buf8, spentOutputs[inputIndex].Value);
            ms.Write(buf8);

            // scriptPubKey (CompactSize + bytes)
            var spk = spentOutputs[inputIndex].ScriptPubKey;
            WriteCompactSizeAndData(ms, spk.AsSpan());

            // sequence (4 bytes LE)
            BinaryPrimitives.WriteUInt32LittleEndian(buf, tx.Inputs[inputIndex].Sequence);
            ms.Write(buf.Slice(0, 4));
        }

        // If SINGLE: sha_single_output = SHA256(output[inputIndex] serialized)
        if (baseType == SigHashType.Single)
        {
            if (inputIndex < tx.Outputs.Count)
            {
                ms.Write(ComputeShaSingleOutput(tx.Outputs[inputIndex]));
            }
        }

        // If script path: tapleaf_hash + key_version + codesep_pos
        if (isScriptPath)
        {
            Span<byte> leafBuf = stackalloc byte[32];
            tapLeafHash.WriteTo(leafBuf);
            ms.Write(leafBuf);

            ms.WriteByte(keyVersion);

            BinaryPrimitives.WriteUInt32LittleEndian(buf, codeSeparatorPosition);
            ms.Write(buf.Slice(0, 4));
        }

        // Compute TaggedHash("TapSighash", preimage)
        byte[] preimage = ms.ToArray();
        return BitcoinHash.TaggedHash("TapSighash", preimage);
    }

    /// <summary>
    /// Computes SHA256 of all input outpoints serialized (for Taproot sha_prevouts).
    /// </summary>
    private static byte[] ComputeShaPrevouts(Transaction tx)
    {
        using var ms = new MemoryStream();
        Span<byte> outBuf = stackalloc byte[OutPoint.SerializedSize];
        for (int i = 0; i < tx.Inputs.Count; i++)
        {
            tx.Inputs[i].PreviousOutput.WriteTo(outBuf);
            ms.Write(outBuf);
        }
        byte[] result = new byte[32];
        BitcoinHash.Sha256(ms.ToArray(), result);
        return result;
    }

    /// <summary>
    /// Computes SHA256 of all input amounts as 8-byte LE values (for Taproot sha_amounts).
    /// </summary>
    private static byte[] ComputeShaAmounts(TxOutput[] spentOutputs)
    {
        using var ms = new MemoryStream();
        Span<byte> buf8 = stackalloc byte[8];
        for (int i = 0; i < spentOutputs.Length; i++)
        {
            BinaryPrimitives.WriteInt64LittleEndian(buf8, spentOutputs[i].Value);
            ms.Write(buf8);
        }
        byte[] result = new byte[32];
        BitcoinHash.Sha256(ms.ToArray(), result);
        return result;
    }

    /// <summary>
    /// Computes SHA256 of all input scriptPubKeys as CompactSize + bytes (for Taproot sha_scriptpubkeys).
    /// </summary>
    private static byte[] ComputeShaScriptPubKeys(TxOutput[] spentOutputs)
    {
        using var ms = new MemoryStream();
        for (int i = 0; i < spentOutputs.Length; i++)
        {
            WriteCompactSizeAndData(ms, spentOutputs[i].ScriptPubKey.AsSpan());
        }
        byte[] result = new byte[32];
        BitcoinHash.Sha256(ms.ToArray(), result);
        return result;
    }

    /// <summary>
    /// Computes SHA256 of all input sequences as 4-byte LE values (for Taproot sha_sequences).
    /// </summary>
    private static byte[] ComputeShaSequences(Transaction tx)
    {
        using var ms = new MemoryStream();
        Span<byte> buf4 = stackalloc byte[4];
        for (int i = 0; i < tx.Inputs.Count; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(buf4, tx.Inputs[i].Sequence);
            ms.Write(buf4);
        }
        byte[] result = new byte[32];
        BitcoinHash.Sha256(ms.ToArray(), result);
        return result;
    }

    /// <summary>
    /// Computes SHA256 of all outputs serialized (for Taproot sha_outputs).
    /// </summary>
    private static byte[] ComputeShaOutputs(Transaction tx)
    {
        using var ms = new MemoryStream();
        for (int i = 0; i < tx.Outputs.Count; i++)
        {
            WriteOutput(ms, tx.Outputs[i]);
        }
        byte[] result = new byte[32];
        BitcoinHash.Sha256(ms.ToArray(), result);
        return result;
    }

    /// <summary>
    /// Computes SHA256 of a single output serialized (for Taproot sha_single_output).
    /// </summary>
    private static byte[] ComputeShaSingleOutput(TxOutput output)
    {
        using var ms = new MemoryStream();
        WriteOutput(ms, output);
        byte[] result = new byte[32];
        BitcoinHash.Sha256(ms.ToArray(), result);
        return result;
    }

    /// <summary>
    /// Writes a CompactSize integer to a MemoryStream.
    /// </summary>
    private static void WriteCompactSize(MemoryStream ms, ulong value)
    {
        Span<byte> buf = stackalloc byte[9];
        int written = CompactSize.Write(buf, value);
        ms.Write(buf.Slice(0, written));
    }

    /// <summary>
    /// Writes CompactSize-prefixed data to a MemoryStream.
    /// </summary>
    private static void WriteCompactSizeAndData(MemoryStream ms, ReadOnlySpan<byte> data)
    {
        WriteCompactSize(ms, (ulong)data.Length);
        ms.Write(data);
    }

    /// <summary>
    /// Writes a TxOutput to a MemoryStream in Bitcoin wire format.
    /// </summary>
    private static void WriteOutput(MemoryStream ms, TxOutput output)
    {
        int size = output.GetSerializedSize();
        byte[] buf = new byte[size];
        output.WriteTo(buf);
        ms.Write(buf);
    }
}
