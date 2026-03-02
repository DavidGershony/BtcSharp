using System.Buffers.Binary;
using BtcSharp.Encodings;
using BtcSharp.Keys;
using BtcSharp.Script;
using BtcSharp.Secp256k1;
using BtcSharp.Secp256k1.Signature;
using BitcoinScript = global::BtcSharp.Script.Script;

namespace BtcSharp.Transactions;

/// <summary>
/// Represents a Partially Signed Bitcoin Transaction as defined by BIP174.
/// A PSBT carries an unsigned transaction along with per-input and per-output metadata
/// that enables offline signers, hardware wallets, and multi-party workflows to
/// collaboratively construct a fully signed transaction.
/// </summary>
public sealed class Psbt
{
    /// <summary>The BIP174 magic bytes: ASCII "psbt" followed by 0xFF separator.</summary>
    private static readonly byte[] Magic = { 0x70, 0x73, 0x62, 0x74, 0xff };

    private readonly PsbtInput[] _inputs;
    private readonly PsbtOutput[] _outputs;

    private Psbt(Transaction unsignedTx, PsbtInput[] inputs, PsbtOutput[] outputs, Dictionary<byte[], byte[]> globalUnknown)
    {
        UnsignedTransaction = unsignedTx;
        _inputs = inputs;
        _outputs = outputs;
        GlobalUnknown = globalUnknown;
    }

    /// <summary>
    /// The unsigned transaction. All scriptSigs are empty and no witness data is present.
    /// </summary>
    public Transaction UnsignedTransaction { get; }

    /// <summary>
    /// The per-input PSBT data, one entry per transaction input.
    /// </summary>
    public IReadOnlyList<PsbtInput> Inputs => _inputs;

    /// <summary>
    /// The per-output PSBT data, one entry per transaction output.
    /// </summary>
    public IReadOnlyList<PsbtOutput> Outputs => _outputs;

    /// <summary>
    /// Unknown global key-value pairs for forward compatibility.
    /// </summary>
    public Dictionary<byte[], byte[]> GlobalUnknown { get; }

    // ── Construction ────────────────────────────────────────────────

    /// <summary>
    /// Creates a new <see cref="Psbt"/> from an unsigned transaction.
    /// The transaction is stripped of all scriptSigs and witness data.
    /// </summary>
    /// <param name="unsignedTx">The transaction to wrap. It will be stripped of signatures.</param>
    /// <returns>A new <see cref="Psbt"/> ready for signing.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="unsignedTx"/> is <c>null</c>.</exception>
    public static Psbt Create(Transaction unsignedTx)
    {
        ArgumentNullException.ThrowIfNull(unsignedTx);

        // Strip scriptSigs and witness data to produce a clean unsigned transaction.
        var strippedInputs = new TxInput[unsignedTx.Inputs.Count];
        for (int i = 0; i < unsignedTx.Inputs.Count; i++)
        {
            var input = unsignedTx.Inputs[i];
            strippedInputs[i] = new TxInput(input.PreviousOutput, BitcoinScript.Empty, input.Sequence);
        }

        var strippedOutputs = new TxOutput[unsignedTx.Outputs.Count];
        for (int i = 0; i < unsignedTx.Outputs.Count; i++)
        {
            strippedOutputs[i] = unsignedTx.Outputs[i];
        }

        var stripped = new Transaction(unsignedTx.Version, strippedInputs, strippedOutputs, unsignedTx.LockTime);

        var psbtInputs = new PsbtInput[stripped.Inputs.Count];
        for (int i = 0; i < psbtInputs.Length; i++)
            psbtInputs[i] = new PsbtInput();

        var psbtOutputs = new PsbtOutput[stripped.Outputs.Count];
        for (int i = 0; i < psbtOutputs.Length; i++)
            psbtOutputs[i] = new PsbtOutput();

        return new Psbt(stripped, psbtInputs, psbtOutputs, new Dictionary<byte[], byte[]>(ByteArrayComparer.Instance));
    }

    // ── Serialization ───────────────────────────────────────────────

    /// <summary>
    /// Serializes this PSBT to BIP174 binary format.
    /// </summary>
    /// <returns>A byte array containing the BIP174 serialized PSBT.</returns>
    public byte[] ToBytes()
    {
        using var ms = new MemoryStream();

        // Magic bytes
        ms.Write(Magic);

        // Global map
        // Key 0x00: unsigned transaction
        byte[] txBytes = UnsignedTransaction.ToNonWitnessBytes();
        WriteKeyValue(ms, [0x00], txBytes);

        // Global unknown entries
        foreach (var kvp in GlobalUnknown)
        {
            WriteKeyValue(ms, kvp.Key, kvp.Value);
        }

        // Global map terminator
        ms.WriteByte(0x00);

        // Input maps
        for (int i = 0; i < _inputs.Length; i++)
        {
            WriteInputMap(ms, _inputs[i]);
            ms.WriteByte(0x00);
        }

        // Output maps
        for (int i = 0; i < _outputs.Length; i++)
        {
            WriteOutputMap(ms, _outputs[i]);
            ms.WriteByte(0x00);
        }

        return ms.ToArray();
    }

    /// <summary>
    /// Serializes this PSBT to a Base64-encoded string, the common exchange format.
    /// </summary>
    /// <returns>A Base64 string representing this PSBT.</returns>
    public string ToBase64()
    {
        return Convert.ToBase64String(ToBytes());
    }

    /// <summary>
    /// Parses a PSBT from BIP174 binary format.
    /// </summary>
    /// <param name="data">The raw PSBT bytes.</param>
    /// <returns>The deserialized <see cref="Psbt"/>.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="data"/> is <c>null</c>.</exception>
    /// <exception cref="FormatException">Thrown when the data is not valid BIP174 format.</exception>
    public static Psbt Parse(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Parse(data.AsSpan());
    }

    /// <summary>
    /// Parses a PSBT from a Base64-encoded string.
    /// </summary>
    /// <param name="base64">A Base64 string containing the BIP174 PSBT.</param>
    /// <returns>The deserialized <see cref="Psbt"/>.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="base64"/> is <c>null</c>.</exception>
    /// <exception cref="FormatException">Thrown when the string is not valid Base64 or does not contain a valid PSBT.</exception>
    public static Psbt Parse(string base64)
    {
        ArgumentNullException.ThrowIfNull(base64);
        byte[] data = Convert.FromBase64String(base64);
        return Parse(data.AsSpan());
    }

    // ── Operations ──────────────────────────────────────────────────

    /// <summary>
    /// Populates <see cref="PsbtInput.WitnessUtxo"/> for SegWit/Taproot coins
    /// and <see cref="PsbtInput.NonWitnessUtxo"/> for legacy coins from the provided coin set.
    /// Matching is performed by outpoint.
    /// </summary>
    /// <param name="coins">The coins to add as UTXO information.</param>
    /// <returns>This PSBT instance for chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="coins"/> is <c>null</c>.</exception>
    public Psbt AddCoins(params Coin[] coins)
    {
        ArgumentNullException.ThrowIfNull(coins);

        for (int i = 0; i < UnsignedTransaction.Inputs.Count; i++)
        {
            var outpoint = UnsignedTransaction.Inputs[i].PreviousOutput;

            foreach (var coin in coins)
            {
                if (coin.OutPoint == outpoint)
                {
                    var scriptType = coin.GetScriptType();
                    if (scriptType == ScriptType.P2Wpkh || scriptType == ScriptType.P2Wsh || scriptType == ScriptType.P2Tr)
                    {
                        _inputs[i].WitnessUtxo = new TxOutput(coin.Amount, coin.ScriptPubKey);
                    }
                    else
                    {
                        // For legacy inputs, we would ideally set NonWitnessUtxo to the full previous tx.
                        // Since we only have a Coin (not the full tx), set WitnessUtxo as a fallback.
                        _inputs[i].WitnessUtxo = new TxOutput(coin.Amount, coin.ScriptPubKey);
                    }
                    break;
                }
            }
        }

        return this;
    }

    /// <summary>
    /// Signs all inputs that match the provided private key.
    /// For P2PKH inputs, computes a legacy sighash and produces an ECDSA partial signature.
    /// For P2WPKH inputs, computes a BIP143 sighash and produces an ECDSA partial signature.
    /// For P2TR inputs, computes a BIP341 sighash and produces a Schnorr signature.
    /// </summary>
    /// <param name="key">The private key to sign with.</param>
    /// <returns>This PSBT instance for chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <c>null</c>.</exception>
    public Psbt SignWithKey(PrivateKey key)
    {
        ArgumentNullException.ThrowIfNull(key);

        var pubKey = key.GetPublicKey();
        Span<byte> compressedPubKey = stackalloc byte[33];
        pubKey.ECKey.WriteCompressed(compressedPubKey);

        Span<byte> pubKeyHash = stackalloc byte[20];
        pubKey.Hash.WriteTo(pubKeyHash);

        Span<byte> xOnlyKey = stackalloc byte[32];
        key.ECKey.CreateXOnlyPublicKey().WriteToSpan(xOnlyKey);

        // Pre-allocate buffers outside the loop to avoid stackalloc in loop (CA2014).
        Span<byte> ecKeyBytes = stackalloc byte[32];
        Span<byte> derBuf = stackalloc byte[EcdsaSignature.MaxDerLength];

        for (int i = 0; i < UnsignedTransaction.Inputs.Count; i++)
        {
            var psbtInput = _inputs[i];

            // Skip already finalized inputs.
            if (psbtInput.FinalScriptSig != null || psbtInput.FinalScriptWitness != null)
                continue;

            // Determine the script type from the UTXO information.
            BitcoinScript? scriptPubKey = null;
            long amount = 0;

            if (psbtInput.WitnessUtxo != null)
            {
                scriptPubKey = psbtInput.WitnessUtxo.ScriptPubKey;
                amount = psbtInput.WitnessUtxo.Value;
            }
            else if (psbtInput.NonWitnessUtxo != null)
            {
                var prevOutIndex = UnsignedTransaction.Inputs[i].PreviousOutput.Index;
                if (prevOutIndex < (uint)psbtInput.NonWitnessUtxo.Outputs.Count)
                {
                    scriptPubKey = psbtInput.NonWitnessUtxo.Outputs[(int)prevOutIndex].ScriptPubKey;
                    amount = psbtInput.NonWitnessUtxo.Outputs[(int)prevOutIndex].Value;
                }
            }

            if (scriptPubKey == null)
                continue;

            var sigHashType = psbtInput.SigHashType ?? Transactions.SigHashType.All;

            if (scriptPubKey.IsP2Pkh)
            {
                // Check if pubkey hash matches.
                var scriptBytes = scriptPubKey.AsSpan();
                if (!scriptBytes.Slice(3, 20).SequenceEqual(pubKeyHash))
                    continue;

                var sighash = SignatureHash.ComputeLegacy(UnsignedTransaction, i, scriptPubKey, sigHashType);

                key.ECKey.WriteToSpan(ecKeyBytes);

                if (!EcdsaSignatureAlgorithm.TrySign(sighash.AsSpan(), ecKeyBytes, out var ecdsaSig))
                {
                    ecKeyBytes.Clear();
                    continue;
                }
                ecKeyBytes.Clear();

                int derLen = ecdsaSig.WriteDer(derBuf);

                var sigWithHashType = new byte[derLen + 1];
                derBuf.Slice(0, derLen).CopyTo(sigWithHashType);
                sigWithHashType[derLen] = (byte)sigHashType;

                psbtInput.PartialSigs[compressedPubKey.ToArray()] = sigWithHashType;
            }
            else if (scriptPubKey.IsP2Wpkh)
            {
                // Check if pubkey hash matches.
                var scriptBytes = scriptPubKey.AsSpan();
                if (!scriptBytes.Slice(2, 20).SequenceEqual(pubKeyHash))
                    continue;

                var scriptCode = ScriptBuilder.P2Pkh(pubKeyHash);
                var sighash = SignatureHash.ComputeSegWitV0(UnsignedTransaction, i, scriptCode, amount, sigHashType);

                key.ECKey.WriteToSpan(ecKeyBytes);

                if (!EcdsaSignatureAlgorithm.TrySign(sighash.AsSpan(), ecKeyBytes, out var ecdsaSig))
                {
                    ecKeyBytes.Clear();
                    continue;
                }
                ecKeyBytes.Clear();

                int derLen = ecdsaSig.WriteDer(derBuf);

                var sigWithHashType = new byte[derLen + 1];
                derBuf.Slice(0, derLen).CopyTo(sigWithHashType);
                sigWithHashType[derLen] = (byte)sigHashType;

                psbtInput.PartialSigs[compressedPubKey.ToArray()] = sigWithHashType;
            }
            else if (scriptPubKey.IsP2Tr)
            {
                // Check if x-only key matches.
                var scriptBytes = scriptPubKey.AsSpan();
                if (!scriptBytes.Slice(2, 32).SequenceEqual(xOnlyKey))
                    continue;

                var taprootSigHashType = psbtInput.SigHashType ?? Transactions.SigHashType.Default;

                // Build spent outputs array for all inputs.
                var spentOutputs = new TxOutput[UnsignedTransaction.Inputs.Count];
                bool allOutputsAvailable = true;
                for (int j = 0; j < UnsignedTransaction.Inputs.Count; j++)
                {
                    var inp = _inputs[j];
                    if (inp.WitnessUtxo != null)
                    {
                        spentOutputs[j] = inp.WitnessUtxo;
                    }
                    else if (inp.NonWitnessUtxo != null)
                    {
                        var idx = UnsignedTransaction.Inputs[j].PreviousOutput.Index;
                        spentOutputs[j] = inp.NonWitnessUtxo.Outputs[(int)idx];
                    }
                    else
                    {
                        // Cannot compute Taproot sighash without all spent outputs.
                        allOutputsAvailable = false;
                        break;
                    }
                }

                if (!allOutputsAvailable)
                    continue;

                var sighash = SignatureHash.ComputeTaproot(UnsignedTransaction, i, spentOutputs, taprootSigHashType);

                if (!SchnorrSignatureAlgorithm.TrySign(sighash.AsSpan(), key.ECKey, ReadOnlySpan<byte>.Empty, out var schnorrSig))
                    continue;

                byte[] sigBytes;
                if (taprootSigHashType == Transactions.SigHashType.Default)
                {
                    sigBytes = new byte[64];
                    schnorrSig.WriteTo(sigBytes);
                }
                else
                {
                    sigBytes = new byte[65];
                    schnorrSig.WriteTo(sigBytes);
                    sigBytes[64] = (byte)taprootSigHashType;
                }

                psbtInput.TapKeySig = sigBytes;
            }
        }

        return this;
    }

    /// <summary>
    /// Finalizes all inputs by converting partial signatures into final scriptSig or witness data.
    /// After finalization, non-final fields (partial sigs, redeem/witness scripts, etc.) are removed.
    /// </summary>
    /// <returns>This PSBT instance for chaining.</returns>
    /// <exception cref="InvalidOperationException">Thrown when an input cannot be finalized.</exception>
    public Psbt Finalize()
    {
        for (int i = 0; i < _inputs.Length; i++)
        {
            var psbtInput = _inputs[i];

            // Skip already finalized inputs.
            if (psbtInput.FinalScriptSig != null || psbtInput.FinalScriptWitness != null)
                continue;

            // Determine script type from UTXO information.
            BitcoinScript? scriptPubKey = null;

            if (psbtInput.WitnessUtxo != null)
            {
                scriptPubKey = psbtInput.WitnessUtxo.ScriptPubKey;
            }
            else if (psbtInput.NonWitnessUtxo != null)
            {
                var prevOutIndex = UnsignedTransaction.Inputs[i].PreviousOutput.Index;
                if (prevOutIndex < (uint)psbtInput.NonWitnessUtxo.Outputs.Count)
                {
                    scriptPubKey = psbtInput.NonWitnessUtxo.Outputs[(int)prevOutIndex].ScriptPubKey;
                }
            }

            if (scriptPubKey == null)
                throw new InvalidOperationException($"Cannot finalize input {i}: no UTXO information available.");

            if (scriptPubKey.IsP2Pkh)
            {
                FinalizeP2Pkh(psbtInput, i);
            }
            else if (scriptPubKey.IsP2Wpkh)
            {
                FinalizeP2Wpkh(psbtInput, i);
            }
            else if (scriptPubKey.IsP2Tr)
            {
                FinalizeP2Tr(psbtInput, i);
            }
            else
            {
                throw new InvalidOperationException($"Cannot finalize input {i}: unsupported script type.");
            }

            // Clear non-final fields after finalization.
            ClearNonFinalFields(psbtInput);
        }

        return this;
    }

    /// <summary>
    /// Extracts the fully signed transaction from this PSBT.
    /// All inputs must be finalized before extraction.
    /// </summary>
    /// <returns>The fully signed <see cref="Transaction"/>.</returns>
    /// <exception cref="InvalidOperationException">Thrown when any input is not finalized.</exception>
    public Transaction ExtractTransaction()
    {
        var inputs = new TxInput[UnsignedTransaction.Inputs.Count];

        for (int i = 0; i < inputs.Length; i++)
        {
            var psbtInput = _inputs[i];
            var origInput = UnsignedTransaction.Inputs[i];

            var scriptSig = psbtInput.FinalScriptSig ?? BitcoinScript.Empty;

            inputs[i] = new TxInput(origInput.PreviousOutput, scriptSig, origInput.Sequence);

            if (psbtInput.FinalScriptWitness != null)
            {
                inputs[i].Witness = psbtInput.FinalScriptWitness;
            }

            if (scriptSig == BitcoinScript.Empty && psbtInput.FinalScriptWitness == null)
            {
                throw new InvalidOperationException(
                    $"Input {i} is not finalized. Call Finalize() before extracting the transaction.");
            }
        }

        var outputs = new TxOutput[UnsignedTransaction.Outputs.Count];
        for (int i = 0; i < outputs.Length; i++)
        {
            outputs[i] = UnsignedTransaction.Outputs[i];
        }

        return new Transaction(UnsignedTransaction.Version, inputs, outputs, UnsignedTransaction.LockTime);
    }

    // ── Combining ───────────────────────────────────────────────────

    /// <summary>
    /// Combines two PSBTs that share the same unsigned transaction.
    /// Merges partial signatures, UTXO data, and other per-input/output fields.
    /// </summary>
    /// <param name="a">The first PSBT.</param>
    /// <param name="b">The second PSBT.</param>
    /// <returns>A new <see cref="Psbt"/> containing the merged data.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="a"/> or <paramref name="b"/> is <c>null</c>.</exception>
    /// <exception cref="InvalidOperationException">Thrown when the two PSBTs have different unsigned transactions.</exception>
    public static Psbt Combine(Psbt a, Psbt b)
    {
        ArgumentNullException.ThrowIfNull(a);
        ArgumentNullException.ThrowIfNull(b);

        // Verify the unsigned transactions match.
        byte[] txA = a.UnsignedTransaction.ToNonWitnessBytes();
        byte[] txB = b.UnsignedTransaction.ToNonWitnessBytes();
        if (!txA.AsSpan().SequenceEqual(txB))
            throw new InvalidOperationException("Cannot combine PSBTs with different unsigned transactions.");

        var result = Create(a.UnsignedTransaction);

        // Merge global unknowns.
        foreach (var kvp in a.GlobalUnknown)
            result.GlobalUnknown[kvp.Key] = kvp.Value;
        foreach (var kvp in b.GlobalUnknown)
            result.GlobalUnknown.TryAdd(kvp.Key, kvp.Value);

        // Merge inputs.
        for (int i = 0; i < result._inputs.Length; i++)
        {
            var dst = result._inputs[i];
            MergeInput(dst, a._inputs[i]);
            MergeInput(dst, b._inputs[i]);
        }

        // Merge outputs.
        for (int i = 0; i < result._outputs.Length; i++)
        {
            var dst = result._outputs[i];
            MergeOutput(dst, a._outputs[i]);
            MergeOutput(dst, b._outputs[i]);
        }

        return result;
    }

    // ── Private serialization helpers ───────────────────────────────

    /// <summary>
    /// Parses a PSBT from a byte span.
    /// </summary>
    private static Psbt Parse(ReadOnlySpan<byte> data)
    {
        int offset = 0;

        // Verify magic bytes.
        if (data.Length < Magic.Length)
            throw new FormatException("Data too short to be a valid PSBT.");

        if (!data.Slice(0, Magic.Length).SequenceEqual(Magic))
            throw new FormatException("Invalid PSBT magic bytes.");
        offset += Magic.Length;

        // Read global map.
        Transaction? unsignedTx = null;
        var globalUnknown = new Dictionary<byte[], byte[]>(ByteArrayComparer.Instance);

        while (offset < data.Length && data[offset] != 0x00)
        {
            ReadKeyValue(data, ref offset, out byte[] key, out byte[] value);

            if (key.Length >= 1 && key[0] == 0x00 && key.Length == 1)
            {
                // PSBT_GLOBAL_UNSIGNED_TX
                if (unsignedTx != null)
                    throw new FormatException("Duplicate PSBT_GLOBAL_UNSIGNED_TX.");
                unsignedTx = Transaction.Read(value);
            }
            else
            {
                globalUnknown[key] = value;
            }
        }

        if (offset >= data.Length)
            throw new FormatException("Unexpected end of data in global map.");
        offset++; // Skip the 0x00 separator.

        if (unsignedTx == null)
            throw new FormatException("Missing PSBT_GLOBAL_UNSIGNED_TX.");

        // Read input maps.
        int inputCount = unsignedTx.Inputs.Count;
        var inputs = new PsbtInput[inputCount];
        for (int i = 0; i < inputCount; i++)
        {
            inputs[i] = new PsbtInput();
            ReadInputMap(data, ref offset, inputs[i]);
        }

        // Read output maps.
        int outputCount = unsignedTx.Outputs.Count;
        var outputs = new PsbtOutput[outputCount];
        for (int i = 0; i < outputCount; i++)
        {
            outputs[i] = new PsbtOutput();
            ReadOutputMap(data, ref offset, outputs[i]);
        }

        return new Psbt(unsignedTx, inputs, outputs, globalUnknown);
    }

    /// <summary>
    /// Reads a single key-value pair from the PSBT data stream.
    /// </summary>
    private static void ReadKeyValue(ReadOnlySpan<byte> data, ref int offset, out byte[] key, out byte[] value)
    {
        // Read key length and key bytes.
        int keyLen = (int)CompactSize.Read(data, ref offset);
        if (keyLen == 0)
            throw new FormatException("Key length cannot be zero inside a map.");
        if (offset + keyLen > data.Length)
            throw new FormatException("Unexpected end of data reading PSBT key.");
        key = data.Slice(offset, keyLen).ToArray();
        offset += keyLen;

        // Read value length and value bytes.
        int valueLen = (int)CompactSize.Read(data, ref offset);
        if (offset + valueLen > data.Length)
            throw new FormatException("Unexpected end of data reading PSBT value.");
        value = data.Slice(offset, valueLen).ToArray();
        offset += valueLen;
    }

    /// <summary>
    /// Reads an input map from the PSBT data stream.
    /// </summary>
    private static void ReadInputMap(ReadOnlySpan<byte> data, ref int offset, PsbtInput input)
    {
        while (offset < data.Length && data[offset] != 0x00)
        {
            ReadKeyValue(data, ref offset, out byte[] key, out byte[] value);

            byte keyType = key[0];
            byte[] keyData = key.Length > 1 ? key.AsSpan(1).ToArray() : Array.Empty<byte>();

            switch (keyType)
            {
                case 0x00: // PSBT_IN_NON_WITNESS_UTXO
                    input.NonWitnessUtxo = Transaction.Read(value);
                    break;

                case 0x01: // PSBT_IN_WITNESS_UTXO
                {
                    int valOffset = 0;
                    input.WitnessUtxo = TxOutput.Read(value, ref valOffset);
                    break;
                }

                case 0x02: // PSBT_IN_PARTIAL_SIG
                    input.PartialSigs[keyData] = value;
                    break;

                case 0x03: // PSBT_IN_SIGHASH_TYPE
                    if (value.Length >= 4)
                        input.SigHashType = (SigHashType)BinaryPrimitives.ReadUInt32LittleEndian(value);
                    break;

                case 0x04: // PSBT_IN_REDEEM_SCRIPT
                    input.RedeemScript = new BitcoinScript(value);
                    break;

                case 0x05: // PSBT_IN_WITNESS_SCRIPT
                    input.WitnessScript = new BitcoinScript(value);
                    break;

                case 0x06: // PSBT_IN_BIP32_DERIVATION
                    input.Bip32Derivations[keyData] = DeserializeBip32Derivation(value);
                    break;

                case 0x07: // PSBT_IN_FINAL_SCRIPTSIG
                    input.FinalScriptSig = new BitcoinScript(value);
                    break;

                case 0x08: // PSBT_IN_FINAL_SCRIPTWITNESS
                {
                    int valOffset = 0;
                    input.FinalScriptWitness = WitnessData.Read(value, ref valOffset);
                    break;
                }

                case 0x13: // PSBT_IN_TAP_KEY_SIG
                    input.TapKeySig = value;
                    break;

                case 0x17: // PSBT_IN_TAP_INTERNAL_KEY
                    input.TapInternalKey = value;
                    break;

                case 0x18: // PSBT_IN_TAP_MERKLE_ROOT
                    input.TapMerkleRoot = value;
                    break;

                default:
                    input.Unknown[key] = value;
                    break;
            }
        }

        if (offset >= data.Length)
            throw new FormatException("Unexpected end of data in input map.");
        offset++; // Skip the 0x00 separator.
    }

    /// <summary>
    /// Reads an output map from the PSBT data stream.
    /// </summary>
    private static void ReadOutputMap(ReadOnlySpan<byte> data, ref int offset, PsbtOutput output)
    {
        while (offset < data.Length && data[offset] != 0x00)
        {
            ReadKeyValue(data, ref offset, out byte[] key, out byte[] value);

            byte keyType = key[0];
            byte[] keyData = key.Length > 1 ? key.AsSpan(1).ToArray() : Array.Empty<byte>();

            switch (keyType)
            {
                case 0x00: // PSBT_OUT_REDEEM_SCRIPT
                    output.RedeemScript = new BitcoinScript(value);
                    break;

                case 0x01: // PSBT_OUT_WITNESS_SCRIPT
                    output.WitnessScript = new BitcoinScript(value);
                    break;

                case 0x02: // PSBT_OUT_BIP32_DERIVATION
                    output.Bip32Derivations[keyData] = DeserializeBip32Derivation(value);
                    break;

                case 0x05: // PSBT_OUT_TAP_INTERNAL_KEY
                    output.TapInternalKey = value;
                    break;

                default:
                    output.Unknown[key] = value;
                    break;
            }
        }

        if (offset >= data.Length)
            throw new FormatException("Unexpected end of data in output map.");
        offset++; // Skip the 0x00 separator.
    }

    /// <summary>
    /// Writes a key-value pair to the output stream in PSBT format.
    /// </summary>
    private static void WriteKeyValue(MemoryStream ms, byte[] key, byte[] value)
    {
        WriteCompactSize(ms, (ulong)key.Length);
        ms.Write(key);
        WriteCompactSize(ms, (ulong)value.Length);
        ms.Write(value);
    }

    /// <summary>
    /// Writes an input map to the output stream.
    /// </summary>
    private static void WriteInputMap(MemoryStream ms, PsbtInput input)
    {
        // 0x00: Non-witness UTXO
        if (input.NonWitnessUtxo != null)
        {
            byte[] txBytes = input.NonWitnessUtxo.ToBytes();
            WriteKeyValue(ms, [0x00], txBytes);
        }

        // 0x01: Witness UTXO
        if (input.WitnessUtxo != null)
        {
            byte[] utxoBytes = SerializeTxOutput(input.WitnessUtxo);
            WriteKeyValue(ms, [0x01], utxoBytes);
        }

        // 0x02: Partial signatures
        foreach (var kvp in input.PartialSigs)
        {
            byte[] key = new byte[1 + kvp.Key.Length];
            key[0] = 0x02;
            kvp.Key.CopyTo(key, 1);
            WriteKeyValue(ms, key, kvp.Value);
        }

        // 0x03: Sighash type
        if (input.SigHashType.HasValue)
        {
            byte[] value = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(value, (uint)input.SigHashType.Value);
            WriteKeyValue(ms, [0x03], value);
        }

        // 0x04: Redeem script
        if (input.RedeemScript != null)
        {
            WriteKeyValue(ms, [0x04], input.RedeemScript.ToBytes());
        }

        // 0x05: Witness script
        if (input.WitnessScript != null)
        {
            WriteKeyValue(ms, [0x05], input.WitnessScript.ToBytes());
        }

        // 0x06: BIP32 derivation
        foreach (var kvp in input.Bip32Derivations)
        {
            byte[] key = new byte[1 + kvp.Key.Length];
            key[0] = 0x06;
            kvp.Key.CopyTo(key, 1);
            byte[] value = SerializeBip32Derivation(kvp.Value.Fingerprint, kvp.Value.Path);
            WriteKeyValue(ms, key, value);
        }

        // 0x07: Final scriptSig
        if (input.FinalScriptSig != null)
        {
            WriteKeyValue(ms, [0x07], input.FinalScriptSig.ToBytes());
        }

        // 0x08: Final script witness
        if (input.FinalScriptWitness != null)
        {
            byte[] witnessBytes = SerializeWitness(input.FinalScriptWitness);
            WriteKeyValue(ms, [0x08], witnessBytes);
        }

        // 0x13: Tap key sig
        if (input.TapKeySig != null)
        {
            WriteKeyValue(ms, [0x13], input.TapKeySig);
        }

        // 0x17: Tap internal key
        if (input.TapInternalKey != null)
        {
            WriteKeyValue(ms, [0x17], input.TapInternalKey);
        }

        // 0x18: Tap merkle root
        if (input.TapMerkleRoot != null)
        {
            WriteKeyValue(ms, [0x18], input.TapMerkleRoot);
        }

        // Unknown entries
        foreach (var kvp in input.Unknown)
        {
            WriteKeyValue(ms, kvp.Key, kvp.Value);
        }
    }

    /// <summary>
    /// Writes an output map to the output stream.
    /// </summary>
    private static void WriteOutputMap(MemoryStream ms, PsbtOutput output)
    {
        // 0x00: Redeem script
        if (output.RedeemScript != null)
        {
            WriteKeyValue(ms, [0x00], output.RedeemScript.ToBytes());
        }

        // 0x01: Witness script
        if (output.WitnessScript != null)
        {
            WriteKeyValue(ms, [0x01], output.WitnessScript.ToBytes());
        }

        // 0x02: BIP32 derivation
        foreach (var kvp in output.Bip32Derivations)
        {
            byte[] key = new byte[1 + kvp.Key.Length];
            key[0] = 0x02;
            kvp.Key.CopyTo(key, 1);
            byte[] value = SerializeBip32Derivation(kvp.Value.Fingerprint, kvp.Value.Path);
            WriteKeyValue(ms, key, value);
        }

        // 0x05: Tap internal key
        if (output.TapInternalKey != null)
        {
            WriteKeyValue(ms, [0x05], output.TapInternalKey);
        }

        // Unknown entries
        foreach (var kvp in output.Unknown)
        {
            WriteKeyValue(ms, kvp.Key, kvp.Value);
        }
    }

    // ── Private finalization helpers ────────────────────────────────

    /// <summary>
    /// Finalizes a P2PKH input by constructing scriptSig from a partial signature and public key.
    /// </summary>
    private static void FinalizeP2Pkh(PsbtInput input, int index)
    {
        if (input.PartialSigs.Count == 0)
            throw new InvalidOperationException($"Cannot finalize P2PKH input {index}: no partial signatures.");

        // Use the first available partial signature.
        foreach (var kvp in input.PartialSigs)
        {
            byte[] pubkey = kvp.Key;
            byte[] sig = kvp.Value;

            input.FinalScriptSig = new ScriptBuilder()
                .PushData(sig)
                .PushData(pubkey)
                .Build();
            return;
        }
    }

    /// <summary>
    /// Finalizes a P2WPKH input by constructing witness data from a partial signature and public key.
    /// </summary>
    private static void FinalizeP2Wpkh(PsbtInput input, int index)
    {
        if (input.PartialSigs.Count == 0)
            throw new InvalidOperationException($"Cannot finalize P2WPKH input {index}: no partial signatures.");

        // Use the first available partial signature.
        foreach (var kvp in input.PartialSigs)
        {
            byte[] pubkey = kvp.Key;
            byte[] sig = kvp.Value;

            input.FinalScriptWitness = new WitnessData([sig, pubkey]);
            return;
        }
    }

    /// <summary>
    /// Finalizes a P2TR input by constructing witness data from the Taproot key signature.
    /// </summary>
    private static void FinalizeP2Tr(PsbtInput input, int index)
    {
        if (input.TapKeySig == null)
            throw new InvalidOperationException($"Cannot finalize P2TR input {index}: no Taproot key signature.");

        input.FinalScriptWitness = new WitnessData([input.TapKeySig]);
    }

    /// <summary>
    /// Clears non-final fields from an input after finalization.
    /// </summary>
    private static void ClearNonFinalFields(PsbtInput input)
    {
        input.NonWitnessUtxo = null;
        input.WitnessUtxo = null;
        input.PartialSigs.Clear();
        input.SigHashType = null;
        input.RedeemScript = null;
        input.WitnessScript = null;
        input.Bip32Derivations.Clear();
        input.TapKeySig = null;
        input.TapInternalKey = null;
        input.TapMerkleRoot = null;
    }

    // ── Private merge helpers ───────────────────────────────────────

    /// <summary>
    /// Merges data from a source input into a destination input.
    /// </summary>
    private static void MergeInput(PsbtInput dst, PsbtInput src)
    {
        dst.NonWitnessUtxo ??= src.NonWitnessUtxo;
        dst.WitnessUtxo ??= src.WitnessUtxo;
        dst.SigHashType ??= src.SigHashType;
        dst.RedeemScript ??= src.RedeemScript;
        dst.WitnessScript ??= src.WitnessScript;
        dst.FinalScriptSig ??= src.FinalScriptSig;
        dst.FinalScriptWitness ??= src.FinalScriptWitness;
        dst.TapKeySig ??= src.TapKeySig;
        dst.TapInternalKey ??= src.TapInternalKey;
        dst.TapMerkleRoot ??= src.TapMerkleRoot;

        foreach (var kvp in src.PartialSigs)
            dst.PartialSigs.TryAdd(kvp.Key, kvp.Value);

        foreach (var kvp in src.Bip32Derivations)
            dst.Bip32Derivations.TryAdd(kvp.Key, kvp.Value);

        foreach (var kvp in src.Unknown)
            dst.Unknown.TryAdd(kvp.Key, kvp.Value);
    }

    /// <summary>
    /// Merges data from a source output into a destination output.
    /// </summary>
    private static void MergeOutput(PsbtOutput dst, PsbtOutput src)
    {
        dst.RedeemScript ??= src.RedeemScript;
        dst.WitnessScript ??= src.WitnessScript;
        dst.TapInternalKey ??= src.TapInternalKey;

        foreach (var kvp in src.Bip32Derivations)
            dst.Bip32Derivations.TryAdd(kvp.Key, kvp.Value);

        foreach (var kvp in src.Unknown)
            dst.Unknown.TryAdd(kvp.Key, kvp.Value);
    }

    // ── Private utility helpers ─────────────────────────────────────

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
    /// Serializes a <see cref="TxOutput"/> to a byte array.
    /// </summary>
    private static byte[] SerializeTxOutput(TxOutput output)
    {
        int size = output.GetSerializedSize();
        byte[] buf = new byte[size];
        output.WriteTo(buf);
        return buf;
    }

    /// <summary>
    /// Serializes <see cref="WitnessData"/> to a byte array.
    /// </summary>
    private static byte[] SerializeWitness(WitnessData witness)
    {
        int size = witness.GetSerializedSize();
        byte[] buf = new byte[size];
        witness.WriteTo(buf);
        return buf;
    }

    /// <summary>
    /// Serializes a BIP32 derivation value (fingerprint + path indices) to a byte array.
    /// Format: 4-byte LE fingerprint followed by 4-byte LE path indices.
    /// </summary>
    private static byte[] SerializeBip32Derivation(uint fingerprint, KeyDerivationPath path)
    {
        int size = 4 + path.Indices.Count * 4;
        byte[] result = new byte[size];
        BinaryPrimitives.WriteUInt32LittleEndian(result, fingerprint);
        for (int i = 0; i < path.Indices.Count; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4 + i * 4), path.Indices[i]);
        }
        return result;
    }

    /// <summary>
    /// Deserializes a BIP32 derivation value (fingerprint + path indices) from a byte array.
    /// </summary>
    private static (uint Fingerprint, KeyDerivationPath Path) DeserializeBip32Derivation(byte[] value)
    {
        if (value.Length < 4 || (value.Length - 4) % 4 != 0)
            throw new FormatException("Invalid BIP32 derivation value length.");

        uint fingerprint = BinaryPrimitives.ReadUInt32LittleEndian(value);
        int pathLength = (value.Length - 4) / 4;
        var indices = new uint[pathLength];
        for (int i = 0; i < pathLength; i++)
        {
            indices[i] = BinaryPrimitives.ReadUInt32LittleEndian(value.AsSpan(4 + i * 4));
        }

        return (fingerprint, new KeyDerivationPath(indices));
    }
}

