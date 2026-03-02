using BtcSharp.Keys;
using BtcSharp.Script;
using BtcSharp.Secp256k1;
using BtcSharp.Secp256k1.Signature;
using BitcoinScript = global::BtcSharp.Script.Script;

namespace BtcSharp.Transactions;

/// <summary>
/// Signs individual transaction inputs using the appropriate signature hash algorithm
/// based on the script type of the coin being spent.
/// Returns signing artifacts (scriptSig or witness data) without mutating the transaction.
/// </summary>
public static class TransactionSigner
{
    /// <summary>
    /// Signs a P2PKH input, returning the scriptSig to use.
    /// The scriptSig contains [DER-encoded signature + sighash byte] [compressed pubkey].
    /// </summary>
    /// <param name="unsignedTx">The unsigned transaction to sign.</param>
    /// <param name="inputIndex">The zero-based index of the input being signed.</param>
    /// <param name="coin">The coin (UTXO) being spent by this input.</param>
    /// <param name="privateKey">The private key corresponding to the pubkey hash in the coin's script.</param>
    /// <param name="sigHashType">The sighash type controlling which parts of the transaction are signed.</param>
    /// <returns>A <see cref="BitcoinScript"/> to be used as the scriptSig for the input.</returns>
    /// <exception cref="ArgumentNullException">Thrown when any argument is <c>null</c>.</exception>
    /// <exception cref="InvalidOperationException">Thrown when ECDSA signing fails.</exception>
    public static BitcoinScript SignP2Pkh(
        Transaction unsignedTx,
        int inputIndex,
        Coin coin,
        PrivateKey privateKey,
        SigHashType sigHashType = SigHashType.All)
    {
        ArgumentNullException.ThrowIfNull(unsignedTx);
        ArgumentNullException.ThrowIfNull(coin);
        ArgumentNullException.ThrowIfNull(privateKey);

        // For P2PKH, the scriptCode is the coin's scriptPubKey itself.
        var scriptCode = coin.ScriptPubKey;

        // Compute the legacy sighash.
        var sighash = SignatureHash.ComputeLegacy(unsignedTx, inputIndex, scriptCode, sigHashType);

        // Sign with ECDSA.
        Span<byte> keyBytes = stackalloc byte[32];
        privateKey.ECKey.WriteToSpan(keyBytes);

        if (!EcdsaSignatureAlgorithm.TrySign(sighash.AsSpan(), keyBytes, out var ecdsaSig))
            throw new InvalidOperationException("ECDSA signing failed.");

        keyBytes.Clear();

        // Encode: DER signature + sighash type byte.
        Span<byte> derBuf = stackalloc byte[EcdsaSignature.MaxDerLength];
        int derLen = ecdsaSig.WriteDer(derBuf);

        var sigWithHashType = new byte[derLen + 1];
        derBuf.Slice(0, derLen).CopyTo(sigWithHashType);
        sigWithHashType[derLen] = (byte)sigHashType;

        // Get the compressed public key bytes.
        Span<byte> pubkeyBytes = stackalloc byte[33];
        privateKey.GetPublicKey().ECKey.WriteCompressed(pubkeyBytes);

        // Build the scriptSig: <sig+hashtype> <pubkey>
        return new ScriptBuilder()
            .PushData(sigWithHashType)
            .PushData(pubkeyBytes)
            .Build();
    }

    /// <summary>
    /// Signs a P2WPKH input, returning the witness data.
    /// The witness contains [DER-encoded signature + sighash byte] [compressed pubkey].
    /// The scriptSig remains empty for native SegWit.
    /// </summary>
    /// <param name="unsignedTx">The unsigned transaction to sign.</param>
    /// <param name="inputIndex">The zero-based index of the input being signed.</param>
    /// <param name="coin">The coin (UTXO) being spent by this input. Must be a P2WPKH coin.</param>
    /// <param name="privateKey">The private key corresponding to the pubkey hash in the witness program.</param>
    /// <param name="sigHashType">The sighash type controlling which parts of the transaction are signed.</param>
    /// <returns>A <see cref="WitnessData"/> to be set on the input.</returns>
    /// <exception cref="ArgumentNullException">Thrown when any argument is <c>null</c>.</exception>
    /// <exception cref="InvalidOperationException">Thrown when ECDSA signing fails.</exception>
    public static WitnessData SignP2Wpkh(
        Transaction unsignedTx,
        int inputIndex,
        Coin coin,
        PrivateKey privateKey,
        SigHashType sigHashType = SigHashType.All)
    {
        ArgumentNullException.ThrowIfNull(unsignedTx);
        ArgumentNullException.ThrowIfNull(coin);
        ArgumentNullException.ThrowIfNull(privateKey);

        // For P2WPKH, the scriptCode for BIP143 is:
        // OP_DUP OP_HASH160 <20-byte-hash> OP_EQUALVERIFY OP_CHECKSIG
        // Extract the 20-byte hash from the witness program: OP_0 <20-byte-hash>
        var witnessProgram = coin.ScriptPubKey.AsSpan();
        var pubKeyHash20 = witnessProgram.Slice(2, 20);
        var scriptCode = ScriptBuilder.P2Pkh(pubKeyHash20);

        // Compute the BIP143 SegWit v0 sighash.
        var sighash = SignatureHash.ComputeSegWitV0(unsignedTx, inputIndex, scriptCode, coin.Amount, sigHashType);

        // Sign with ECDSA.
        Span<byte> keyBytes = stackalloc byte[32];
        privateKey.ECKey.WriteToSpan(keyBytes);

        if (!EcdsaSignatureAlgorithm.TrySign(sighash.AsSpan(), keyBytes, out var ecdsaSig))
            throw new InvalidOperationException("ECDSA signing failed.");

        keyBytes.Clear();

        // Encode: DER signature + sighash type byte.
        Span<byte> derBuf = stackalloc byte[EcdsaSignature.MaxDerLength];
        int derLen = ecdsaSig.WriteDer(derBuf);

        var sigWithHashType = new byte[derLen + 1];
        derBuf.Slice(0, derLen).CopyTo(sigWithHashType);
        sigWithHashType[derLen] = (byte)sigHashType;

        // Get the compressed public key bytes.
        var pubkeyBytes = new byte[33];
        privateKey.GetPublicKey().ECKey.WriteCompressed(pubkeyBytes);

        // Witness: [sig+hashtype, pubkey]
        return new WitnessData(new[] { sigWithHashType, pubkeyBytes });
    }

    /// <summary>
    /// Signs a P2TR key path input, returning the witness data.
    /// The witness contains a 64-byte Schnorr signature for default sighash,
    /// or a 65-byte signature (with appended sighash byte) for non-default sighash types.
    /// </summary>
    /// <param name="unsignedTx">The unsigned transaction to sign.</param>
    /// <param name="inputIndex">The zero-based index of the input being signed.</param>
    /// <param name="allCoins">All coins being spent by the transaction, in input order.</param>
    /// <param name="privateKey">The private key for the Taproot output key.</param>
    /// <param name="sigHashType">The sighash type. Use <see cref="SigHashType.Default"/> for standard Taproot spending.</param>
    /// <returns>A <see cref="WitnessData"/> to be set on the input.</returns>
    /// <exception cref="ArgumentNullException">Thrown when any argument is <c>null</c>.</exception>
    /// <exception cref="InvalidOperationException">Thrown when Schnorr signing fails.</exception>
    public static WitnessData SignP2Tr(
        Transaction unsignedTx,
        int inputIndex,
        Coin[] allCoins,
        PrivateKey privateKey,
        SigHashType sigHashType = SigHashType.Default)
    {
        ArgumentNullException.ThrowIfNull(unsignedTx);
        ArgumentNullException.ThrowIfNull(allCoins);
        ArgumentNullException.ThrowIfNull(privateKey);

        // Convert coins to TxOutput[] for the Taproot sighash computation.
        var spentOutputs = new TxOutput[allCoins.Length];
        for (int i = 0; i < allCoins.Length; i++)
        {
            spentOutputs[i] = new TxOutput(allCoins[i].Amount, allCoins[i].ScriptPubKey);
        }

        // Compute the BIP341 Taproot sighash.
        var sighash = SignatureHash.ComputeTaproot(unsignedTx, inputIndex, spentOutputs, sigHashType);

        // Sign with Schnorr. Pass empty auxiliary randomness for deterministic signing.
        if (!SchnorrSignatureAlgorithm.TrySign(sighash.AsSpan(), privateKey.ECKey, ReadOnlySpan<byte>.Empty, out var schnorrSig))
            throw new InvalidOperationException("Schnorr signing failed.");

        // Encode the signature.
        byte[] sigBytes;
        if (sigHashType == SigHashType.Default)
        {
            // Default sighash: just 64 bytes.
            sigBytes = new byte[64];
            schnorrSig.WriteTo(sigBytes);
        }
        else
        {
            // Non-default: 64-byte signature + 1-byte sighash type.
            sigBytes = new byte[65];
            schnorrSig.WriteTo(sigBytes);
            sigBytes[64] = (byte)sigHashType;
        }

        // Witness: [schnorr_sig]
        return new WitnessData(new[] { sigBytes });
    }
}
