using BtcSharp.Cryptography;
using BtcSharp.Keys;
using BtcSharp.Script;
using BtcSharp.Secp256k1;
using BtcSharp.Secp256k1.Signature;
using BtcSharp.Transactions;
using FluentAssertions;
using Xunit;
using BitcoinScript = global::BtcSharp.Script.Script;

namespace BtcSharp.Tests.Transactions;

public class TransactionSignerTests
{
    // ── Helper: create a deterministic private key ──────────────────

    /// <summary>
    /// Creates a private key from a simple integer seed (1-based).
    /// The seed is placed as a big-endian 32-byte value.
    /// </summary>
    private static PrivateKey CreateKey(int seed = 1)
    {
        var keyBytes = new byte[32];
        keyBytes[31] = (byte)seed;
        if (!PrivateKey.TryCreate(keyBytes, Network.Network.Main, compressed: true, out var key))
            throw new InvalidOperationException("Failed to create private key from seed.");
        return key!;
    }

    /// <summary>
    /// Creates a fake outpoint with a deterministic hash.
    /// </summary>
    private static OutPoint CreateFakeOutPoint(byte hashByte = 0xAA, uint index = 0)
    {
        var hashBytes = new byte[32];
        hashBytes[0] = hashByte;
        return new OutPoint(new UInt256(hashBytes), index);
    }

    // ── Coin.GetScriptType Tests ───────────────────────────────────

    [Fact]
    public void GetScriptType_P2Pkh_ReturnsP2Pkh()
    {
        using var key = CreateKey();
        var pubKey = key.GetPublicKey();
        Span<byte> hashBytes = stackalloc byte[20];
        pubKey.Hash.WriteTo(hashBytes);
        var script = ScriptBuilder.P2Pkh(hashBytes);
        var coin = new Coin(CreateFakeOutPoint(), 100_000, script);

        coin.GetScriptType().Should().Be(ScriptType.P2Pkh);
    }

    [Fact]
    public void GetScriptType_P2Wpkh_ReturnsP2Wpkh()
    {
        using var key = CreateKey();
        var pubKey = key.GetPublicKey();
        Span<byte> hashBytes = stackalloc byte[20];
        pubKey.Hash.WriteTo(hashBytes);
        var script = ScriptBuilder.P2Wpkh(hashBytes);
        var coin = new Coin(CreateFakeOutPoint(), 100_000, script);

        coin.GetScriptType().Should().Be(ScriptType.P2Wpkh);
    }

    [Fact]
    public void GetScriptType_P2Tr_ReturnsP2Tr()
    {
        using var key = CreateKey();
        var xOnlyPubKey = key.ECKey.CreateXOnlyPublicKey();
        Span<byte> xOnlyBytes = stackalloc byte[32];
        xOnlyPubKey.WriteToSpan(xOnlyBytes);
        var script = ScriptBuilder.P2Tr(xOnlyBytes);
        var coin = new Coin(CreateFakeOutPoint(), 100_000, script);

        coin.GetScriptType().Should().Be(ScriptType.P2Tr);
    }

    [Fact]
    public void GetScriptType_P2Sh_ReturnsP2Sh()
    {
        var scriptHash = new byte[20];
        scriptHash[0] = 0x01;
        var script = ScriptBuilder.P2Sh(scriptHash);
        var coin = new Coin(CreateFakeOutPoint(), 100_000, script);

        coin.GetScriptType().Should().Be(ScriptType.P2Sh);
    }

    [Fact]
    public void GetScriptType_P2Wsh_ReturnsP2Wsh()
    {
        var scriptHash = new byte[32];
        scriptHash[0] = 0x01;
        var script = ScriptBuilder.P2Wsh(scriptHash);
        var coin = new Coin(CreateFakeOutPoint(), 100_000, script);

        coin.GetScriptType().Should().Be(ScriptType.P2Wsh);
    }

    [Fact]
    public void GetScriptType_UnknownScript_ReturnsUnknown()
    {
        // An OP_RETURN script should be unknown for spending purposes.
        var script = ScriptBuilder.OpReturn(new byte[] { 0x01, 0x02 });
        var coin = new Coin(CreateFakeOutPoint(), 0, script);

        coin.GetScriptType().Should().Be(ScriptType.Unknown);
    }

    // ── Coin Constructor Tests ─────────────────────────────────────

    [Fact]
    public void Coin_FromTxOutput_SetsPropertiesCorrectly()
    {
        var hashBytes = new byte[32];
        hashBytes[0] = 0xBB;
        var txId = new UInt256(hashBytes);
        uint outputIndex = 2;
        var script = ScriptBuilder.P2Wpkh(new byte[20]);
        var txOutput = new TxOutput(50_000, script);

        var coin = new Coin(txId, outputIndex, txOutput);

        coin.OutPoint.Hash.Should().Be(txId);
        coin.OutPoint.Index.Should().Be(outputIndex);
        coin.Amount.Should().Be(50_000);
        coin.ScriptPubKey.Should().Be(script);
    }

    // ── P2PKH Signing Round-Trip ───────────────────────────────────

    [Fact]
    public void SignP2Pkh_ProducesValidSignature()
    {
        using var key = CreateKey();
        var pubKey = key.GetPublicKey();

        // Build P2PKH scriptPubKey for this key.
        Span<byte> pubKeyHashBytes = stackalloc byte[20];
        pubKey.Hash.WriteTo(pubKeyHashBytes);
        var scriptPubKey = ScriptBuilder.P2Pkh(pubKeyHashBytes);

        // Create a coin and an unsigned transaction.
        var coin = new Coin(CreateFakeOutPoint(), 100_000, scriptPubKey);

        var destScript = ScriptBuilder.P2Wpkh(new byte[20]); // arbitrary destination
        var unsignedTx = new Transaction(
            2,
            new[] { new TxInput(coin.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence) },
            new[] { new TxOutput(90_000, destScript) },
            0);

        // Sign.
        var scriptSig = TransactionSigner.SignP2Pkh(unsignedTx, 0, coin, key);

        // The scriptSig should not be empty.
        scriptSig.Length.Should().BeGreaterThan(0);

        // Verify the ECDSA signature by recomputing the sighash.
        var sighash = SignatureHash.ComputeLegacy(unsignedTx, 0, scriptPubKey, SigHashType.All);

        // Parse the scriptSig to extract the DER sig (without hash type byte) and verify.
        var scriptSigBytes = scriptSig.AsSpan();
        // First push: length byte, then DER+hashtype bytes
        int sigPushLen = scriptSigBytes[0];
        var sigWithHashType = scriptSigBytes.Slice(1, sigPushLen);
        var derSig = sigWithHashType.Slice(0, sigPushLen - 1); // strip the sighash type byte

        sigWithHashType[sigPushLen - 1].Should().Be((byte)SigHashType.All);

        EcdsaSignature.TryParse(derSig, out var parsedSig).Should().BeTrue();
        EcdsaSignatureAlgorithm.Verify(in parsedSig, sighash.AsSpan(), in pubKey.ECKey.Point)
            .Should().BeTrue("the ECDSA signature should verify against the computed sighash");
    }

    // ── P2WPKH Signing Round-Trip ──────────────────────────────────

    [Fact]
    public void SignP2Wpkh_ProducesValidWitness()
    {
        using var key = CreateKey();
        var pubKey = key.GetPublicKey();

        // Build P2WPKH scriptPubKey.
        Span<byte> pubKeyHashBytes = stackalloc byte[20];
        pubKey.Hash.WriteTo(pubKeyHashBytes);
        var scriptPubKey = ScriptBuilder.P2Wpkh(pubKeyHashBytes);

        // Create coin and unsigned transaction.
        var coin = new Coin(CreateFakeOutPoint(), 100_000, scriptPubKey);

        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = new Transaction(
            2,
            new[] { new TxInput(coin.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence) },
            new[] { new TxOutput(90_000, destScript) },
            0);

        // Sign.
        var witness = TransactionSigner.SignP2Wpkh(unsignedTx, 0, coin, key);

        // Witness should have exactly 2 items: [sig+hashtype, pubkey].
        witness.Items.Count.Should().Be(2);

        // The first witness item is DER signature + sighash byte.
        var sigItem = witness.Items[0];
        sigItem.Length.Should().BeGreaterThan(1);
        sigItem[^1].Should().Be((byte)SigHashType.All);

        // The second witness item is the 33-byte compressed pubkey.
        var pubkeyItem = witness.Items[1];
        pubkeyItem.Length.Should().Be(33);

        // Verify the ECDSA signature using BIP143 sighash.
        var scriptCode = ScriptBuilder.P2Pkh(pubKeyHashBytes);
        var sighash = SignatureHash.ComputeSegWitV0(unsignedTx, 0, scriptCode, coin.Amount, SigHashType.All);

        var derSig = sigItem.AsSpan(0, sigItem.Length - 1);
        EcdsaSignature.TryParse(derSig, out var parsedSig).Should().BeTrue();
        EcdsaSignatureAlgorithm.Verify(in parsedSig, sighash.AsSpan(), in pubKey.ECKey.Point)
            .Should().BeTrue("the ECDSA signature should verify against the BIP143 sighash");
    }

    // ── P2TR Signing Round-Trip ────────────────────────────────────

    [Fact]
    public void SignP2Tr_ProducesValidSchnorrSignature()
    {
        using var key = CreateKey();
        var xOnlyPubKey = key.ECKey.CreateXOnlyPublicKey();

        // Build P2TR scriptPubKey.
        Span<byte> xOnlyBytes = stackalloc byte[32];
        xOnlyPubKey.WriteToSpan(xOnlyBytes);
        var scriptPubKey = ScriptBuilder.P2Tr(xOnlyBytes);

        // Create coin and unsigned transaction.
        var coin = new Coin(CreateFakeOutPoint(), 100_000, scriptPubKey);
        var allCoins = new[] { coin };

        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = new Transaction(
            2,
            new[] { new TxInput(coin.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence) },
            new[] { new TxOutput(90_000, destScript) },
            0);

        // Sign with default sighash.
        var witness = TransactionSigner.SignP2Tr(unsignedTx, 0, allCoins, key, SigHashType.Default);

        // Witness should have exactly 1 item: the 64-byte Schnorr sig.
        witness.Items.Count.Should().Be(1);
        witness.Items[0].Length.Should().Be(64, "default sighash should produce a 64-byte Schnorr signature");

        // Verify the Schnorr signature.
        var spentOutputs = new[] { new TxOutput(coin.Amount, coin.ScriptPubKey) };
        var sighash = SignatureHash.ComputeTaproot(unsignedTx, 0, spentOutputs, SigHashType.Default);

        SchnorrSignature.TryParse(witness.Items[0], out var parsedSig).Should().BeTrue();
        SchnorrSignatureAlgorithm.Verify(in parsedSig, sighash.AsSpan(), in xOnlyPubKey)
            .Should().BeTrue("the Schnorr signature should verify against the BIP341 sighash");
    }

    [Fact]
    public void SignP2Tr_NonDefaultSigHash_ProducesSixtyFiveByteSig()
    {
        using var key = CreateKey();
        var xOnlyPubKey = key.ECKey.CreateXOnlyPublicKey();

        Span<byte> xOnlyBytes = stackalloc byte[32];
        xOnlyPubKey.WriteToSpan(xOnlyBytes);
        var scriptPubKey = ScriptBuilder.P2Tr(xOnlyBytes);

        var coin = new Coin(CreateFakeOutPoint(), 100_000, scriptPubKey);
        var allCoins = new[] { coin };

        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = new Transaction(
            2,
            new[] { new TxInput(coin.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence) },
            new[] { new TxOutput(90_000, destScript) },
            0);

        // Sign with SIGHASH_ALL (non-default for Taproot).
        var witness = TransactionSigner.SignP2Tr(unsignedTx, 0, allCoins, key, SigHashType.All);

        witness.Items.Count.Should().Be(1);
        witness.Items[0].Length.Should().Be(65, "non-default sighash should produce a 65-byte Schnorr signature");
        witness.Items[0][64].Should().Be((byte)SigHashType.All, "the last byte should be the sighash type");

        // Verify the Schnorr signature (the 64-byte portion).
        var spentOutputs = new[] { new TxOutput(coin.Amount, coin.ScriptPubKey) };
        var sighash = SignatureHash.ComputeTaproot(unsignedTx, 0, spentOutputs, SigHashType.All);

        SchnorrSignature.TryParse(witness.Items[0].AsSpan(0, 64), out var parsedSig).Should().BeTrue();
        SchnorrSignatureAlgorithm.Verify(in parsedSig, sighash.AsSpan(), in xOnlyPubKey)
            .Should().BeTrue("the Schnorr signature should verify against the BIP341 sighash");
    }

    // ── TransactionBuilder: Basic Build and Sign ───────────────────

    [Fact]
    public void TransactionBuilder_BuildAndSign_P2Wpkh_ProducesSignedTransaction()
    {
        using var key = CreateKey();
        var pubKey = key.GetPublicKey();

        Span<byte> hashBytes = stackalloc byte[20];
        pubKey.Hash.WriteTo(hashBytes);
        var inputScript = ScriptBuilder.P2Wpkh(hashBytes);
        var coin = new Coin(CreateFakeOutPoint(), 100_000, inputScript);

        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);

        var tx = new TransactionBuilder()
            .AddInput(coin)
            .AddOutput(90_000, destScript)
            .AddKey(key)
            .BuildAndSign();

        // The transaction should have witness data.
        tx.HasWitness.Should().BeTrue();
        tx.Inputs.Count.Should().Be(1);
        tx.Outputs.Count.Should().Be(1);

        // The witness should have 2 items (sig, pubkey).
        tx.Inputs[0].Witness.Items.Count.Should().Be(2);

        // Verify the signature is valid.
        var scriptCode = ScriptBuilder.P2Pkh(hashBytes);
        // Create unsigned version for sighash computation.
        var unsignedTx = new Transaction(
            tx.Version,
            new[] { new TxInput(coin.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence) },
            tx.Outputs.ToArray(),
            tx.LockTime);

        var sighash = SignatureHash.ComputeSegWitV0(unsignedTx, 0, scriptCode, coin.Amount, SigHashType.All);
        var sigItem = tx.Inputs[0].Witness.Items[0];
        var derSig = sigItem.AsSpan(0, sigItem.Length - 1);
        EcdsaSignature.TryParse(derSig, out var parsedSig).Should().BeTrue();
        EcdsaSignatureAlgorithm.Verify(in parsedSig, sighash.AsSpan(), in pubKey.ECKey.Point)
            .Should().BeTrue();
    }

    [Fact]
    public void TransactionBuilder_BuildAndSign_P2Pkh_ProducesSignedTransaction()
    {
        using var key = CreateKey();
        var pubKey = key.GetPublicKey();

        Span<byte> hashBytes = stackalloc byte[20];
        pubKey.Hash.WriteTo(hashBytes);
        var inputScript = ScriptBuilder.P2Pkh(hashBytes);
        var coin = new Coin(CreateFakeOutPoint(), 100_000, inputScript);

        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);

        var tx = new TransactionBuilder()
            .AddInput(coin)
            .AddOutput(90_000, destScript)
            .AddKey(key)
            .BuildAndSign();

        tx.Inputs.Count.Should().Be(1);
        tx.Outputs.Count.Should().Be(1);

        // The scriptSig should not be empty (P2PKH puts sig in scriptSig).
        tx.Inputs[0].ScriptSig.Length.Should().BeGreaterThan(0);
    }

    [Fact]
    public void TransactionBuilder_BuildAndSign_P2Tr_ProducesSignedTransaction()
    {
        using var key = CreateKey();
        var xOnlyPubKey = key.ECKey.CreateXOnlyPublicKey();

        Span<byte> xOnlyBytes = stackalloc byte[32];
        xOnlyPubKey.WriteToSpan(xOnlyBytes);
        var inputScript = ScriptBuilder.P2Tr(xOnlyBytes);
        var coin = new Coin(CreateFakeOutPoint(), 100_000, inputScript);

        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);

        var tx = new TransactionBuilder()
            .AddInput(coin)
            .AddOutput(90_000, destScript)
            .AddKey(key)
            .BuildAndSign();

        tx.HasWitness.Should().BeTrue();
        tx.Inputs.Count.Should().Be(1);
        tx.Inputs[0].Witness.Items.Count.Should().Be(1);

        // Default sighash: 64-byte Schnorr sig.
        tx.Inputs[0].Witness.Items[0].Length.Should().Be(64);
    }

    // ── TransactionBuilder: Change Calculation ─────────────────────

    [Fact]
    public void TransactionBuilder_WithChangeAndFeeRate_AddsChangeOutput()
    {
        using var key = CreateKey();
        var pubKey = key.GetPublicKey();

        Span<byte> hashBytes = stackalloc byte[20];
        pubKey.Hash.WriteTo(hashBytes);
        var inputScript = ScriptBuilder.P2Wpkh(hashBytes);
        var coin = new Coin(CreateFakeOutPoint(), 1_000_000, inputScript);

        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var changeScript = ScriptBuilder.P2Wpkh(hashBytes);

        var tx = new TransactionBuilder()
            .AddInput(coin)
            .AddOutput(500_000, destScript)
            .SetChangeScript(changeScript)
            .SetFeeRate(1)
            .AddKey(key)
            .BuildAndSign();

        // Should have 2 outputs: destination + change.
        tx.Outputs.Count.Should().Be(2);
        tx.Outputs[0].Value.Should().Be(500_000);

        // Change output should have the change script.
        tx.Outputs[1].ScriptPubKey.Should().Be(changeScript);

        // Total output + fee should equal total input.
        long totalOutput = tx.Outputs[0].Value + tx.Outputs[1].Value;
        long fee = coin.Amount - totalOutput;
        fee.Should().BeGreaterThan(0, "fee should be positive");
        totalOutput.Should().BeLessThan(coin.Amount, "total output should be less than input (fee must be paid)");
    }

    [Fact]
    public void TransactionBuilder_ChangeOutput_IsOmittedWhenBelowDustThreshold()
    {
        using var key = CreateKey();
        var pubKey = key.GetPublicKey();

        Span<byte> hashBytes = stackalloc byte[20];
        pubKey.Hash.WriteTo(hashBytes);
        var inputScript = ScriptBuilder.P2Wpkh(hashBytes);

        // Set input value so that after the output and fee, change is below dust.
        // With feeRate=10 and ~141 vbytes for 1-in/2-out segwit, fee ~1410.
        // To get change below 546: input = 500_000 + 1410 + 400 = 501_810
        // But we need to be precise, so let's just make it tight.
        var coin = new Coin(CreateFakeOutPoint(), 501_500, inputScript);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var changeScript = ScriptBuilder.P2Wpkh(hashBytes);

        var tx = new TransactionBuilder()
            .AddInput(coin)
            .AddOutput(500_000, destScript)
            .SetChangeScript(changeScript)
            .SetFeeRate(10)
            .AddKey(key)
            .BuildAndSign();

        // Change should be below dust, so only 1 output.
        tx.Outputs.Count.Should().Be(1);
        tx.Outputs[0].Value.Should().Be(500_000);
    }

    // ── TransactionBuilder: Insufficient Funds ─────────────────────

    [Fact]
    public void TransactionBuilder_InsufficientFunds_Throws()
    {
        using var key = CreateKey();
        var pubKey = key.GetPublicKey();

        Span<byte> hashBytes = stackalloc byte[20];
        pubKey.Hash.WriteTo(hashBytes);
        var inputScript = ScriptBuilder.P2Wpkh(hashBytes);
        var coin = new Coin(CreateFakeOutPoint(), 1_000, inputScript);

        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var changeScript = ScriptBuilder.P2Wpkh(hashBytes);

        var builder = new TransactionBuilder()
            .AddInput(coin)
            .AddOutput(100_000, destScript)
            .SetChangeScript(changeScript)
            .SetFeeRate(1)
            .AddKey(key);

        var act = () => builder.BuildAndSign();
        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*Insufficient funds*");
    }

    [Fact]
    public void TransactionBuilder_InsufficientFunds_WithoutFeeRate_Throws()
    {
        using var key = CreateKey();
        var pubKey = key.GetPublicKey();

        Span<byte> hashBytes = stackalloc byte[20];
        pubKey.Hash.WriteTo(hashBytes);
        var inputScript = ScriptBuilder.P2Wpkh(hashBytes);
        var coin = new Coin(CreateFakeOutPoint(), 1_000, inputScript);

        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);

        var builder = new TransactionBuilder()
            .AddInput(coin)
            .AddOutput(100_000, destScript)
            .AddKey(key);

        var act = () => builder.BuildAndSign();
        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*Insufficient funds*");
    }

    // ── TransactionBuilder: Unsigned Build ─────────────────────────

    [Fact]
    public void TransactionBuilder_BuildUnsigned_CreatesCorrectStructure()
    {
        var script = ScriptBuilder.P2Wpkh(new byte[20]);
        var coin = new Coin(CreateFakeOutPoint(), 100_000, script);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);

        var tx = new TransactionBuilder()
            .SetVersion(1)
            .SetLockTime(500_000)
            .AddInput(coin, 0xFFFFFFFE)
            .AddOutput(90_000, destScript)
            .BuildUnsigned();

        tx.Version.Should().Be(1);
        tx.LockTime.Should().Be(500_000);
        tx.Inputs.Count.Should().Be(1);
        tx.Inputs[0].PreviousOutput.Should().Be(coin.OutPoint);
        tx.Inputs[0].ScriptSig.Length.Should().Be(0, "unsigned inputs should have empty scriptSig");
        tx.Inputs[0].Sequence.Should().Be(0xFFFFFFFE);
        tx.Outputs.Count.Should().Be(1);
        tx.Outputs[0].Value.Should().Be(90_000);
    }

    // ── TransactionBuilder: No inputs/outputs throws ───────────────

    [Fact]
    public void TransactionBuilder_NoInputs_Throws()
    {
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var builder = new TransactionBuilder().AddOutput(10_000, destScript);

        var act = () => builder.BuildUnsigned();
        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*input*");
    }

    [Fact]
    public void TransactionBuilder_NoOutputs_Throws()
    {
        var script = ScriptBuilder.P2Wpkh(new byte[20]);
        var coin = new Coin(CreateFakeOutPoint(), 100_000, script);
        var builder = new TransactionBuilder().AddInput(coin);

        var act = () => builder.BuildUnsigned();
        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*output*");
    }

    // ── TransactionBuilder: Missing key throws ─────────────────────

    [Fact]
    public void TransactionBuilder_MissingKey_Throws()
    {
        using var key = CreateKey(1);
        var pubKey = key.GetPublicKey();

        Span<byte> hashBytes = stackalloc byte[20];
        pubKey.Hash.WriteTo(hashBytes);
        var inputScript = ScriptBuilder.P2Wpkh(hashBytes);
        var coin = new Coin(CreateFakeOutPoint(), 100_000, inputScript);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);

        // Use a different key that does not match.
        using var wrongKey = CreateKey(2);

        var builder = new TransactionBuilder()
            .AddInput(coin)
            .AddOutput(90_000, destScript)
            .AddKey(wrongKey);

        var act = () => builder.BuildAndSign();
        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*No matching key*");
    }

    // ── TransactionBuilder: Multiple inputs of different types ─────

    [Fact]
    public void TransactionBuilder_MultipleInputTypes_SignsAll()
    {
        using var key1 = CreateKey(1);
        using var key2 = CreateKey(2);
        var pub1 = key1.GetPublicKey();
        var pub2 = key2.GetPublicKey();

        // P2PKH input.
        Span<byte> hash1 = stackalloc byte[20];
        pub1.Hash.WriteTo(hash1);
        var p2pkhScript = ScriptBuilder.P2Pkh(hash1);
        var p2pkhCoin = new Coin(CreateFakeOutPoint(0xAA, 0), 50_000, p2pkhScript);

        // P2WPKH input.
        Span<byte> hash2 = stackalloc byte[20];
        pub2.Hash.WriteTo(hash2);
        var p2wpkhScript = ScriptBuilder.P2Wpkh(hash2);
        var p2wpkhCoin = new Coin(CreateFakeOutPoint(0xBB, 0), 50_000, p2wpkhScript);

        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);

        var tx = new TransactionBuilder()
            .AddInput(p2pkhCoin)
            .AddInput(p2wpkhCoin)
            .AddOutput(80_000, destScript)
            .AddKey(key1)
            .AddKey(key2)
            .BuildAndSign();

        tx.Inputs.Count.Should().Be(2);
        tx.Outputs.Count.Should().Be(1);

        // First input (P2PKH): should have non-empty scriptSig.
        tx.Inputs[0].ScriptSig.Length.Should().BeGreaterThan(0);

        // Second input (P2WPKH): should have witness data.
        tx.Inputs[1].Witness.Items.Count.Should().Be(2);
    }

    // ── Signed transaction can be serialized and deserialized ──────

    [Fact]
    public void SignedTransaction_RoundTrips_ThroughSerialization()
    {
        using var key = CreateKey();
        var pubKey = key.GetPublicKey();

        Span<byte> hashBytes = stackalloc byte[20];
        pubKey.Hash.WriteTo(hashBytes);
        var inputScript = ScriptBuilder.P2Wpkh(hashBytes);
        var coin = new Coin(CreateFakeOutPoint(), 100_000, inputScript);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);

        var tx = new TransactionBuilder()
            .AddInput(coin)
            .AddOutput(90_000, destScript)
            .AddKey(key)
            .BuildAndSign();

        // Serialize and deserialize.
        var bytes = tx.ToBytes();
        var tx2 = Transaction.Read(bytes);

        tx2.Version.Should().Be(tx.Version);
        tx2.LockTime.Should().Be(tx.LockTime);
        tx2.Inputs.Count.Should().Be(tx.Inputs.Count);
        tx2.Outputs.Count.Should().Be(tx.Outputs.Count);
        tx2.HasWitness.Should().Be(tx.HasWitness);
        tx2.GetTxId().Should().Be(tx.GetTxId());
        tx2.GetWtxId().Should().Be(tx.GetWtxId());

        // Witness data should be preserved.
        tx2.Inputs[0].Witness.Items.Count.Should().Be(tx.Inputs[0].Witness.Items.Count);
    }
}
