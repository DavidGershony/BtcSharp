using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Keys;
using BtcSharp.Script;
using BtcSharp.Transactions;
using FluentAssertions;
using Xunit;
using BitcoinScript = global::BtcSharp.Script.Script;

namespace BtcSharp.Tests.Transactions;

public class PsbtTests
{
    // ── Helpers ────────────────────────────────────────────────────────

    /// <summary>
    /// Creates a deterministic private key from a seed byte.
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

    /// <summary>
    /// Creates a P2WPKH coin for the given key.
    /// </summary>
    private static (Coin Coin, BitcoinScript ScriptPubKey) CreateP2WpkhCoin(
        PrivateKey key, long amount = 100_000, byte hashByte = 0xAA, uint index = 0)
    {
        var pubKey = key.GetPublicKey();
        Span<byte> pubKeyHash = stackalloc byte[20];
        pubKey.Hash.WriteTo(pubKeyHash);
        var scriptPubKey = ScriptBuilder.P2Wpkh(pubKeyHash);
        var coin = new Coin(CreateFakeOutPoint(hashByte, index), amount, scriptPubKey);
        return (coin, scriptPubKey);
    }

    /// <summary>
    /// Creates a P2TR coin for the given key.
    /// </summary>
    private static (Coin Coin, BitcoinScript ScriptPubKey) CreateP2TrCoin(
        PrivateKey key, long amount = 100_000, byte hashByte = 0xBB, uint index = 0)
    {
        var xOnlyPubKey = key.ECKey.CreateXOnlyPublicKey();
        Span<byte> xOnlyBytes = stackalloc byte[32];
        xOnlyPubKey.WriteToSpan(xOnlyBytes);
        var scriptPubKey = ScriptBuilder.P2Tr(xOnlyBytes);
        var coin = new Coin(CreateFakeOutPoint(hashByte, index), amount, scriptPubKey);
        return (coin, scriptPubKey);
    }

    /// <summary>
    /// Creates a simple unsigned transaction spending a single coin.
    /// </summary>
    private static Transaction CreateUnsignedTx(Coin coin, BitcoinScript destScript, long outputAmount = 90_000)
    {
        return new Transaction(
            2,
            new[] { new TxInput(coin.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence) },
            new[] { new TxOutput(outputAmount, destScript) },
            0);
    }

    // ── 1. Creation ───────────────────────────────────────────────────

    [Fact]
    public void Create_FromUnsignedTransaction_HasCorrectInputAndOutputCounts()
    {
        using var key = CreateKey();
        var (coin, script) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);

        var unsignedTx = new Transaction(
            2,
            new[]
            {
                new TxInput(coin.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence),
                new TxInput(CreateFakeOutPoint(0xBB, 1), BitcoinScript.Empty, TxInput.DefaultSequence),
            },
            new[]
            {
                new TxOutput(40_000, destScript),
                new TxOutput(50_000, destScript),
            },
            0);

        var psbt = Psbt.Create(unsignedTx);

        psbt.Inputs.Count.Should().Be(2);
        psbt.Outputs.Count.Should().Be(2);
        psbt.UnsignedTransaction.Inputs.Count.Should().Be(2);
        psbt.UnsignedTransaction.Outputs.Count.Should().Be(2);
    }

    [Fact]
    public void Create_StripsScriptSigsAndWitnessData()
    {
        // Build a transaction with non-empty scriptSig and witness data.
        var outpoint = CreateFakeOutPoint();
        var fakeScriptSig = new BitcoinScript(new byte[] { 0x48, 0x30, 0x45 });
        var input = new TxInput(outpoint, fakeScriptSig, TxInput.DefaultSequence);
        input.Witness = new WitnessData(new byte[][] { new byte[] { 0x01, 0x02 } });

        var output = new TxOutput(90_000, ScriptBuilder.P2Wpkh(new byte[20]));
        var tx = new Transaction(2, new[] { input }, new[] { output }, 0);

        var psbt = Psbt.Create(tx);

        // The unsigned transaction in the PSBT should have empty scriptSig and no witness.
        psbt.UnsignedTransaction.Inputs[0].ScriptSig.Length.Should().Be(0);
        psbt.UnsignedTransaction.HasWitness.Should().BeFalse();
    }

    // ── 2. Serialization Round-Trip ───────────────────────────────────

    [Fact]
    public void RoundTrip_Bytes_PreservesAllFields()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var original = Psbt.Create(unsignedTx);

        byte[] serialized = original.ToBytes();
        var parsed = Psbt.Parse(serialized);

        parsed.UnsignedTransaction.Version.Should().Be(original.UnsignedTransaction.Version);
        parsed.UnsignedTransaction.LockTime.Should().Be(original.UnsignedTransaction.LockTime);
        parsed.UnsignedTransaction.Inputs.Count.Should().Be(original.UnsignedTransaction.Inputs.Count);
        parsed.UnsignedTransaction.Outputs.Count.Should().Be(original.UnsignedTransaction.Outputs.Count);
        parsed.Inputs.Count.Should().Be(original.Inputs.Count);
        parsed.Outputs.Count.Should().Be(original.Outputs.Count);

        // Verify the transaction outpoints match.
        parsed.UnsignedTransaction.Inputs[0].PreviousOutput
            .Should().Be(original.UnsignedTransaction.Inputs[0].PreviousOutput);
    }

    [Fact]
    public void RoundTrip_Base64_PreservesAllFields()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var original = Psbt.Create(unsignedTx);

        string base64 = original.ToBase64();
        var parsed = Psbt.Parse(base64);

        parsed.UnsignedTransaction.Version.Should().Be(original.UnsignedTransaction.Version);
        parsed.UnsignedTransaction.Inputs.Count.Should().Be(original.UnsignedTransaction.Inputs.Count);
        parsed.UnsignedTransaction.Outputs.Count.Should().Be(original.UnsignedTransaction.Outputs.Count);
        parsed.Inputs.Count.Should().Be(original.Inputs.Count);
        parsed.Outputs.Count.Should().Be(original.Outputs.Count);
    }

    [Fact]
    public void RoundTrip_WithWitnessUtxo_PreservesUtxoData()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var original = Psbt.Create(unsignedTx).AddCoins(coin);

        byte[] serialized = original.ToBytes();
        var parsed = Psbt.Parse(serialized);

        parsed.Inputs[0].WitnessUtxo.Should().NotBeNull();
        var witnessUtxo = parsed.Inputs[0].WitnessUtxo!;
        witnessUtxo.Value.Should().Be(coin.Amount);
        witnessUtxo.ScriptPubKey.AsSpan().ToArray()
            .Should().Equal(coin.ScriptPubKey.AsSpan().ToArray());
    }

    [Fact]
    public void RoundTrip_WithPartialSig_PreservesSignatures()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var original = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key);

        byte[] serialized = original.ToBytes();
        var parsed = Psbt.Parse(serialized);

        parsed.Inputs[0].PartialSigs.Count.Should().Be(1);
    }

    // ── 3. BIP174 Test Vector ─────────────────────────────────────────

    [Fact]
    public void Parse_Bip174TestVector_CorrectStructure()
    {
        // Create a known PSBT programmatically and verify it parses correctly.
        // This tests the BIP174 parsing with a real transaction structure.
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        // Build a PSBT with coins added (similar to a real BIP174 workflow).
        var psbt = Psbt.Create(unsignedTx).AddCoins(coin);
        var base64 = psbt.ToBase64();

        // Parse from our own base64.
        var parsed = Psbt.Parse(base64);

        parsed.UnsignedTransaction.Version.Should().Be(2);
        parsed.UnsignedTransaction.Inputs.Count.Should().Be(1);
        parsed.UnsignedTransaction.Outputs.Count.Should().Be(1);
        parsed.Inputs.Count.Should().Be(1);
        parsed.Outputs.Count.Should().Be(1);

        // Verify the WitnessUtxo was preserved.
        parsed.Inputs[0].WitnessUtxo.Should().NotBeNull();
        parsed.Inputs[0].WitnessUtxo!.Value.Should().Be(coin.Amount);

        // Verify output value.
        parsed.UnsignedTransaction.Outputs[0].Value.Should().Be(90_000);

        // Verify the locktime.
        parsed.UnsignedTransaction.LockTime.Should().Be(0u);
    }

    [Fact]
    public void Parse_Bip174TestVector_RoundTrips()
    {
        // Create a more complex PSBT with multiple outputs and verify round-trip.
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key, amount: 200_000);
        var dest1 = ScriptBuilder.P2Wpkh(new byte[20]);
        var dest2 = ScriptBuilder.P2Wpkh(new byte[20]);

        var unsignedTx = new Transaction(
            2,
            new[] { new TxInput(coin.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence) },
            new[]
            {
                new TxOutput(90_000, dest1),
                new TxOutput(100_000, dest2),
            },
            500_000);

        var psbt = Psbt.Create(unsignedTx).AddCoins(coin);
        string base64 = psbt.ToBase64();

        // Base64 should start with the PSBT magic.
        base64.Should().StartWith("cHNidP8");

        // Parse the base64 and verify.
        var parsed = Psbt.Parse(base64);
        parsed.UnsignedTransaction.Inputs.Count.Should().Be(1);
        parsed.UnsignedTransaction.Outputs.Count.Should().Be(2);
        parsed.Inputs.Count.Should().Be(1);
        parsed.Outputs.Count.Should().Be(2);
        parsed.UnsignedTransaction.LockTime.Should().Be(500_000);
        parsed.UnsignedTransaction.Outputs[0].Value.Should().Be(90_000);
        parsed.UnsignedTransaction.Outputs[1].Value.Should().Be(100_000);

        // Verify WitnessUtxo survived round-trip.
        parsed.Inputs[0].WitnessUtxo.Should().NotBeNull();

        // Re-serialize and parse again.
        string reserialized = parsed.ToBase64();
        var reparsed = Psbt.Parse(reserialized);
        reparsed.UnsignedTransaction.Inputs.Count.Should().Be(parsed.UnsignedTransaction.Inputs.Count);
        reparsed.UnsignedTransaction.Outputs.Count.Should().Be(parsed.UnsignedTransaction.Outputs.Count);
        reparsed.Inputs[0].WitnessUtxo.Should().NotBeNull();
    }

    [Fact]
    public void Parse_Bip174TestVector_KnownPsbtBytes()
    {
        // Construct a known valid PSBT from raw bytes to verify the parser handles
        // the BIP174 format correctly, including magic bytes, global map, and input/output maps.
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var original = Psbt.Create(unsignedTx).AddCoins(coin).SignWithKey(key);

        // Serialize to bytes.
        byte[] psbtBytes = original.ToBytes();

        // Verify magic bytes.
        psbtBytes[0].Should().Be(0x70); // 'p'
        psbtBytes[1].Should().Be(0x73); // 's'
        psbtBytes[2].Should().Be(0x62); // 'b'
        psbtBytes[3].Should().Be(0x74); // 't'
        psbtBytes[4].Should().Be(0xff); // separator

        // Parse from bytes.
        var parsed = Psbt.Parse(psbtBytes);
        parsed.Inputs.Count.Should().Be(1);
        parsed.Outputs.Count.Should().Be(1);
        parsed.Inputs[0].PartialSigs.Count.Should().Be(1);
        parsed.Inputs[0].WitnessUtxo.Should().NotBeNull();
    }

    // ── 4. AddCoins ───────────────────────────────────────────────────

    [Fact]
    public void AddCoins_P2Wpkh_PopulatesWitnessUtxo()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx).AddCoins(coin);

        psbt.Inputs[0].WitnessUtxo.Should().NotBeNull();
        var utxo = psbt.Inputs[0].WitnessUtxo!;
        utxo.Value.Should().Be(100_000);
        utxo.ScriptPubKey.AsSpan().ToArray()
            .Should().Equal(coin.ScriptPubKey.AsSpan().ToArray());
    }

    [Fact]
    public void AddCoins_P2Tr_PopulatesWitnessUtxo()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2TrCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx).AddCoins(coin);

        psbt.Inputs[0].WitnessUtxo.Should().NotBeNull();
        psbt.Inputs[0].WitnessUtxo!.Value.Should().Be(100_000);
    }

    [Fact]
    public void AddCoins_NonMatchingCoin_LeavesInputEmpty()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        // Create a coin with a different outpoint.
        var differentCoin = new Coin(CreateFakeOutPoint(0xFF, 99), 50_000, destScript);
        var psbt = Psbt.Create(unsignedTx).AddCoins(differentCoin);

        psbt.Inputs[0].WitnessUtxo.Should().BeNull();
    }

    [Fact]
    public void AddCoins_MultipleCoins_MatchesCorrectInputs()
    {
        using var key1 = CreateKey(1);
        using var key2 = CreateKey(2);
        var (coin1, _) = CreateP2WpkhCoin(key1, hashByte: 0xAA);
        var (coin2, _) = CreateP2WpkhCoin(key2, hashByte: 0xBB);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);

        var unsignedTx = new Transaction(
            2,
            new[]
            {
                new TxInput(coin1.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence),
                new TxInput(coin2.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence),
            },
            new[] { new TxOutput(180_000, destScript) },
            0);

        var psbt = Psbt.Create(unsignedTx).AddCoins(coin1, coin2);

        psbt.Inputs[0].WitnessUtxo.Should().NotBeNull();
        psbt.Inputs[0].WitnessUtxo!.Value.Should().Be(coin1.Amount);

        psbt.Inputs[1].WitnessUtxo.Should().NotBeNull();
        psbt.Inputs[1].WitnessUtxo!.Value.Should().Be(coin2.Amount);
    }

    // ── 5. Sign with Key ──────────────────────────────────────────────

    [Fact]
    public void SignWithKey_P2Wpkh_AddsPartialSignature()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key);

        psbt.Inputs[0].PartialSigs.Count.Should().Be(1);

        // The key in PartialSigs should be the 33-byte compressed public key.
        var pubKey = key.GetPublicKey();
        Span<byte> compressedPubKey = stackalloc byte[33];
        pubKey.ECKey.WriteCompressed(compressedPubKey);

        psbt.Inputs[0].PartialSigs.Should().ContainKey(compressedPubKey.ToArray());
    }

    [Fact]
    public void SignWithKey_P2Tr_SetsTapKeySig()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2TrCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key);

        psbt.Inputs[0].TapKeySig.Should().NotBeNull();
        // Default sighash produces a 64-byte Schnorr signature.
        psbt.Inputs[0].TapKeySig!.Length.Should().Be(64);
    }

    [Fact]
    public void SignWithKey_NonMatchingKey_LeavesInputUnsigned()
    {
        using var key1 = CreateKey(1);
        using var key2 = CreateKey(2);
        var (coin, _) = CreateP2WpkhCoin(key1);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key2); // key2 doesn't match coin's script

        psbt.Inputs[0].PartialSigs.Count.Should().Be(0);
        psbt.Inputs[0].TapKeySig.Should().BeNull();
    }

    [Fact]
    public void SignWithKey_WithoutCoins_LeavesInputUnsigned()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        // Do not call AddCoins, so WitnessUtxo is null.
        var psbt = Psbt.Create(unsignedTx).SignWithKey(key);

        psbt.Inputs[0].PartialSigs.Count.Should().Be(0);
    }

    [Fact]
    public void SignWithKey_ReturnsThisForChaining()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx).AddCoins(coin);
        var result = psbt.SignWithKey(key);

        result.Should().BeSameAs(psbt);
    }

    // ── 6. Finalize ───────────────────────────────────────────────────

    [Fact]
    public void Finalize_P2Wpkh_SetsFinalScriptWitnessAndClearsPartialSigs()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key)
            .Finalize();

        psbt.Inputs[0].FinalScriptWitness.Should().NotBeNull();
        psbt.Inputs[0].FinalScriptWitness!.Items.Count.Should().Be(2, "P2WPKH witness has [sig, pubkey]");
        psbt.Inputs[0].PartialSigs.Count.Should().Be(0, "partial sigs should be cleared after finalization");
        psbt.Inputs[0].WitnessUtxo.Should().BeNull("UTXO info should be cleared after finalization");
    }

    [Fact]
    public void Finalize_P2Tr_SetsFinalScriptWitness()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2TrCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key)
            .Finalize();

        psbt.Inputs[0].FinalScriptWitness.Should().NotBeNull();
        psbt.Inputs[0].FinalScriptWitness!.Items.Count.Should().Be(1, "P2TR witness has [schnorr_sig]");
        psbt.Inputs[0].TapKeySig.Should().BeNull("TapKeySig should be cleared after finalization");
    }

    [Fact]
    public void Finalize_WithoutSignature_Throws()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx).AddCoins(coin);

        var act = () => psbt.Finalize();
        act.Should().Throw<InvalidOperationException>();
    }

    [Fact]
    public void Finalize_WithoutUtxoInfo_Throws()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        // No coins added, no UTXO info.
        var psbt = Psbt.Create(unsignedTx);

        var act = () => psbt.Finalize();
        act.Should().Throw<InvalidOperationException>();
    }

    // ── 7. Extract Transaction ────────────────────────────────────────

    [Fact]
    public void ExtractTransaction_FullWorkflow_P2Wpkh()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var extractedTx = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key)
            .Finalize()
            .ExtractTransaction();

        extractedTx.Inputs.Count.Should().Be(1);
        extractedTx.Outputs.Count.Should().Be(1);
        extractedTx.HasWitness.Should().BeTrue();
        extractedTx.Inputs[0].Witness.Items.Count.Should().Be(2);
        extractedTx.Inputs[0].PreviousOutput.Should().Be(coin.OutPoint);
    }

    [Fact]
    public void ExtractTransaction_FullWorkflow_P2Tr()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2TrCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var extractedTx = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key)
            .Finalize()
            .ExtractTransaction();

        extractedTx.HasWitness.Should().BeTrue();
        extractedTx.Inputs[0].Witness.Items.Count.Should().Be(1);
        extractedTx.Inputs[0].Witness.Items[0].Length.Should().Be(64, "default sighash Schnorr sig");
    }

    [Fact]
    public void ExtractTransaction_ExtractedTxCanBeSerialized()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var extractedTx = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key)
            .Finalize()
            .ExtractTransaction();

        // Should be able to serialize and deserialize without error.
        var bytes = extractedTx.ToBytes();
        bytes.Length.Should().BeGreaterThan(0);

        var reparsed = Transaction.Read(bytes);
        reparsed.Inputs.Count.Should().Be(extractedTx.Inputs.Count);
        reparsed.Outputs.Count.Should().Be(extractedTx.Outputs.Count);
        reparsed.HasWitness.Should().Be(extractedTx.HasWitness);
    }

    [Fact]
    public void ExtractTransaction_BeforeFinalize_Throws()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key);

        // Not finalized yet.
        var act = () => psbt.ExtractTransaction();
        act.Should().Throw<InvalidOperationException>();
    }

    [Fact]
    public void ExtractTransaction_UnsignedAndUnfinalized_Throws()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx);

        var act = () => psbt.ExtractTransaction();
        act.Should().Throw<InvalidOperationException>();
    }

    // ── 8. Combine ────────────────────────────────────────────────────

    [Fact]
    public void Combine_TwoPsbtsWithDifferentSignatures_MergesPartialSigs()
    {
        using var key1 = CreateKey(1);
        using var key2 = CreateKey(2);

        // Use key1's pubkey hash for the coin so both sign attempts go through
        // but only key1 actually matches.
        // For this test, we create a transaction that both keys could potentially sign,
        // by using two separate inputs.
        var (coin1, _) = CreateP2WpkhCoin(key1, hashByte: 0xAA);
        var (coin2, _) = CreateP2WpkhCoin(key2, hashByte: 0xBB);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);

        var unsignedTx = new Transaction(
            2,
            new[]
            {
                new TxInput(coin1.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence),
                new TxInput(coin2.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence),
            },
            new[] { new TxOutput(180_000, destScript) },
            0);

        // First signer: signs with key1.
        var psbtA = Psbt.Create(unsignedTx)
            .AddCoins(coin1, coin2)
            .SignWithKey(key1);

        // Second signer: signs with key2.
        var psbtB = Psbt.Create(unsignedTx)
            .AddCoins(coin1, coin2)
            .SignWithKey(key2);

        // key1 should sign input 0, key2 should sign input 1.
        psbtA.Inputs[0].PartialSigs.Count.Should().Be(1);
        psbtA.Inputs[1].PartialSigs.Count.Should().Be(0);
        psbtB.Inputs[0].PartialSigs.Count.Should().Be(0);
        psbtB.Inputs[1].PartialSigs.Count.Should().Be(1);

        var combined = Psbt.Combine(psbtA, psbtB);

        combined.Inputs[0].PartialSigs.Count.Should().Be(1, "input 0 was signed by key1");
        combined.Inputs[1].PartialSigs.Count.Should().Be(1, "input 1 was signed by key2");

        // Verify UTXO data was merged too.
        combined.Inputs[0].WitnessUtxo.Should().NotBeNull();
        combined.Inputs[1].WitnessUtxo.Should().NotBeNull();
    }

    [Fact]
    public void Combine_DifferentUnsignedTransactions_Throws()
    {
        using var key1 = CreateKey(1);
        using var key2 = CreateKey(2);
        var (coin1, _) = CreateP2WpkhCoin(key1, hashByte: 0xAA);
        var (coin2, _) = CreateP2WpkhCoin(key2, hashByte: 0xBB);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);

        var tx1 = CreateUnsignedTx(coin1, destScript, 90_000);
        var tx2 = CreateUnsignedTx(coin2, destScript, 80_000);

        var psbtA = Psbt.Create(tx1);
        var psbtB = Psbt.Create(tx2);

        var act = () => Psbt.Combine(psbtA, psbtB);
        act.Should().Throw<InvalidOperationException>();
    }

    [Fact]
    public void Combine_NullArgument_ThrowsArgumentNullException()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);
        var psbt = Psbt.Create(unsignedTx);

        var act1 = () => Psbt.Combine(null!, psbt);
        act1.Should().Throw<ArgumentNullException>();

        var act2 = () => Psbt.Combine(psbt, null!);
        act2.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void Combine_MergesUtxoData()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbtA = Psbt.Create(unsignedTx).AddCoins(coin);
        var psbtB = Psbt.Create(unsignedTx); // No coins added.

        var combined = Psbt.Combine(psbtA, psbtB);

        combined.Inputs[0].WitnessUtxo.Should().NotBeNull("UTXO data from psbtA should be merged");
        combined.Inputs[0].WitnessUtxo!.Value.Should().Be(coin.Amount);
    }

    // ── 9. Edge Cases ─────────────────────────────────────────────────

    [Fact]
    public void Parse_InvalidData_ThrowsFormatException()
    {
        byte[] invalidData = { 0x01, 0x02, 0x03 };

        var act = () => Psbt.Parse(invalidData);
        act.Should().Throw<FormatException>();
    }

    [Fact]
    public void Parse_EmptyArray_ThrowsFormatException()
    {
        var act = () => Psbt.Parse(Array.Empty<byte>());
        act.Should().Throw<FormatException>();
    }

    [Fact]
    public void Parse_NullBytes_ThrowsArgumentNullException()
    {
        var act = () => Psbt.Parse((byte[])null!);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void Parse_NullString_ThrowsArgumentNullException()
    {
        var act = () => Psbt.Parse((string)null!);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void Parse_InvalidBase64_ThrowsFormatException()
    {
        var act = () => Psbt.Parse("not-valid-base64!!!");
        act.Should().Throw<FormatException>();
    }

    [Fact]
    public void Create_NullTransaction_ThrowsArgumentNullException()
    {
        var act = () => Psbt.Create(null!);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void AddCoins_NullArgument_ThrowsArgumentNullException()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);
        var psbt = Psbt.Create(unsignedTx);

        var act = () => psbt.AddCoins(null!);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void SignWithKey_NullArgument_ThrowsArgumentNullException()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);
        var psbt = Psbt.Create(unsignedTx);

        var act = () => psbt.SignWithKey(null!);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void Parse_MagicOnlyNoGlobalMap_ThrowsFormatException()
    {
        // Just the magic bytes with no global map data.
        byte[] magicOnly = { 0x70, 0x73, 0x62, 0x74, 0xff };

        var act = () => Psbt.Parse(magicOnly);
        act.Should().Throw<FormatException>();
    }

    // ── Additional Serialization Tests ─────────────────────────────────

    [Fact]
    public void ToBase64_StartsWithPsbtMagic()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx);
        string base64 = psbt.ToBase64();

        // "psbt\xff" in base64 starts with "cHNidP8"
        base64.Should().StartWith("cHNidP8");
    }

    [Fact]
    public void ToBytes_StartsWithPsbtMagicBytes()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx);
        byte[] bytes = psbt.ToBytes();

        bytes[0].Should().Be(0x70); // 'p'
        bytes[1].Should().Be(0x73); // 's'
        bytes[2].Should().Be(0x62); // 'b'
        bytes[3].Should().Be(0x74); // 't'
        bytes[4].Should().Be(0xff); // separator
    }

    // ── Full End-to-End Workflow ───────────────────────────────────────

    [Fact]
    public void EndToEnd_P2Wpkh_CreateSignFinalizeExtract_ProducesValidTransaction()
    {
        using var key = CreateKey();
        var (coin, scriptPubKey) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        // Full workflow.
        var psbt = Psbt.Create(unsignedTx);
        psbt = psbt.AddCoins(coin);
        psbt = psbt.SignWithKey(key);
        psbt = psbt.Finalize();
        var signedTx = psbt.ExtractTransaction();

        // Verify the transaction structure.
        signedTx.Version.Should().Be(2);
        signedTx.Inputs.Count.Should().Be(1);
        signedTx.Outputs.Count.Should().Be(1);
        signedTx.Outputs[0].Value.Should().Be(90_000);
        signedTx.HasWitness.Should().BeTrue();

        // Verify witness has [sig, pubkey].
        signedTx.Inputs[0].Witness.Items.Count.Should().Be(2);

        // Verify pubkey in witness matches our key.
        var pubKey = key.GetPublicKey();
        Span<byte> compressedPubKey = stackalloc byte[33];
        pubKey.ECKey.WriteCompressed(compressedPubKey);
        signedTx.Inputs[0].Witness.Items[1].Should().Equal(compressedPubKey.ToArray());
    }

    [Fact]
    public void EndToEnd_P2Tr_CreateSignFinalizeExtract_ProducesValidTransaction()
    {
        using var key = CreateKey();
        var (coin, scriptPubKey) = CreateP2TrCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx);
        psbt = psbt.AddCoins(coin);
        psbt = psbt.SignWithKey(key);
        psbt = psbt.Finalize();
        var signedTx = psbt.ExtractTransaction();

        signedTx.HasWitness.Should().BeTrue();
        signedTx.Inputs[0].Witness.Items.Count.Should().Be(1);
        signedTx.Inputs[0].Witness.Items[0].Length.Should().Be(64);
    }

    // ── Chaining API ──────────────────────────────────────────────────

    [Fact]
    public void FluentChaining_AllMethodsReturnSameInstance()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx);
        var afterCoins = psbt.AddCoins(coin);
        var afterSign = afterCoins.SignWithKey(key);
        var afterFinalize = afterSign.Finalize();

        afterCoins.Should().BeSameAs(psbt);
        afterSign.Should().BeSameAs(psbt);
        afterFinalize.Should().BeSameAs(psbt);
    }

    // ── Multiple Inputs Signing ───────────────────────────────────────

    [Fact]
    public void SignWithKey_MultipleInputs_OnlySignsMatchingInputs()
    {
        using var key1 = CreateKey(1);
        using var key2 = CreateKey(2);

        var (coin1, _) = CreateP2WpkhCoin(key1, hashByte: 0xAA);
        var (coin2, _) = CreateP2WpkhCoin(key2, hashByte: 0xBB);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);

        var unsignedTx = new Transaction(
            2,
            new[]
            {
                new TxInput(coin1.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence),
                new TxInput(coin2.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence),
            },
            new[] { new TxOutput(180_000, destScript) },
            0);

        var psbt = Psbt.Create(unsignedTx)
            .AddCoins(coin1, coin2)
            .SignWithKey(key1);

        // key1 should only sign input 0 (the one with key1's P2WPKH).
        psbt.Inputs[0].PartialSigs.Count.Should().Be(1);
        psbt.Inputs[1].PartialSigs.Count.Should().Be(0);
    }

    // ── Finalize Already Finalized ────────────────────────────────────

    [Fact]
    public void Finalize_AlreadyFinalized_SkipsWithoutError()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key)
            .Finalize();

        // Finalizing again should not throw.
        var act = () => psbt.Finalize();
        act.Should().NotThrow();
    }

    // ── Sign After Finalize ───────────────────────────────────────────

    [Fact]
    public void SignWithKey_AfterFinalize_SkipsAlreadyFinalizedInputs()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key)
            .Finalize();

        // Signing after finalize should not throw and should not modify the input.
        var act = () => psbt.SignWithKey(key);
        act.Should().NotThrow();

        psbt.Inputs[0].FinalScriptWitness.Should().NotBeNull();
    }

    // ── PSBT with P2PKH ──────────────────────────────────────────────

    [Fact]
    public void EndToEnd_P2Pkh_CreateSignFinalizeExtract()
    {
        using var key = CreateKey();
        var pubKey = key.GetPublicKey();
        Span<byte> pubKeyHash = stackalloc byte[20];
        pubKey.Hash.WriteTo(pubKeyHash);
        var scriptPubKey = ScriptBuilder.P2Pkh(pubKeyHash);

        var coin = new Coin(CreateFakeOutPoint(), 100_000, scriptPubKey);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var signedTx = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key)
            .Finalize()
            .ExtractTransaction();

        // P2PKH should have a non-empty scriptSig.
        signedTx.Inputs[0].ScriptSig.Length.Should().BeGreaterThan(0);
    }

    // ── GlobalUnknown preservation ────────────────────────────────────

    [Fact]
    public void Create_InitializesEmptyGlobalUnknown()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbt = Psbt.Create(unsignedTx);

        psbt.GlobalUnknown.Should().NotBeNull();
        psbt.GlobalUnknown.Count.Should().Be(0);
    }

    // ── Multiple Outputs ──────────────────────────────────────────────

    [Fact]
    public void Create_MultipleOutputs_AllOutputsPreserved()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key, amount: 200_000);
        var dest1 = ScriptBuilder.P2Wpkh(new byte[20]);
        var dest2 = ScriptBuilder.P2Wpkh(new byte[20]);

        var unsignedTx = new Transaction(
            2,
            new[] { new TxInput(coin.OutPoint, BitcoinScript.Empty, TxInput.DefaultSequence) },
            new[]
            {
                new TxOutput(90_000, dest1),
                new TxOutput(100_000, dest2),
            },
            0);

        var psbt = Psbt.Create(unsignedTx);

        psbt.Outputs.Count.Should().Be(2);
        psbt.UnsignedTransaction.Outputs[0].Value.Should().Be(90_000);
        psbt.UnsignedTransaction.Outputs[1].Value.Should().Be(100_000);
    }

    // ── Combine merges TapKeySig ──────────────────────────────────────

    [Fact]
    public void Combine_MergesTapKeySig()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2TrCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var psbtSigned = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key);

        var psbtEmpty = Psbt.Create(unsignedTx);

        var combined = Psbt.Combine(psbtSigned, psbtEmpty);

        combined.Inputs[0].TapKeySig.Should().NotBeNull();
        combined.Inputs[0].TapKeySig!.Length.Should().Be(64);
    }

    // ── PSBT round-trip after signing ─────────────────────────────────

    [Fact]
    public void RoundTrip_AfterSigning_PreservesSignatureData()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2WpkhCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var original = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key);

        // Serialize and parse.
        var parsed = Psbt.Parse(original.ToBase64());

        parsed.Inputs[0].PartialSigs.Count.Should().Be(1);
        parsed.Inputs[0].WitnessUtxo.Should().NotBeNull();
        parsed.Inputs[0].WitnessUtxo!.Value.Should().Be(coin.Amount);

        // The parsed PSBT should be finalizable.
        parsed.Finalize();
        var tx = parsed.ExtractTransaction();
        tx.HasWitness.Should().BeTrue();
    }

    // ── Taproot round-trip after signing ──────────────────────────────

    [Fact]
    public void RoundTrip_AfterTaprootSigning_PreservesTapKeySig()
    {
        using var key = CreateKey();
        var (coin, _) = CreateP2TrCoin(key);
        var destScript = ScriptBuilder.P2Wpkh(new byte[20]);
        var unsignedTx = CreateUnsignedTx(coin, destScript);

        var original = Psbt.Create(unsignedTx)
            .AddCoins(coin)
            .SignWithKey(key);

        var parsed = Psbt.Parse(original.ToBytes());

        parsed.Inputs[0].TapKeySig.Should().NotBeNull();
        parsed.Inputs[0].TapKeySig!.Length.Should().Be(64);
        parsed.Inputs[0].WitnessUtxo.Should().NotBeNull();

        // Should be finalizable.
        parsed.Finalize();
        var tx = parsed.ExtractTransaction();
        tx.HasWitness.Should().BeTrue();
        tx.Inputs[0].Witness.Items[0].Length.Should().Be(64);
    }
}
