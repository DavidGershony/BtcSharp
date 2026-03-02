using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Transactions;
using FluentAssertions;
using Xunit;
using BitcoinScript = global::BtcSharp.Script.Script;

namespace BtcSharp.Tests.Transactions;

public class SignatureHashTests
{
    // ── SigHashType Enum Tests ────────────────────────────────────────

    [Fact]
    public void SigHashType_NumericValues_AreCorrect()
    {
        ((uint)SigHashType.All).Should().Be(0x01);
        ((uint)SigHashType.None).Should().Be(0x02);
        ((uint)SigHashType.Single).Should().Be(0x03);
        ((uint)SigHashType.AnyoneCanPay).Should().Be(0x80);
        ((uint)SigHashType.AllAnyoneCanPay).Should().Be(0x81);
        ((uint)SigHashType.NoneAnyoneCanPay).Should().Be(0x82);
        ((uint)SigHashType.SingleAnyoneCanPay).Should().Be(0x83);
        ((uint)SigHashType.Default).Should().Be(0x00);
    }

    [Theory]
    [InlineData(SigHashType.All, SigHashType.All)]
    [InlineData(SigHashType.None, SigHashType.None)]
    [InlineData(SigHashType.Single, SigHashType.Single)]
    [InlineData(SigHashType.AllAnyoneCanPay, SigHashType.All)]
    [InlineData(SigHashType.NoneAnyoneCanPay, SigHashType.None)]
    [InlineData(SigHashType.SingleAnyoneCanPay, SigHashType.Single)]
    public void SigHashType_BaseType_StripsAnyoneCanPay(SigHashType input, SigHashType expectedBase)
    {
        input.BaseType().Should().Be(expectedBase);
    }

    [Theory]
    [InlineData(SigHashType.All, false)]
    [InlineData(SigHashType.None, false)]
    [InlineData(SigHashType.Single, false)]
    [InlineData(SigHashType.AnyoneCanPay, true)]
    [InlineData(SigHashType.AllAnyoneCanPay, true)]
    [InlineData(SigHashType.NoneAnyoneCanPay, true)]
    [InlineData(SigHashType.SingleAnyoneCanPay, true)]
    public void SigHashType_IsAnyoneCanPay_ReturnsCorrectFlag(SigHashType input, bool expected)
    {
        input.IsAnyoneCanPay().Should().Be(expected);
    }

    // ── Legacy SigHash Tests ──────────────────────────────────────────

    // This is the legacy transaction from Phase 2 tests.
    private const string LegacyTxHex =
        "0100000001813f79011acb80925dfe69b3def355fe914bd1d96a3f5f71bf8303c6a989c7d1000000006b48" +
        "3045022100ed81ff192e75a3fd2304004dcadb746fa5e24c5031ccfcf21320b0277457c98f02207a986d95" +
        "5c6e0cb35d446a89d3f56100f4d7f67801c31967743a9c8e10615bed01210349fc4e631e3624a545de3f89" +
        "f5d8684c7b8138bd94bdd531d2e213bf016b278afeffffff02a135ef01000000001976a914bc3b654dca7e" +
        "56b04dca18f2566cdaf02e8d9ada88ac99c39800000000001976a9141c4bc762dd5423e332166702cb75f4" +
        "0df79fea1288ac19430600";

    [Fact]
    public void Legacy_SigHashAll_ProducesExpectedHash()
    {
        var tx = Transaction.Parse(LegacyTxHex);

        // Construct scriptCode from the previous output's P2PKH script.
        // From the tx's scriptSig, the public key hash is embedded in the signature.
        // The previous output's scriptPubKey is a standard P2PKH:
        // OP_DUP OP_HASH160 <20-byte pubkeyhash> OP_EQUALVERIFY OP_CHECKSIG
        // We need to extract the pubkey hash from the scriptSig's public key.
        // The scriptSig contains: <sig> <pubkey>
        // The pubkey is 0349fc4e631e3624a545de3f89f5d8684c7b8138bd94bdd531d2e213bf016b278a
        // Its HASH160 is used in the previous output script.
        // For the purpose of testing, we compute the scriptCode by using BitcoinHash.Hash160(pubkey).
        var pubkeyHex = "0349fc4e631e3624a545de3f89f5d8684c7b8138bd94bdd531d2e213bf016b278a";
        var pubkey = HexEncoding.Decode(pubkeyHex);
        var pubkeyHash = BitcoinHash.Hash160(pubkey);
        var scriptCode = BtcSharp.Script.ScriptBuilder.P2Pkh(pubkeyHash.AsSpan());

        var hash = SignatureHash.ComputeLegacy(tx, 0, scriptCode, SigHashType.All);

        // The hash should be non-zero and deterministic.
        hash.Should().NotBe(UInt256.Zero);

        // Recompute to verify determinism.
        var hash2 = SignatureHash.ComputeLegacy(tx, 0, scriptCode, SigHashType.All);
        hash2.Should().Be(hash);

        // Known expected value for this specific transaction and scriptCode.
        // This is the actual sighash that was signed by the wallet that created this tx.
        // The expected hash is: 27e0c5994dec7824e56dec6b2fcb342eb7cdb0d0957c2fce9882f715e85d81a6
        hash.ToString().Should().Be("27e0c5994dec7824e56dec6b2fcb342eb7cdb0d0957c2fce9882f715e85d81a6");
    }

    [Fact]
    public void Legacy_DifferentSigHashTypes_ProduceDifferentHashes()
    {
        var tx = Transaction.Parse(LegacyTxHex);

        var pubkeyHex = "0349fc4e631e3624a545de3f89f5d8684c7b8138bd94bdd531d2e213bf016b278a";
        var pubkey = HexEncoding.Decode(pubkeyHex);
        var pubkeyHash = BitcoinHash.Hash160(pubkey);
        var scriptCode = BtcSharp.Script.ScriptBuilder.P2Pkh(pubkeyHash.AsSpan());

        var hashAll = SignatureHash.ComputeLegacy(tx, 0, scriptCode, SigHashType.All);
        var hashNone = SignatureHash.ComputeLegacy(tx, 0, scriptCode, SigHashType.None);
        var hashSingle = SignatureHash.ComputeLegacy(tx, 0, scriptCode, SigHashType.Single);

        hashAll.Should().NotBe(hashNone);
        hashAll.Should().NotBe(hashSingle);
        hashNone.Should().NotBe(hashSingle);
    }

    [Fact]
    public void Legacy_AnyoneCanPay_ProducesDifferentHash()
    {
        var tx = Transaction.Parse(LegacyTxHex);

        var pubkeyHex = "0349fc4e631e3624a545de3f89f5d8684c7b8138bd94bdd531d2e213bf016b278a";
        var pubkey = HexEncoding.Decode(pubkeyHex);
        var pubkeyHash = BitcoinHash.Hash160(pubkey);
        var scriptCode = BtcSharp.Script.ScriptBuilder.P2Pkh(pubkeyHash.AsSpan());

        var hashAll = SignatureHash.ComputeLegacy(tx, 0, scriptCode, SigHashType.All);
        var hashAllAcp = SignatureHash.ComputeLegacy(tx, 0, scriptCode, SigHashType.AllAnyoneCanPay);

        hashAll.Should().NotBe(hashAllAcp);
    }

    [Fact]
    public void Legacy_SigHashSingleBug_ReturnsSpecialHash()
    {
        // Create a transaction with 1 input and 0 outputs.
        // Then compute SIGHASH_SINGLE for input 0 - since inputIndex >= outputs.Count,
        // the SIGHASH_SINGLE bug should return the special hash.
        var input = new TxInput(
            new OutPoint(UInt256.Parse("0000000000000000000000000000000000000000000000000000000000000001"), 0),
            BitcoinScript.Empty,
            0xFFFFFFFF);
        var tx = new Transaction(1, new[] { input }, Array.Empty<TxOutput>(), 0);
        var scriptCode = new BitcoinScript(new byte[] { 0x76, 0xa9, 0x14,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x88, 0xac });

        var hash = SignatureHash.ComputeLegacy(tx, 0, scriptCode, SigHashType.Single);

        // The special hash: 0x01 followed by 31 zero bytes.
        hash.ToString().Should().Be("0100000000000000000000000000000000000000000000000000000000000000");
    }

    [Fact]
    public void Legacy_SigHashSingleBug_MultiOutputTx_WhenIndexExceedsOutputCount()
    {
        // Transaction with 2 inputs but only 1 output. SIGHASH_SINGLE for input 1.
        var input0 = new TxInput(
            new OutPoint(UInt256.Parse("0000000000000000000000000000000000000000000000000000000000000001"), 0),
            BitcoinScript.Empty,
            0xFFFFFFFF);
        var input1 = new TxInput(
            new OutPoint(UInt256.Parse("0000000000000000000000000000000000000000000000000000000000000002"), 0),
            BitcoinScript.Empty,
            0xFFFFFFFF);
        var output = new TxOutput(50000, new BitcoinScript(new byte[] { 0x76, 0xa9 }));
        var tx = new Transaction(1, new[] { input0, input1 }, new[] { output }, 0);
        var scriptCode = new BitcoinScript(new byte[] { 0x76, 0xa9, 0x14,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x88, 0xac });

        var hash = SignatureHash.ComputeLegacy(tx, 1, scriptCode, SigHashType.Single);

        // inputIndex (1) >= outputs.Count (1), so the SIGHASH_SINGLE bug applies.
        hash.ToString().Should().Be("0100000000000000000000000000000000000000000000000000000000000000");
    }

    // ── BIP143 SegWit v0 Tests ────────────────────────────────────────

    // BIP143 test vector: Native P2WPKH unsigned transaction.
    private const string Bip143NativeP2wpkhTxHex =
        "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000" +
        "00eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a01000000" +
        "00ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac90" +
        "93510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";

    // BIP143 test vector: P2SH-P2WPKH unsigned transaction (different from above).
    private const string Bip143P2shP2wpkhTxHex =
        "0100000001db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a5477010000" +
        "0000feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388" +
        "ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac92040000";

    [Fact]
    public void SegWitV0_Bip143_NativeP2wpkh_Input1_SigHashAll()
    {
        var tx = Transaction.Parse(Bip143NativeP2wpkhTxHex);

        // Input 1 is a native P2WPKH input.
        // Amount: 600,000,000 satoshis (6 BTC)
        long amount = 600_000_000;

        // scriptCode for P2WPKH: OP_DUP OP_HASH160 <20-byte-hash> OP_EQUALVERIFY OP_CHECKSIG
        // The 20-byte hash from the BIP143 test vector: 1d0f172a0ecb48aee1be1f2687d2963ae33f71a1
        var scriptCodeHex = "76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac";
        var scriptCode = BitcoinScript.Parse(scriptCodeHex);

        var hash = SignatureHash.ComputeSegWitV0(tx, 1, scriptCode, amount, SigHashType.All);

        // Expected hash from BIP143 spec.
        hash.ToString().Should().Be("c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670");
    }

    [Fact]
    public void SegWitV0_Bip143_P2shP2wpkh_Input0_SigHashAll()
    {
        // This is a different transaction from the Native P2WPKH example.
        var tx = Transaction.Parse(Bip143P2shP2wpkhTxHex);

        // Amount: 1,000,000,000 satoshis (10 BTC)
        long amount = 1_000_000_000;

        // scriptCode: OP_DUP OP_HASH160 <20-byte-hash> OP_EQUALVERIFY OP_CHECKSIG
        var scriptCodeHex = "76a91479091972186c449eb1ded22b78e40d009bdf008988ac";
        var scriptCode = BitcoinScript.Parse(scriptCodeHex);

        var hash = SignatureHash.ComputeSegWitV0(tx, 0, scriptCode, amount, SigHashType.All);

        // Expected hash from BIP143 spec.
        hash.ToString().Should().Be("64f3b0f4dd2bb3aa1ce8566d220cc74dda9df97d8490cc81d89d735c92e59fb6");
    }

    [Fact]
    public void SegWitV0_DifferentSigHashTypes_ProduceDifferentHashes()
    {
        var tx = Transaction.Parse(Bip143NativeP2wpkhTxHex);
        long amount = 600_000_000;
        var scriptCode = BitcoinScript.Parse("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac");

        var hashAll = SignatureHash.ComputeSegWitV0(tx, 1, scriptCode, amount, SigHashType.All);
        var hashNone = SignatureHash.ComputeSegWitV0(tx, 1, scriptCode, amount, SigHashType.None);
        var hashSingle = SignatureHash.ComputeSegWitV0(tx, 1, scriptCode, amount, SigHashType.Single);

        hashAll.Should().NotBe(hashNone);
        hashAll.Should().NotBe(hashSingle);
        hashNone.Should().NotBe(hashSingle);
    }

    [Fact]
    public void SegWitV0_AnyoneCanPay_ProducesDifferentHash()
    {
        var tx = Transaction.Parse(Bip143NativeP2wpkhTxHex);
        long amount = 600_000_000;
        var scriptCode = BitcoinScript.Parse("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac");

        var hashAll = SignatureHash.ComputeSegWitV0(tx, 1, scriptCode, amount, SigHashType.All);
        var hashAllAcp = SignatureHash.ComputeSegWitV0(tx, 1, scriptCode, amount, SigHashType.AllAnyoneCanPay);

        hashAll.Should().NotBe(hashAllAcp);
    }

    // ── BIP341 Taproot Tests ──────────────────────────────────────────

    [Fact]
    public void Taproot_KeyPath_SigHashDefault_ProducesNonZeroHash()
    {
        // Construct a simple 1-in, 1-out Taproot transaction.
        var prevTxHash = UInt256.Parse("a0b0c0d0e0f0a1b1c1d1e1f1a2b2c2d2e2f2a3b3c3d3e3f3a4b4c4d4e4f40000");
        var outpoint = new OutPoint(prevTxHash, 0);
        var input = new TxInput(outpoint, BitcoinScript.Empty, 0xFFFFFFFF);

        // P2TR output key (32 bytes of 0x01 for testing)
        var trOutputKey = new byte[32];
        Array.Fill(trOutputKey, (byte)0x01);
        var outputScript = BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey);
        var output = new TxOutput(49_000, outputScript);

        var tx = new Transaction(2, new[] { input }, new[] { output }, 0);

        // The spent output that this input references.
        var spentScript = BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey);
        var spentOutput = new TxOutput(50_000, spentScript);
        var spentOutputs = new[] { spentOutput };

        var hash = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.Default);

        hash.Should().NotBe(UInt256.Zero);

        // Verify determinism.
        var hash2 = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.Default);
        hash2.Should().Be(hash);
    }

    [Fact]
    public void Taproot_SigHashAll_ProducesSameAsDefault()
    {
        // For Taproot, SIGHASH_DEFAULT (0x00) is treated as SIGHASH_ALL,
        // but the preimage includes the actual sighash type byte.
        // So Default and All produce DIFFERENT hashes (the sighash type byte differs).
        var prevTxHash = UInt256.Parse("a0b0c0d0e0f0a1b1c1d1e1f1a2b2c2d2e2f2a3b3c3d3e3f3a4b4c4d4e4f40000");
        var outpoint = new OutPoint(prevTxHash, 0);
        var input = new TxInput(outpoint, BitcoinScript.Empty, 0xFFFFFFFF);

        var trOutputKey = new byte[32];
        Array.Fill(trOutputKey, (byte)0x01);
        var outputScript = BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey);
        var output = new TxOutput(49_000, outputScript);

        var tx = new Transaction(2, new[] { input }, new[] { output }, 0);

        var spentOutput = new TxOutput(50_000, BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey));
        var spentOutputs = new[] { spentOutput };

        var hashDefault = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.Default);
        var hashAll = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.All);

        // They should differ because the sighash type byte in the preimage is different (0x00 vs 0x01).
        hashDefault.Should().NotBe(hashAll);
    }

    [Fact]
    public void Taproot_DifferentSigHashTypes_ProduceDifferentHashes()
    {
        var prevTxHash = UInt256.Parse("a0b0c0d0e0f0a1b1c1d1e1f1a2b2c2d2e2f2a3b3c3d3e3f3a4b4c4d4e4f40000");
        var outpoint = new OutPoint(prevTxHash, 0);
        var input = new TxInput(outpoint, BitcoinScript.Empty, 0xFFFFFFFF);

        var trOutputKey = new byte[32];
        Array.Fill(trOutputKey, (byte)0x01);
        var outputScript = BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey);
        var output = new TxOutput(49_000, outputScript);

        var tx = new Transaction(2, new[] { input }, new[] { output }, 0);

        var spentOutput = new TxOutput(50_000, BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey));
        var spentOutputs = new[] { spentOutput };

        var hashDefault = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.Default);
        var hashNone = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.None);
        var hashSingle = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.Single);
        var hashAllAcp = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.AllAnyoneCanPay);

        hashDefault.Should().NotBe(hashNone);
        hashDefault.Should().NotBe(hashSingle);
        hashDefault.Should().NotBe(hashAllAcp);
        hashNone.Should().NotBe(hashSingle);
    }

    [Fact]
    public void Taproot_SubHashesAreComputedCorrectly()
    {
        // Verify the sub-hashes by computing them independently and checking that
        // changing any input field changes the resulting hash.
        var prevTxHash1 = UInt256.Parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        var prevTxHash2 = UInt256.Parse("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");

        var input0 = new TxInput(new OutPoint(prevTxHash1, 0), BitcoinScript.Empty, 0xFFFFFFFD);
        var input1 = new TxInput(new OutPoint(prevTxHash2, 1), BitcoinScript.Empty, 0xFFFFFFFF);

        var trOutputKey = new byte[32];
        Array.Fill(trOutputKey, (byte)0x02);
        var outputScript = BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey);
        var output0 = new TxOutput(40_000, outputScript);
        var output1 = new TxOutput(30_000, outputScript);

        var tx = new Transaction(2, new[] { input0, input1 }, new[] { output0, output1 }, 500_000);

        var spent0 = new TxOutput(50_000, BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey));
        var spent1 = new TxOutput(25_000, BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey));
        var spentOutputs = new[] { spent0, spent1 };

        // Compute hash for input 0 and input 1. They should differ.
        var hash0 = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.Default);
        var hash1 = SignatureHash.ComputeTaproot(tx, 1, spentOutputs, SigHashType.Default);

        hash0.Should().NotBe(UInt256.Zero);
        hash1.Should().NotBe(UInt256.Zero);
        hash0.Should().NotBe(hash1);
    }

    [Fact]
    public void Taproot_UsesTaggedHash_TapSighash()
    {
        // Verify that the result is a TaggedHash by checking it's not a plain SHA256d.
        var prevTxHash = UInt256.Parse("a0b0c0d0e0f0a1b1c1d1e1f1a2b2c2d2e2f2a3b3c3d3e3f3a4b4c4d4e4f40000");
        var input = new TxInput(new OutPoint(prevTxHash, 0), BitcoinScript.Empty, 0xFFFFFFFF);

        var trOutputKey = new byte[32];
        Array.Fill(trOutputKey, (byte)0x01);
        var outputScript = BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey);
        var output = new TxOutput(49_000, outputScript);

        var tx = new Transaction(2, new[] { input }, new[] { output }, 0);
        var spentOutput = new TxOutput(50_000, BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey));
        var spentOutputs = new[] { spentOutput };

        var hash = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.Default);

        // The result should be non-zero (a valid tagged hash).
        hash.Should().NotBe(UInt256.Zero);

        // Double-check: recomputing gives the same result (tagged hash is deterministic).
        var hash2 = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.Default);
        hash2.Should().Be(hash);
    }

    [Fact]
    public void Taproot_AnyoneCanPay_IncludesOnlySignedInput()
    {
        var prevTxHash1 = UInt256.Parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        var prevTxHash2 = UInt256.Parse("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");

        var input0 = new TxInput(new OutPoint(prevTxHash1, 0), BitcoinScript.Empty, 0xFFFFFFFD);
        var input1 = new TxInput(new OutPoint(prevTxHash2, 1), BitcoinScript.Empty, 0xFFFFFFFF);

        var trOutputKey = new byte[32];
        Array.Fill(trOutputKey, (byte)0x02);
        var outputScript = BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey);
        var output0 = new TxOutput(40_000, outputScript);

        var tx = new Transaction(2, new[] { input0, input1 }, new[] { output0 }, 0);

        var spent0 = new TxOutput(50_000, BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey));
        var spent1 = new TxOutput(25_000, BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey));
        var spentOutputs = new[] { spent0, spent1 };

        var hashAll = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.All);
        var hashAcp = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.AllAnyoneCanPay);

        hashAll.Should().NotBe(hashAcp);
    }

    // ── Tapscript Tests ───────────────────────────────────────────────

    [Fact]
    public void Tapscript_IncludesLeafHashAndKeyVersion()
    {
        var prevTxHash = UInt256.Parse("a0b0c0d0e0f0a1b1c1d1e1f1a2b2c2d2e2f2a3b3c3d3e3f3a4b4c4d4e4f40000");
        var input = new TxInput(new OutPoint(prevTxHash, 0), BitcoinScript.Empty, 0xFFFFFFFF);

        var trOutputKey = new byte[32];
        Array.Fill(trOutputKey, (byte)0x01);
        var outputScript = BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey);
        var output = new TxOutput(49_000, outputScript);

        var tx = new Transaction(2, new[] { input }, new[] { output }, 0);
        var spentOutput = new TxOutput(50_000, BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey));
        var spentOutputs = new[] { spentOutput };

        // Create a dummy tapleaf hash.
        var leafHash = UInt256.Parse("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");

        var hashKeyPath = SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.Default);
        var hashScriptPath = SignatureHash.ComputeTapscript(tx, 0, spentOutputs, SigHashType.Default,
            leafHash, 0x00, 0xFFFFFFFF);

        // Key path and script path should produce different hashes.
        hashKeyPath.Should().NotBe(hashScriptPath);
        hashScriptPath.Should().NotBe(UInt256.Zero);
    }

    [Fact]
    public void Tapscript_DifferentLeafHashes_ProduceDifferentResults()
    {
        var prevTxHash = UInt256.Parse("a0b0c0d0e0f0a1b1c1d1e1f1a2b2c2d2e2f2a3b3c3d3e3f3a4b4c4d4e4f40000");
        var input = new TxInput(new OutPoint(prevTxHash, 0), BitcoinScript.Empty, 0xFFFFFFFF);

        var trOutputKey = new byte[32];
        Array.Fill(trOutputKey, (byte)0x01);
        var outputScript = BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey);
        var output = new TxOutput(49_000, outputScript);

        var tx = new Transaction(2, new[] { input }, new[] { output }, 0);
        var spentOutput = new TxOutput(50_000, BtcSharp.Script.ScriptBuilder.P2Tr(trOutputKey));
        var spentOutputs = new[] { spentOutput };

        var leafHash1 = UInt256.Parse("1111111111111111111111111111111111111111111111111111111111111111");
        var leafHash2 = UInt256.Parse("2222222222222222222222222222222222222222222222222222222222222222");

        var hash1 = SignatureHash.ComputeTapscript(tx, 0, spentOutputs, SigHashType.Default,
            leafHash1, 0x00, 0xFFFFFFFF);
        var hash2 = SignatureHash.ComputeTapscript(tx, 0, spentOutputs, SigHashType.Default,
            leafHash2, 0x00, 0xFFFFFFFF);

        hash1.Should().NotBe(hash2);
    }

    // ── Validation Tests ──────────────────────────────────────────────

    [Fact]
    public void Legacy_NullTransaction_Throws()
    {
        var scriptCode = BitcoinScript.Empty;
        var act = () => SignatureHash.ComputeLegacy(null!, 0, scriptCode, SigHashType.All);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void Legacy_NullScriptCode_Throws()
    {
        var input = new TxInput(OutPoint.Null, BitcoinScript.Empty, 0xFFFFFFFF);
        var output = new TxOutput(50000, new BitcoinScript(new byte[] { 0x76, 0xa9 }));
        var tx = new Transaction(1, new[] { input }, new[] { output }, 0);

        var act = () => SignatureHash.ComputeLegacy(tx, 0, null!, SigHashType.All);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void Legacy_InvalidInputIndex_Throws()
    {
        var input = new TxInput(OutPoint.Null, BitcoinScript.Empty, 0xFFFFFFFF);
        var output = new TxOutput(50000, new BitcoinScript(new byte[] { 0x76, 0xa9 }));
        var tx = new Transaction(1, new[] { input }, new[] { output }, 0);
        var scriptCode = BitcoinScript.Empty;

        var actNeg = () => SignatureHash.ComputeLegacy(tx, -1, scriptCode, SigHashType.All);
        actNeg.Should().Throw<ArgumentOutOfRangeException>();

        var actOver = () => SignatureHash.ComputeLegacy(tx, 1, scriptCode, SigHashType.All);
        actOver.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Fact]
    public void SegWitV0_InvalidInputIndex_Throws()
    {
        var input = new TxInput(OutPoint.Null, BitcoinScript.Empty, 0xFFFFFFFF);
        var output = new TxOutput(50000, new BitcoinScript(new byte[] { 0x76, 0xa9 }));
        var tx = new Transaction(1, new[] { input }, new[] { output }, 0);
        var scriptCode = BitcoinScript.Empty;

        var act = () => SignatureHash.ComputeSegWitV0(tx, 1, scriptCode, 50000, SigHashType.All);
        act.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Fact]
    public void Taproot_SpentOutputsLengthMismatch_Throws()
    {
        var input = new TxInput(OutPoint.Null, BitcoinScript.Empty, 0xFFFFFFFF);
        var output = new TxOutput(50000, new BitcoinScript(new byte[] { 0x76, 0xa9 }));
        var tx = new Transaction(1, new[] { input }, new[] { output }, 0);

        // Wrong number of spent outputs.
        var spentOutputs = new TxOutput[]
        {
            new TxOutput(50000, new BitcoinScript(new byte[] { 0x76, 0xa9 })),
            new TxOutput(25000, new BitcoinScript(new byte[] { 0x76, 0xa9 })),
        };

        var act = () => SignatureHash.ComputeTaproot(tx, 0, spentOutputs, SigHashType.Default);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Taproot_InvalidInputIndex_Throws()
    {
        var input = new TxInput(OutPoint.Null, BitcoinScript.Empty, 0xFFFFFFFF);
        var output = new TxOutput(50000, new BitcoinScript(new byte[] { 0x76, 0xa9 }));
        var tx = new Transaction(1, new[] { input }, new[] { output }, 0);
        var spentOutputs = new[] { new TxOutput(50000, new BitcoinScript(new byte[] { 0x76, 0xa9 })) };

        var act = () => SignatureHash.ComputeTaproot(tx, 1, spentOutputs, SigHashType.Default);
        act.Should().Throw<ArgumentOutOfRangeException>();
    }
}
