using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Transactions;
using FluentAssertions;
using Xunit;
using BitcoinScript = global::BtcSharp.Script.Script;

namespace BtcSharp.Tests.Transactions;

public class TransactionTests
{
    // ── OutPoint Tests ─────────────────────────────────────────────────

    [Fact]
    public void OutPoint_Construction_SetsFields()
    {
        var hash = UInt256.Parse("0102030405060708091011121314151617181920212223242526272829303132");
        var outpoint = new OutPoint(hash, 42);

        outpoint.Hash.Should().Be(hash);
        outpoint.Index.Should().Be(42u);
        outpoint.IsNull.Should().BeFalse();
    }

    [Fact]
    public void OutPoint_Null_IsNull()
    {
        OutPoint.Null.IsNull.Should().BeTrue();
        OutPoint.Null.Hash.Should().Be(UInt256.Zero);
        OutPoint.Null.Index.Should().Be(0xFFFFFFFF);
    }

    [Fact]
    public void OutPoint_Serialization_RoundTrip()
    {
        var hash = UInt256.Parse("aabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccdd");
        var original = new OutPoint(hash, 7);

        Span<byte> buffer = stackalloc byte[OutPoint.SerializedSize];
        original.WriteTo(buffer);

        int offset = 0;
        var deserialized = OutPoint.Read(buffer, ref offset);

        deserialized.Should().Be(original);
        offset.Should().Be(OutPoint.SerializedSize);
    }

    [Fact]
    public void OutPoint_Equality()
    {
        var hash1 = UInt256.Parse("0000000000000000000000000000000000000000000000000000000000000001");
        var hash2 = UInt256.Parse("0000000000000000000000000000000000000000000000000000000000000001");
        var hash3 = UInt256.Parse("0000000000000000000000000000000000000000000000000000000000000002");

        var a = new OutPoint(hash1, 0);
        var b = new OutPoint(hash2, 0);
        var c = new OutPoint(hash3, 0);
        var d = new OutPoint(hash1, 1);

        a.Should().Be(b);
        (a == b).Should().BeTrue();
        a.Should().NotBe(c);
        a.Should().NotBe(d);
        (a != c).Should().BeTrue();
    }

    [Fact]
    public void OutPoint_ToString_ContainsHashAndIndex()
    {
        var outpoint = new OutPoint(UInt256.Zero, 5);
        var str = outpoint.ToString();
        str.Should().Contain(":");
        str.Should().EndWith("5");
    }

    // ── TxOutput Tests ─────────────────────────────────────────────────

    [Fact]
    public void TxOutput_Construction_SetsFields()
    {
        var script = new BitcoinScript(new byte[] { 0x76, 0xa9 });
        var output = new TxOutput(50000, script);

        output.Value.Should().Be(50000);
        output.ScriptPubKey.Should().Be(script);
    }

    [Fact]
    public void TxOutput_Serialization_RoundTrip()
    {
        var script = new BitcoinScript(new byte[] { 0x76, 0xa9, 0x14 });
        var original = new TxOutput(100000000, script);

        var buffer = new byte[original.GetSerializedSize()];
        original.WriteTo(buffer);

        int offset = 0;
        var deserialized = TxOutput.Read(buffer, ref offset);

        deserialized.Value.Should().Be(original.Value);
        deserialized.ScriptPubKey.AsSpan().ToArray().Should().Equal(original.ScriptPubKey.AsSpan().ToArray());
        offset.Should().Be(buffer.Length);
    }

    [Fact]
    public void TxOutput_NullScriptPubKey_Throws()
    {
        var act = () => new TxOutput(0, null!);
        act.Should().Throw<ArgumentNullException>();
    }

    // ── TxInput Tests ──────────────────────────────────────────────────

    [Fact]
    public void TxInput_Construction_SetsFields()
    {
        var outpoint = new OutPoint(UInt256.Zero, 0);
        var scriptSig = new BitcoinScript(new byte[] { 0x01, 0x02 });
        var input = new TxInput(outpoint, scriptSig, TxInput.DefaultSequence);

        input.PreviousOutput.Should().Be(outpoint);
        input.ScriptSig.Should().Be(scriptSig);
        input.Sequence.Should().Be(TxInput.DefaultSequence);
        input.Witness.IsEmpty.Should().BeTrue();
    }

    [Fact]
    public void TxInput_RbfSignaled_WhenSequenceBelowThreshold()
    {
        var outpoint = new OutPoint(UInt256.Zero, 0);
        var scriptSig = BitcoinScript.Empty;

        // Sequence 0xFFFFFFFF -> not RBF signaled
        var input1 = new TxInput(outpoint, scriptSig, 0xFFFFFFFF);
        input1.IsRbfSignaled.Should().BeFalse();

        // Sequence 0xFFFFFFFE -> not RBF signaled
        var input2 = new TxInput(outpoint, scriptSig, 0xFFFFFFFE);
        input2.IsRbfSignaled.Should().BeFalse();

        // Sequence 0xFFFFFFFD -> RBF signaled
        var input3 = new TxInput(outpoint, scriptSig, 0xFFFFFFFD);
        input3.IsRbfSignaled.Should().BeTrue();

        // Sequence 0 -> RBF signaled
        var input4 = new TxInput(outpoint, scriptSig, 0);
        input4.IsRbfSignaled.Should().BeTrue();
    }

    [Fact]
    public void TxInput_Serialization_RoundTrip()
    {
        var hash = UInt256.Parse("1111111111111111111111111111111111111111111111111111111111111111");
        var outpoint = new OutPoint(hash, 3);
        var scriptSig = new BitcoinScript(new byte[] { 0x48, 0x30, 0x45 });
        var original = new TxInput(outpoint, scriptSig, 0xFFFFFFFE);

        var buffer = new byte[original.GetSerializedSize()];
        original.WriteTo(buffer);

        int offset = 0;
        var deserialized = TxInput.Read(buffer, ref offset);

        deserialized.PreviousOutput.Should().Be(original.PreviousOutput);
        deserialized.ScriptSig.AsSpan().ToArray().Should().Equal(original.ScriptSig.AsSpan().ToArray());
        deserialized.Sequence.Should().Be(original.Sequence);
        offset.Should().Be(buffer.Length);
    }

    [Fact]
    public void TxInput_NullScriptSig_Throws()
    {
        var act = () => new TxInput(OutPoint.Null, null!, 0);
        act.Should().Throw<ArgumentNullException>();
    }

    // ── WitnessData Tests ──────────────────────────────────────────────

    [Fact]
    public void WitnessData_Empty_HasNoItems()
    {
        WitnessData.Empty.IsEmpty.Should().BeTrue();
        WitnessData.Empty.Count.Should().Be(0);
    }

    [Fact]
    public void WitnessData_Construction_CopiesItems()
    {
        var items = new byte[][]
        {
            new byte[] { 0x30, 0x44, 0x02, 0x20 },
            new byte[] { 0x02, 0x03 }
        };
        var witness = new WitnessData(items);

        witness.Count.Should().Be(2);
        witness.IsEmpty.Should().BeFalse();
        witness.Items[0].Should().Equal(items[0]);
        witness.Items[1].Should().Equal(items[1]);

        // Verify defensive copy: mutating original does not affect witness.
        items[0][0] = 0xFF;
        witness.Items[0][0].Should().Be(0x30);
    }

    [Fact]
    public void WitnessData_Serialization_RoundTrip()
    {
        var items = new byte[][]
        {
            new byte[] { 0x01, 0x02, 0x03 },
            new byte[] { 0xAA, 0xBB }
        };
        var original = new WitnessData(items);

        var buffer = new byte[original.GetSerializedSize()];
        original.WriteTo(buffer);

        int offset = 0;
        var deserialized = WitnessData.Read(buffer, ref offset);

        deserialized.Count.Should().Be(original.Count);
        for (int i = 0; i < original.Count; i++)
        {
            deserialized.Items[i].Should().Equal(original.Items[i]);
        }
        offset.Should().Be(buffer.Length);
    }

    [Fact]
    public void WitnessData_Empty_Serialization_RoundTrip()
    {
        var original = WitnessData.Empty;

        var buffer = new byte[original.GetSerializedSize()];
        original.WriteTo(buffer);

        // Should be a single byte: 0x00 (compact size for 0 items)
        buffer.Should().Equal(new byte[] { 0x00 });

        int offset = 0;
        var deserialized = WitnessData.Read(buffer, ref offset);
        deserialized.IsEmpty.Should().BeTrue();
    }

    // ── Legacy Transaction Deserialization ──────────────────────────────

    private const string LegacyTxHex =
        "0100000001813f79011acb80925dfe69b3def355fe914bd1d96a3f5f71bf8303c6a989c7d1000000006b48" +
        "3045022100ed81ff192e75a3fd2304004dcadb746fa5e24c5031ccfcf21320b0277457c98f02207a986d95" +
        "5c6e0cb35d446a89d3f56100f4d7f67801c31967743a9c8e10615bed01210349fc4e631e3624a545de3f89" +
        "f5d8684c7b8138bd94bdd531d2e213bf016b278afeffffff02a135ef01000000001976a914bc3b654dca7e" +
        "56b04dca18f2566cdaf02e8d9ada88ac99c39800000000001976a9141c4bc762dd5423e332166702cb75f4" +
        "0df79fea1288ac19430600";

    // TxId = SHA256d(raw bytes) with bytes reversed for display convention
    private const string LegacyTxId = "452c629d67e41baec3ac6f04fe744b4b9617f8f859c63b3002f8684e7a4fee03";

    [Fact]
    public void LegacyTransaction_Deserialize_CorrectFields()
    {
        var tx = Transaction.Parse(LegacyTxHex);

        tx.Version.Should().Be(1);
        tx.Inputs.Count.Should().Be(1);
        tx.Outputs.Count.Should().Be(2);
        tx.LockTime.Should().Be(410393u);
        tx.HasWitness.Should().BeFalse();
        tx.IsCoinbase.Should().BeFalse();
    }

    [Fact]
    public void LegacyTransaction_TxId_MatchesExpected()
    {
        var tx = Transaction.Parse(LegacyTxHex);
        var txId = tx.GetTxId();

        txId.ToString().Should().Be(LegacyTxId);
    }

    [Fact]
    public void LegacyTransaction_WtxId_EqualsTxId()
    {
        var tx = Transaction.Parse(LegacyTxHex);

        tx.GetTxId().Should().Be(tx.GetWtxId());
    }

    [Fact]
    public void LegacyTransaction_OutputValues()
    {
        var tx = Transaction.Parse(LegacyTxHex);

        // Output 0: 0x01ef35a1 = 32,454,049 satoshis
        tx.Outputs[0].Value.Should().Be(32454049);

        // Output 1: 0x0098c399 = 10,011,545 satoshis
        tx.Outputs[1].Value.Should().Be(10011545);
    }

    // ── SegWit Transaction Deserialization ──────────────────────────────

    private const string SegWitTxHex =
        "02000000000101d70e3b089ba0c26c3dac9db5b37faecb03ac47543c94e3f6ae98b57a24b1e7cb0100000000" +
        "fdffffff0240420f0000000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00e1f50500000000" +
        "160014d85c2b71d0060b09c9886aeb815e50991dda124d02473044022071a13a270e1f23c87b243ed3ea239e" +
        "ed3c78d7e8d3e17b55e9e32dbaf2de752502205db67f5b181e6fe08b27817c7b1efce69e4d5b2a15b9eeb2e1" +
        "e6e6dbbe04459c012103adc58245cf28406af0ef5cc24b8afba7f1be6c72f279b642d85c48798685f86200000000";

    [Fact]
    public void SegWitTransaction_Deserialize_CorrectFields()
    {
        var tx = Transaction.Parse(SegWitTxHex);

        tx.Version.Should().Be(2);
        tx.Inputs.Count.Should().Be(1);
        tx.Outputs.Count.Should().Be(2);
        tx.HasWitness.Should().BeTrue();
        tx.LockTime.Should().Be(0u);
    }

    [Fact]
    public void SegWitTransaction_HasWitnessData()
    {
        var tx = Transaction.Parse(SegWitTxHex);

        tx.Inputs[0].Witness.IsEmpty.Should().BeFalse();
        tx.Inputs[0].Witness.Count.Should().Be(2);
    }

    [Fact]
    public void SegWitTransaction_OutputValues()
    {
        var tx = Transaction.Parse(SegWitTxHex);

        // Output 0: 1,000,000 satoshis (0x000F4240)
        tx.Outputs[0].Value.Should().Be(1_000_000);

        // Output 1: 100,000,000 satoshis (0x05F5E100)
        tx.Outputs[1].Value.Should().Be(100_000_000);
    }

    [Fact]
    public void SegWitTransaction_TxId_DiffersFromWtxId()
    {
        var tx = Transaction.Parse(SegWitTxHex);

        // For SegWit transactions, txid != wtxid
        tx.GetTxId().Should().NotBe(tx.GetWtxId());
    }

    // ── Coinbase Detection ─────────────────────────────────────────────

    [Fact]
    public void Transaction_IsCoinbase_WithNullOutpoint()
    {
        var coinbaseScript = new BitcoinScript(new byte[] { 0x03, 0x01, 0x02, 0x03 });
        var input = new TxInput(OutPoint.Null, coinbaseScript, TxInput.DefaultSequence);
        var output = new TxOutput(5000000000, new BitcoinScript(new byte[] { 0x76, 0xa9 }));

        var tx = new Transaction(1, new[] { input }, new[] { output }, 0);
        tx.IsCoinbase.Should().BeTrue();
    }

    [Fact]
    public void Transaction_NotCoinbase_WithNonNullOutpoint()
    {
        var hash = UInt256.Parse("0000000000000000000000000000000000000000000000000000000000000001");
        var outpoint = new OutPoint(hash, 0);
        var input = new TxInput(outpoint, BitcoinScript.Empty, TxInput.DefaultSequence);
        var output = new TxOutput(5000000000, new BitcoinScript(new byte[] { 0x76, 0xa9 }));

        var tx = new Transaction(1, new[] { input }, new[] { output }, 0);
        tx.IsCoinbase.Should().BeFalse();
    }

    [Fact]
    public void Transaction_NotCoinbase_WithMultipleInputs()
    {
        var input1 = new TxInput(OutPoint.Null, BitcoinScript.Empty, TxInput.DefaultSequence);
        var input2 = new TxInput(OutPoint.Null, BitcoinScript.Empty, TxInput.DefaultSequence);
        var output = new TxOutput(5000000000, new BitcoinScript(new byte[] { 0x76, 0xa9 }));

        var tx = new Transaction(1, new[] { input1, input2 }, new[] { output }, 0);
        tx.IsCoinbase.Should().BeFalse();
    }

    // ── Weight / VSize Calculation ─────────────────────────────────────

    [Fact]
    public void SegWitTransaction_Weight_And_VSize()
    {
        var tx = Transaction.Parse(SegWitTxHex);

        int totalSize = tx.GetSerializedSize();
        byte[] nonWitness = tx.ToNonWitnessBytes();
        int baseSize = nonWitness.Length;

        // Weight = base_size * 3 + total_size
        int expectedWeight = baseSize * 3 + totalSize;
        tx.GetWeight().Should().Be(expectedWeight);

        // VSize = ceil(weight / 4)
        int expectedVSize = (expectedWeight + 3) / 4;
        tx.GetVirtualSize().Should().Be(expectedVSize);
    }

    [Fact]
    public void LegacyTransaction_Weight_Is_FourTimesSize()
    {
        var tx = Transaction.Parse(LegacyTxHex);

        int size = tx.GetSerializedSize();
        // For non-witness transactions: base_size == total_size
        // Weight = size * 3 + size = size * 4
        tx.GetWeight().Should().Be(size * 4);
        tx.GetVirtualSize().Should().Be(size);
    }

    // ── Hex Round-Trip ─────────────────────────────────────────────────

    [Fact]
    public void LegacyTransaction_HexRoundTrip()
    {
        var tx = Transaction.Parse(LegacyTxHex);
        var reserialized = HexEncoding.Encode(tx.ToBytes());

        reserialized.Should().Be(LegacyTxHex);
    }

    [Fact]
    public void SegWitTransaction_HexRoundTrip()
    {
        var tx = Transaction.Parse(SegWitTxHex);
        var reserialized = HexEncoding.Encode(tx.ToBytes());

        reserialized.Should().Be(SegWitTxHex);
    }

    // ── Empty Witness vs No Witness ────────────────────────────────────

    [Fact]
    public void Transaction_WithoutWitness_NoMarkerFlagInSerialization()
    {
        var input = new TxInput(
            new OutPoint(UInt256.Parse("0000000000000000000000000000000000000000000000000000000000000001"), 0),
            BitcoinScript.Empty,
            TxInput.DefaultSequence);
        var output = new TxOutput(50000, new BitcoinScript(new byte[] { 0x76, 0xa9 }));

        var tx = new Transaction(1, new[] { input }, new[] { output }, 0);
        tx.HasWitness.Should().BeFalse();

        var bytes = tx.ToBytes();
        // After the 4-byte version, the next byte should be the input count (0x01),
        // NOT the marker byte (0x00).
        bytes[4].Should().Be(0x01); // input count
    }

    [Fact]
    public void Transaction_WithWitness_HasMarkerFlagInSerialization()
    {
        var input = new TxInput(
            new OutPoint(UInt256.Parse("0000000000000000000000000000000000000000000000000000000000000001"), 0),
            BitcoinScript.Empty,
            TxInput.DefaultSequence);
        input.Witness = new WitnessData(new byte[][] { new byte[] { 0x01 } });

        var output = new TxOutput(50000, new BitcoinScript(new byte[] { 0x76, 0xa9 }));

        var tx = new Transaction(1, new[] { input }, new[] { output }, 0);
        tx.HasWitness.Should().BeTrue();

        var bytes = tx.ToBytes();
        // After the 4-byte version, the marker (0x00) and flag (0x01) should be present.
        bytes[4].Should().Be(0x00); // marker
        bytes[5].Should().Be(0x01); // flag
    }

    // ── TryParse Tests ─────────────────────────────────────────────────

    [Fact]
    public void TryParse_ValidHex_ReturnsTrue()
    {
        Transaction.TryParse(LegacyTxHex, out var result).Should().BeTrue();
        result.Should().NotBeNull();
        result!.Version.Should().Be(1);
    }

    [Fact]
    public void TryParse_InvalidHex_ReturnsFalse()
    {
        Transaction.TryParse("not-valid-hex", out var result).Should().BeFalse();
        result.Should().BeNull();
    }

    [Fact]
    public void TryParse_Null_ReturnsFalse()
    {
        Transaction.TryParse(null, out var result).Should().BeFalse();
        result.Should().BeNull();
    }

    // ── ToString ────────────────────────────────────────────────────────

    [Fact]
    public void Transaction_ToString_ReturnsHex()
    {
        var tx = Transaction.Parse(LegacyTxHex);
        tx.ToString().Should().Be(LegacyTxHex);
    }

    // ── Sequence Constants ─────────────────────────────────────────────

    [Fact]
    public void TxInput_SequenceConstants_CorrectValues()
    {
        TxInput.DefaultSequence.Should().Be(0xFFFFFFFF);
        TxInput.SequenceLockTimeDisableFlag.Should().Be(0x80000000);
        TxInput.SequenceLockTimeMask.Should().Be(0x0000FFFF);
        TxInput.SequenceLockTimeTypeFlag.Should().Be(0x00400000);
    }

    // ── Input Sequence from Legacy Tx ──────────────────────────────────

    [Fact]
    public void LegacyTransaction_Input_Sequence()
    {
        var tx = Transaction.Parse(LegacyTxHex);
        // The legacy tx has sequence 0xFFFFFFFE for input 0
        tx.Inputs[0].Sequence.Should().Be(0xFFFFFFFE);
    }

    // ── SegWit Input ScriptSig and PreviousOutput ──────────────────────

    [Fact]
    public void SegWitTransaction_Input_HasEmptyScriptSig()
    {
        var tx = Transaction.Parse(SegWitTxHex);
        tx.Inputs[0].ScriptSig.Length.Should().Be(0);
    }

    [Fact]
    public void SegWitTransaction_Input_Sequence()
    {
        var tx = Transaction.Parse(SegWitTxHex);
        // fdffffff = 0xFFFFFFFD
        tx.Inputs[0].Sequence.Should().Be(0xFFFFFFFD);
        tx.Inputs[0].IsRbfSignaled.Should().BeTrue();
    }

}
