using BtcSharp.Keys;
using BtcSharp.Network;
using BtcSharp.Script;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Script;

public class MultiSigTests
{
    // ── Helper to create deterministic compressed public key bytes (33 bytes) ──

    private static byte[] MakeCompressedPubKey(byte seed)
    {
        // Create a valid-looking 33-byte compressed public key.
        // Use a real key derived from a private key for correctness.
        var keyBytes = new byte[32];
        keyBytes[31] = seed == 0 ? (byte)1 : seed; // ensure non-zero
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, compressed: true, out var key);
        var pub = key!.GetPublicKey();
        var hex = pub.ToHex();
        key.Dispose();
        return BtcSharp.Encodings.HexEncoding.Decode(hex);
    }

    private static byte[] MakeUncompressedPubKey(byte seed)
    {
        var keyBytes = new byte[32];
        keyBytes[31] = seed == 0 ? (byte)1 : seed;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, compressed: false, out var key);
        var pub = key!.GetPublicKey();
        var hex = pub.ToHex();
        key.Dispose();
        return BtcSharp.Encodings.HexEncoding.Decode(hex);
    }

    // ── ScriptBuilder.MultiSig creation tests ──

    [Fact]
    public void MultiSig_1of1_CreatesValidScript()
    {
        var pk1 = MakeCompressedPubKey(1);
        var script = ScriptBuilder.MultiSig(1, new[] { pk1 });

        script.Should().NotBeNull();
        script.IsMultiSig.Should().BeTrue();

        var bytes = script.ToBytes();
        // OP_1 <33-byte push> OP_1 OP_CHECKMULTISIG
        bytes[0].Should().Be(0x51); // OP_1
        bytes[^2].Should().Be(0x51); // OP_1
        bytes[^1].Should().Be(0xae); // OP_CHECKMULTISIG
    }

    [Fact]
    public void MultiSig_2of3_CreatesValidScript()
    {
        var pk1 = MakeCompressedPubKey(1);
        var pk2 = MakeCompressedPubKey(2);
        var pk3 = MakeCompressedPubKey(3);

        var script = ScriptBuilder.MultiSig(2, new[] { pk1, pk2, pk3 });

        script.Should().NotBeNull();
        script.IsMultiSig.Should().BeTrue();

        var bytes = script.ToBytes();
        bytes[0].Should().Be(0x52); // OP_2
        bytes[^2].Should().Be(0x53); // OP_3
        bytes[^1].Should().Be(0xae); // OP_CHECKMULTISIG

        // Expected length: 1 (OP_2) + 3*(1+33) (keys) + 1 (OP_3) + 1 (OP_CHECKMULTISIG) = 105
        script.Length.Should().Be(105);
    }

    [Fact]
    public void MultiSig_1of2_CreatesValidScript()
    {
        var pk1 = MakeCompressedPubKey(1);
        var pk2 = MakeCompressedPubKey(2);

        var script = ScriptBuilder.MultiSig(1, new[] { pk1, pk2 });
        script.IsMultiSig.Should().BeTrue();

        var bytes = script.ToBytes();
        bytes[0].Should().Be(0x51); // OP_1
        bytes[^2].Should().Be(0x52); // OP_2
    }

    [Fact]
    public void MultiSig_3of3_CreatesValidScript()
    {
        var pk1 = MakeCompressedPubKey(1);
        var pk2 = MakeCompressedPubKey(2);
        var pk3 = MakeCompressedPubKey(3);

        var script = ScriptBuilder.MultiSig(3, new[] { pk1, pk2, pk3 });
        script.IsMultiSig.Should().BeTrue();
    }

    [Fact]
    public void MultiSig_WithUncompressedKeys_CreatesValidScript()
    {
        var pk1 = MakeUncompressedPubKey(1);
        var pk2 = MakeUncompressedPubKey(2);

        pk1.Length.Should().Be(65);
        pk2.Length.Should().Be(65);

        var script = ScriptBuilder.MultiSig(1, new[] { pk1, pk2 });
        script.IsMultiSig.Should().BeTrue();

        // Expected length: 1 (OP_1) + 2*(1+65) (keys) + 1 (OP_2) + 1 (OP_CHECKMULTISIG) = 135
        script.Length.Should().Be(135);
    }

    [Fact]
    public void MultiSig_ReadOnlyMemoryOverload_Works()
    {
        var pk1 = MakeCompressedPubKey(1);
        var pk2 = MakeCompressedPubKey(2);

        ReadOnlyMemory<byte> m1 = pk1;
        ReadOnlyMemory<byte> m2 = pk2;

        var script = ScriptBuilder.MultiSig(1, m1, m2);
        script.IsMultiSig.Should().BeTrue();
    }

    // ── Validation tests ──

    [Fact]
    public void MultiSig_M0_Throws()
    {
        var pk1 = MakeCompressedPubKey(1);
        var act = () => ScriptBuilder.MultiSig(0, new[] { pk1 });
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void MultiSig_MGreaterThanN_Throws()
    {
        var pk1 = MakeCompressedPubKey(1);
        var act = () => ScriptBuilder.MultiSig(2, new[] { pk1 });
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void MultiSig_NGreaterThan20_Throws()
    {
        var keys = new byte[21][];
        for (int i = 0; i < 21; i++)
            keys[i] = MakeCompressedPubKey((byte)(i + 1));

        var act = () => ScriptBuilder.MultiSig(1, keys);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void MultiSig_EmptyKeys_Throws()
    {
        var act = () => ScriptBuilder.MultiSig(1, Array.Empty<byte[]>());
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void MultiSig_WrongKeySize_Throws()
    {
        var badKey = new byte[32]; // not 33 or 65
        var act = () => ScriptBuilder.MultiSig(1, new[] { badKey });
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void MultiSig_NullKeys_Throws()
    {
        var act = () => ScriptBuilder.MultiSig(1, (byte[][])null!);
        act.Should().Throw<ArgumentNullException>();
    }

    // ── Script.IsMultiSig and TryGetMultiSigParameters tests ──

    [Fact]
    public void IsMultiSig_DetectsMultiSigScript()
    {
        var pk1 = MakeCompressedPubKey(1);
        var pk2 = MakeCompressedPubKey(2);
        var pk3 = MakeCompressedPubKey(3);

        var script = ScriptBuilder.MultiSig(2, new[] { pk1, pk2, pk3 });
        script.IsMultiSig.Should().BeTrue();
    }

    [Fact]
    public void IsMultiSig_ReturnsFalseForP2Pkh()
    {
        var script = BtcSharp.Script.Script.Parse("76a914" + "89abcdefabbaabbaabbaabbaabbaabbaabbaabba" + "88ac");
        script.IsMultiSig.Should().BeFalse();
    }

    [Fact]
    public void IsMultiSig_ReturnsFalseForP2Sh()
    {
        var script = BtcSharp.Script.Script.Parse("a914" + "89abcdefabbaabbaabbaabbaabbaabbaabbaabba" + "87");
        script.IsMultiSig.Should().BeFalse();
    }

    [Fact]
    public void IsMultiSig_ReturnsFalseForEmpty()
    {
        BtcSharp.Script.Script.Empty.IsMultiSig.Should().BeFalse();
    }

    [Fact]
    public void IsMultiSig_ReturnsFalseForOpReturn()
    {
        var script = ScriptBuilder.OpReturn(new byte[] { 0xde, 0xad });
        script.IsMultiSig.Should().BeFalse();
    }

    [Fact]
    public void TryGetMultiSigParameters_ExtractsCorrectValues()
    {
        var pk1 = MakeCompressedPubKey(1);
        var pk2 = MakeCompressedPubKey(2);
        var pk3 = MakeCompressedPubKey(3);

        var script = ScriptBuilder.MultiSig(2, new[] { pk1, pk2, pk3 });

        script.TryGetMultiSigParameters(out int m, out int n, out byte[][] pubkeys).Should().BeTrue();

        m.Should().Be(2);
        n.Should().Be(3);
        pubkeys.Should().HaveCount(3);
        pubkeys[0].Should().Equal(pk1);
        pubkeys[1].Should().Equal(pk2);
        pubkeys[2].Should().Equal(pk3);
    }

    [Fact]
    public void TryGetMultiSigParameters_1of1_ExtractsCorrectValues()
    {
        var pk1 = MakeCompressedPubKey(1);
        var script = ScriptBuilder.MultiSig(1, new[] { pk1 });

        script.TryGetMultiSigParameters(out int m, out int n, out byte[][] pubkeys).Should().BeTrue();

        m.Should().Be(1);
        n.Should().Be(1);
        pubkeys.Should().HaveCount(1);
        pubkeys[0].Should().Equal(pk1);
    }

    [Fact]
    public void TryGetMultiSigParameters_ReturnsFalseForNonMultiSig()
    {
        var script = ScriptBuilder.P2Pkh(new byte[20]);
        script.TryGetMultiSigParameters(out int m, out int n, out byte[][] pubkeys).Should().BeFalse();
        m.Should().Be(0);
        n.Should().Be(0);
        pubkeys.Should().BeEmpty();
    }

    // ── P2ShMultiSig tests ──

    [Fact]
    public void P2ShMultiSig_CreatesP2ShOutputAndRedeemScript()
    {
        var pk1 = MakeCompressedPubKey(1);
        var pk2 = MakeCompressedPubKey(2);

        var (outputScript, redeemScript) = ScriptBuilder.P2ShMultiSig(2, pk1, pk2);

        outputScript.IsP2Sh.Should().BeTrue();
        outputScript.Length.Should().Be(23);

        redeemScript.IsMultiSig.Should().BeTrue();
        redeemScript.TryGetMultiSigParameters(out int m, out int n, out _).Should().BeTrue();
        m.Should().Be(2);
        n.Should().Be(2);
    }

    [Fact]
    public void P2ShMultiSig_RedeemScriptMatchesBarMultiSig()
    {
        var pk1 = MakeCompressedPubKey(1);
        var pk2 = MakeCompressedPubKey(2);
        var pk3 = MakeCompressedPubKey(3);

        var (_, redeemScript) = ScriptBuilder.P2ShMultiSig(2, pk1, pk2, pk3);
        var bareMultiSig = ScriptBuilder.MultiSig(2, new[] { pk1, pk2, pk3 });

        redeemScript.Should().Be(bareMultiSig);
    }

    [Fact]
    public void P2ShMultiSig_OutputScriptContainsHash160OfRedeemScript()
    {
        var pk1 = MakeCompressedPubKey(1);
        var pk2 = MakeCompressedPubKey(2);

        var (outputScript, redeemScript) = ScriptBuilder.P2ShMultiSig(1, pk1, pk2);

        // Compute Hash160 of redeem script
        var hash160 = BtcSharp.Cryptography.BitcoinHash.Hash160(redeemScript.AsSpan());
        // Verify the output script wraps this hash
        var expectedOutputScript = ScriptBuilder.P2Sh(hash160.AsSpan());
        outputScript.Should().Be(expectedOutputScript);
    }

    // ── Round-trip: create -> detect -> extract -> recreate -> compare ──

    [Fact]
    public void MultiSig_RoundTrip_CreateDetectExtractRecreateCompare()
    {
        var pk1 = MakeCompressedPubKey(1);
        var pk2 = MakeCompressedPubKey(2);
        var pk3 = MakeCompressedPubKey(3);

        // Create
        var original = ScriptBuilder.MultiSig(2, new[] { pk1, pk2, pk3 });

        // Detect
        original.IsMultiSig.Should().BeTrue();

        // Extract
        original.TryGetMultiSigParameters(out int m, out int n, out byte[][] extractedKeys).Should().BeTrue();

        // Recreate
        var recreated = ScriptBuilder.MultiSig(m, extractedKeys);

        // Compare
        recreated.Should().Be(original);
        recreated.ToString().Should().Be(original.ToString());
    }

    [Fact]
    public void MultiSig_N16_MaximumDetectable()
    {
        // The parser only recognizes OP_1..OP_16 for both M and N,
        // so 16 is the maximum that IsMultiSig can detect.
        var keys = new byte[16][];
        for (int i = 0; i < 16; i++)
            keys[i] = MakeCompressedPubKey((byte)(i + 1));

        var script = ScriptBuilder.MultiSig(1, keys);
        script.IsMultiSig.Should().BeTrue();

        script.TryGetMultiSigParameters(out int m, out int n, out _).Should().BeTrue();
        m.Should().Be(1);
        n.Should().Be(16);
    }

    [Fact]
    public void MultiSig_N20_CreatesScriptButNotDetectedAsStandardMultiSig()
    {
        // The builder allows up to N=20, but the parser only detects up to N=16
        // because it looks for OP_1..OP_16 opcodes.
        var keys = new byte[20][];
        for (int i = 0; i < 20; i++)
            keys[i] = MakeCompressedPubKey((byte)(i + 1));

        var script = ScriptBuilder.MultiSig(1, keys);
        // Script is created successfully, but not detected as standard multisig template
        script.Should().NotBeNull();
        script.Length.Should().BeGreaterThan(0);
        // N=20 uses PushNumber(20) which produces a data push, not OP_16
        script.IsMultiSig.Should().BeFalse();
    }

    [Fact]
    public void MultiSig_MixedCompressedAndUncompressed_CreatesValidScript()
    {
        var pkCompressed = MakeCompressedPubKey(1);
        var pkUncompressed = MakeUncompressedPubKey(2);

        var script = ScriptBuilder.MultiSig(1, new[] { pkCompressed, pkUncompressed });
        script.IsMultiSig.Should().BeTrue();

        script.TryGetMultiSigParameters(out int m, out int n, out byte[][] extractedKeys).Should().BeTrue();
        m.Should().Be(1);
        n.Should().Be(2);
        extractedKeys[0].Length.Should().Be(33);
        extractedKeys[1].Length.Should().Be(65);
    }
}
