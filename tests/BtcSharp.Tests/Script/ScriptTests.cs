using BtcSharp.Script;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Script;

public class ScriptTests
{
    // ── Opcode value verification ───────────────────────────────────

    [Theory]
    [InlineData(Opcode.OP_0, 0x00)]
    [InlineData(Opcode.OP_PUSHDATA1, 0x4c)]
    [InlineData(Opcode.OP_PUSHDATA2, 0x4d)]
    [InlineData(Opcode.OP_PUSHDATA4, 0x4e)]
    [InlineData(Opcode.OP_1NEGATE, 0x4f)]
    [InlineData(Opcode.OP_RESERVED, 0x50)]
    [InlineData(Opcode.OP_1, 0x51)]
    [InlineData(Opcode.OP_16, 0x60)]
    [InlineData(Opcode.OP_NOP, 0x61)]
    [InlineData(Opcode.OP_IF, 0x63)]
    [InlineData(Opcode.OP_RETURN, 0x6a)]
    [InlineData(Opcode.OP_DUP, 0x76)]
    [InlineData(Opcode.OP_EQUAL, 0x87)]
    [InlineData(Opcode.OP_EQUALVERIFY, 0x88)]
    [InlineData(Opcode.OP_HASH160, 0xa9)]
    [InlineData(Opcode.OP_CHECKSIG, 0xac)]
    [InlineData(Opcode.OP_CHECKMULTISIG, 0xae)]
    [InlineData(Opcode.OP_CHECKLOCKTIMEVERIFY, 0xb1)]
    [InlineData(Opcode.OP_CHECKSEQUENCEVERIFY, 0xb2)]
    [InlineData(Opcode.OP_CHECKSIGADD, 0xba)]
    [InlineData(Opcode.OP_INVALIDOPCODE, 0xff)]
    public void Opcode_HasCorrectValue(Opcode opcode, int expectedValue)
    {
        ((byte)opcode).Should().Be((byte)expectedValue);
    }

    [Fact]
    public void Opcode_NumberOpcodes_AreContiguous()
    {
        // OP_1 through OP_16 should be 0x51..0x60
        for (int i = 1; i <= 16; i++)
        {
            var expected = (byte)(0x50 + i);
            var opcode = (Opcode)expected;
            ((byte)opcode).Should().Be(expected);
        }
    }

    [Fact]
    public void Opcode_Aliases_MatchValues()
    {
        // OP_FALSE == OP_0
        Opcode.OP_FALSE.Should().Be(Opcode.OP_0);
        ((byte)Opcode.OP_FALSE).Should().Be(0x00);

        // OP_TRUE == OP_1
        Opcode.OP_TRUE.Should().Be(Opcode.OP_1);
        ((byte)Opcode.OP_TRUE).Should().Be(0x51);
    }

    // ── Script creation ─────────────────────────────────────────────

    [Fact]
    public void Script_Empty_HasZeroLength()
    {
        BtcSharp.Script.Script.Empty.Length.Should().Be(0);
        BtcSharp.Script.Script.Empty.ToBytes().Should().BeEmpty();
    }

    [Fact]
    public void Script_FromBytes_CopiesData()
    {
        byte[] original = { 0x76, 0xa9, 0x14 };
        var script = new BtcSharp.Script.Script(original);

        // Mutating original should not affect the script
        original[0] = 0xff;
        script.AsSpan()[0].Should().Be(0x76);
    }

    [Fact]
    public void Script_ToBytes_ReturnsCopy()
    {
        var script = new BtcSharp.Script.Script(new byte[] { 0xaa, 0xbb });
        var bytes1 = script.ToBytes();
        var bytes2 = script.ToBytes();

        bytes1.Should().Equal(bytes2);
        bytes1.Should().NotBeSameAs(bytes2);
    }

    [Fact]
    public void Script_Length_ReturnsCorrectSize()
    {
        var script = new BtcSharp.Script.Script(new byte[] { 1, 2, 3, 4, 5 });
        script.Length.Should().Be(5);
    }

    // ── Hex parsing round-trip ──────────────────────────────────────

    [Fact]
    public void Script_Parse_RoundTrip()
    {
        var hex = "76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac";
        var script = BtcSharp.Script.Script.Parse(hex);
        script.ToString().Should().Be(hex);
    }

    [Fact]
    public void Script_Parse_EmptyString()
    {
        var script = BtcSharp.Script.Script.Parse("");
        script.Length.Should().Be(0);
        script.Should().Be(BtcSharp.Script.Script.Empty);
    }

    [Fact]
    public void Script_Parse_InvalidHex_Throws()
    {
        var act = () => BtcSharp.Script.Script.Parse("xyz");
        act.Should().Throw<FormatException>();
    }

    [Fact]
    public void Script_Parse_Null_Throws()
    {
        var act = () => BtcSharp.Script.Script.Parse(null!);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void Script_TryParse_ValidHex_ReturnsTrue()
    {
        BtcSharp.Script.Script.TryParse("76a914", out var result).Should().BeTrue();
        result.Should().NotBeNull();
        result!.Length.Should().Be(3);
    }

    [Fact]
    public void Script_TryParse_InvalidHex_ReturnsFalse()
    {
        BtcSharp.Script.Script.TryParse("gg", out var result).Should().BeFalse();
        result.Should().BeNull();
    }

    [Fact]
    public void Script_TryParse_OddLength_ReturnsFalse()
    {
        BtcSharp.Script.Script.TryParse("abc", out var result).Should().BeFalse();
        result.Should().BeNull();
    }

    [Fact]
    public void Script_TryParse_Null_ReturnsFalse()
    {
        BtcSharp.Script.Script.TryParse(null, out var result).Should().BeFalse();
        result.Should().BeNull();
    }

    // ── Standard template detection ─────────────────────────────────

    [Fact]
    public void IsP2Pkh_Recognizes_P2PKH_Script()
    {
        // OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
        var hex = "76a914" + "89abcdefabbaabbaabbaabbaabbaabbaabbaabba" + "88ac";
        var script = BtcSharp.Script.Script.Parse(hex);
        script.IsP2Pkh.Should().BeTrue();
        script.IsP2Sh.Should().BeFalse();
        script.IsP2Wpkh.Should().BeFalse();
        script.IsP2Wsh.Should().BeFalse();
        script.IsP2Tr.Should().BeFalse();
        script.IsOpReturn.Should().BeFalse();
    }

    [Fact]
    public void IsP2Sh_Recognizes_P2SH_Script()
    {
        // OP_HASH160 <20 bytes> OP_EQUAL
        var hex = "a914" + "89abcdefabbaabbaabbaabbaabbaabbaabbaabba" + "87";
        var script = BtcSharp.Script.Script.Parse(hex);
        script.IsP2Sh.Should().BeTrue();
        script.IsP2Pkh.Should().BeFalse();
    }

    [Fact]
    public void IsP2Wpkh_Recognizes_P2WPKH_Script()
    {
        // OP_0 <20 bytes>
        var hex = "0014" + "89abcdefabbaabbaabbaabbaabbaabbaabbaabba";
        var script = BtcSharp.Script.Script.Parse(hex);
        script.IsP2Wpkh.Should().BeTrue();
        script.IsP2Wsh.Should().BeFalse();
    }

    [Fact]
    public void IsP2Wsh_Recognizes_P2WSH_Script()
    {
        // OP_0 <32 bytes>
        var hex = "0020" + "89abcdefabbaabbaabbaabbaabbaabbaabbaabba89abcdefabbaabbaabbaabba";
        var script = BtcSharp.Script.Script.Parse(hex);
        script.IsP2Wsh.Should().BeTrue();
        script.IsP2Wpkh.Should().BeFalse();
    }

    [Fact]
    public void IsP2Tr_Recognizes_P2TR_Script()
    {
        // OP_1 <32 bytes>
        var hex = "5120" + "89abcdefabbaabbaabbaabbaabbaabbaabbaabba89abcdefabbaabbaabbaabba";
        var script = BtcSharp.Script.Script.Parse(hex);
        script.IsP2Tr.Should().BeTrue();
        script.IsP2Wsh.Should().BeFalse();
    }

    [Fact]
    public void IsOpReturn_Recognizes_OpReturn_Script()
    {
        // OP_RETURN followed by some data
        var hex = "6a" + "04" + "deadbeef";
        var script = BtcSharp.Script.Script.Parse(hex);
        script.IsOpReturn.Should().BeTrue();
        script.IsP2Pkh.Should().BeFalse();
    }

    [Fact]
    public void IsOpReturn_BareOpReturn()
    {
        var script = BtcSharp.Script.Script.Parse("6a");
        script.IsOpReturn.Should().BeTrue();
    }

    // ── Witness version extraction ──────────────────────────────────

    [Fact]
    public void GetWitnessVersion_P2WPKH_ReturnsZero()
    {
        // OP_0 <20 bytes>
        var hex = "0014" + "89abcdefabbaabbaabbaabbaabbaabbaabbaabba";
        var script = BtcSharp.Script.Script.Parse(hex);
        script.GetWitnessVersion().Should().Be(0);
    }

    [Fact]
    public void GetWitnessVersion_P2WSH_ReturnsZero()
    {
        // OP_0 <32 bytes>
        var hex = "0020" + "89abcdefabbaabbaabbaabbaabbaabbaabbaabba89abcdefabbaabbaabbaabba";
        var script = BtcSharp.Script.Script.Parse(hex);
        script.GetWitnessVersion().Should().Be(0);
    }

    [Fact]
    public void GetWitnessVersion_P2TR_ReturnsOne()
    {
        // OP_1 <32 bytes>
        var hex = "5120" + "89abcdefabbaabbaabbaabbaabbaabbaabbaabba89abcdefabbaabbaabbaabba";
        var script = BtcSharp.Script.Script.Parse(hex);
        script.GetWitnessVersion().Should().Be(1);
    }

    [Fact]
    public void GetWitnessVersion_Version16_Returns16()
    {
        // OP_16 (0x60) + push 20 bytes
        var hex = "6014" + "89abcdefabbaabbaabbaabbaabbaabbaabbaabba";
        var script = BtcSharp.Script.Script.Parse(hex);
        script.GetWitnessVersion().Should().Be(16);
    }

    [Fact]
    public void GetWitnessVersion_NotWitnessProgram_ReturnsMinusOne()
    {
        // A P2PKH script is not a witness program
        var hex = "76a914" + "89abcdefabbaabbaabbaabbaabbaabbaabbaabba" + "88ac";
        var script = BtcSharp.Script.Script.Parse(hex);
        script.GetWitnessVersion().Should().Be(-1);
    }

    [Fact]
    public void GetWitnessVersion_TooShort_ReturnsMinusOne()
    {
        // Only 3 bytes, which is less than minimum (4)
        var script = BtcSharp.Script.Script.Parse("000101");
        script.GetWitnessVersion().Should().Be(-1);
    }

    [Fact]
    public void GetWitnessVersion_ProgramTooShort_ReturnsMinusOne()
    {
        // OP_0 + push 1 byte (less than 2)
        var script = BtcSharp.Script.Script.Parse("0001ff");
        script.GetWitnessVersion().Should().Be(-1);
    }

    [Fact]
    public void GetWitnessVersion_LengthMismatch_ReturnsMinusOne()
    {
        // OP_0 + claims 20 bytes but only 10 bytes follow
        var hex = "0014" + "89abcdefabbaabbaabba";
        var script = BtcSharp.Script.Script.Parse(hex);
        script.GetWitnessVersion().Should().Be(-1);
    }

    // ── Equality tests ──────────────────────────────────────────────

    [Fact]
    public void Script_Equality_SameContent()
    {
        var a = BtcSharp.Script.Script.Parse("76a914");
        var b = BtcSharp.Script.Script.Parse("76a914");
        a.Equals(b).Should().BeTrue();
        (a == b).Should().BeTrue();
        (a != b).Should().BeFalse();
        a.GetHashCode().Should().Be(b.GetHashCode());
    }

    [Fact]
    public void Script_Equality_DifferentContent()
    {
        var a = BtcSharp.Script.Script.Parse("76a914");
        var b = BtcSharp.Script.Script.Parse("76a915");
        a.Equals(b).Should().BeFalse();
        (a == b).Should().BeFalse();
        (a != b).Should().BeTrue();
    }

    [Fact]
    public void Script_Equality_NullHandling()
    {
        var script = BtcSharp.Script.Script.Parse("76a914");
        script.Equals(null).Should().BeFalse();
        (script == null).Should().BeFalse();
        (null == script).Should().BeFalse();

        BtcSharp.Script.Script? nullScript = null;
        (nullScript == null).Should().BeTrue();
        (nullScript != null).Should().BeFalse();
    }

    [Fact]
    public void Script_Equality_SameReference()
    {
        var script = BtcSharp.Script.Script.Parse("76a914");
        var sameRef = script;
        script.Equals(sameRef).Should().BeTrue();
        (script == sameRef).Should().BeTrue();
    }

    [Fact]
    public void Script_Equals_Object_Overload()
    {
        var a = BtcSharp.Script.Script.Parse("76a914");
        object b = BtcSharp.Script.Script.Parse("76a914");
        a.Equals(b).Should().BeTrue();
        a.Equals("not a script").Should().BeFalse();
    }

    // ── ScriptBuilder fluent API ────────────────────────────────────

    [Fact]
    public void ScriptBuilder_Op_AppendsOpcode()
    {
        var script = new ScriptBuilder()
            .Op(Opcode.OP_DUP)
            .Op(Opcode.OP_HASH160)
            .Build();

        script.Length.Should().Be(2);
        script.AsSpan()[0].Should().Be(0x76);
        script.AsSpan()[1].Should().Be(0xa9);
    }

    [Fact]
    public void ScriptBuilder_Chaining()
    {
        var script = new ScriptBuilder()
            .Op(Opcode.OP_DUP)
            .Op(Opcode.OP_HASH160)
            .Op(Opcode.OP_EQUALVERIFY)
            .Op(Opcode.OP_CHECKSIG)
            .Build();

        script.Length.Should().Be(4);
    }

    // ── ScriptBuilder standard factories ────────────────────────────

    [Fact]
    public void ScriptBuilder_P2Pkh_ProducesCorrectScript()
    {
        var hash = new byte[20];
        hash[0] = 0x89;
        hash[19] = 0xba;

        var script = ScriptBuilder.P2Pkh(hash);
        script.IsP2Pkh.Should().BeTrue();
        script.Length.Should().Be(25);

        // Verify exact byte pattern
        var bytes = script.ToBytes();
        bytes[0].Should().Be(0x76);  // OP_DUP
        bytes[1].Should().Be(0xa9);  // OP_HASH160
        bytes[2].Should().Be(0x14);  // Push 20 bytes
        bytes[3].Should().Be(0x89);  // First hash byte
        bytes[22].Should().Be(0xba); // Last hash byte
        bytes[23].Should().Be(0x88); // OP_EQUALVERIFY
        bytes[24].Should().Be(0xac); // OP_CHECKSIG
    }

    [Fact]
    public void ScriptBuilder_P2Sh_ProducesCorrectScript()
    {
        var hash = new byte[20];
        var script = ScriptBuilder.P2Sh(hash);
        script.IsP2Sh.Should().BeTrue();
        script.Length.Should().Be(23);

        var bytes = script.ToBytes();
        bytes[0].Should().Be(0xa9);  // OP_HASH160
        bytes[1].Should().Be(0x14);  // Push 20 bytes
        bytes[22].Should().Be(0x87); // OP_EQUAL
    }

    [Fact]
    public void ScriptBuilder_P2Wpkh_ProducesCorrectScript()
    {
        var hash = new byte[20];
        var script = ScriptBuilder.P2Wpkh(hash);
        script.IsP2Wpkh.Should().BeTrue();
        script.Length.Should().Be(22);
        script.GetWitnessVersion().Should().Be(0);

        var bytes = script.ToBytes();
        bytes[0].Should().Be(0x00);  // OP_0
        bytes[1].Should().Be(0x14);  // Push 20 bytes
    }

    [Fact]
    public void ScriptBuilder_P2Wsh_ProducesCorrectScript()
    {
        var hash = new byte[32];
        var script = ScriptBuilder.P2Wsh(hash);
        script.IsP2Wsh.Should().BeTrue();
        script.Length.Should().Be(34);
        script.GetWitnessVersion().Should().Be(0);

        var bytes = script.ToBytes();
        bytes[0].Should().Be(0x00);  // OP_0
        bytes[1].Should().Be(0x20);  // Push 32 bytes
    }

    [Fact]
    public void ScriptBuilder_P2Tr_ProducesCorrectScript()
    {
        var key = new byte[32];
        var script = ScriptBuilder.P2Tr(key);
        script.IsP2Tr.Should().BeTrue();
        script.Length.Should().Be(34);
        script.GetWitnessVersion().Should().Be(1);

        var bytes = script.ToBytes();
        bytes[0].Should().Be(0x51);  // OP_1
        bytes[1].Should().Be(0x20);  // Push 32 bytes
    }

    [Fact]
    public void ScriptBuilder_OpReturn_ProducesCorrectScript()
    {
        var data = new byte[] { 0xde, 0xad, 0xbe, 0xef };
        var script = ScriptBuilder.OpReturn(data);
        script.IsOpReturn.Should().BeTrue();

        var bytes = script.ToBytes();
        bytes[0].Should().Be(0x6a); // OP_RETURN
        bytes[1].Should().Be(0x04); // Push 4 bytes
        bytes[2].Should().Be(0xde);
        bytes[3].Should().Be(0xad);
        bytes[4].Should().Be(0xbe);
        bytes[5].Should().Be(0xef);
    }

    [Fact]
    public void ScriptBuilder_OpReturn_EmptyData()
    {
        var script = ScriptBuilder.OpReturn(ReadOnlySpan<byte>.Empty);
        script.IsOpReturn.Should().BeTrue();
        script.Length.Should().Be(1); // Just OP_RETURN
    }

    [Fact]
    public void ScriptBuilder_P2Pkh_WrongSize_Throws()
    {
        var act = () => ScriptBuilder.P2Pkh(new byte[19]);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void ScriptBuilder_P2Sh_WrongSize_Throws()
    {
        var act = () => ScriptBuilder.P2Sh(new byte[21]);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void ScriptBuilder_P2Wpkh_WrongSize_Throws()
    {
        var act = () => ScriptBuilder.P2Wpkh(new byte[32]);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void ScriptBuilder_P2Wsh_WrongSize_Throws()
    {
        var act = () => ScriptBuilder.P2Wsh(new byte[20]);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void ScriptBuilder_P2Tr_WrongSize_Throws()
    {
        var act = () => ScriptBuilder.P2Tr(new byte[33]);
        act.Should().Throw<ArgumentException>();
    }

    // ── PushData minimal encoding tests ─────────────────────────────

    [Fact]
    public void PushData_Empty_ProducesOP_0()
    {
        var script = new ScriptBuilder()
            .PushData(ReadOnlySpan<byte>.Empty)
            .Build();

        script.Length.Should().Be(1);
        script.AsSpan()[0].Should().Be(0x00); // OP_0
    }

    [Fact]
    public void PushData_SingleByte_1Through16_ProducesMinimalOpcode()
    {
        for (byte val = 1; val <= 16; val++)
        {
            var script = new ScriptBuilder()
                .PushData(new ReadOnlySpan<byte>(new[] { val }))
                .Build();

            script.Length.Should().Be(1);
            script.AsSpan()[0].Should().Be((byte)(0x50 + val)); // OP_1 through OP_16
        }
    }

    [Fact]
    public void PushData_SingleByte_0x81_ProducesOP_1NEGATE()
    {
        var script = new ScriptBuilder()
            .PushData(new byte[] { 0x81 })
            .Build();

        script.Length.Should().Be(1);
        script.AsSpan()[0].Should().Be(0x4f); // OP_1NEGATE
    }

    [Fact]
    public void PushData_SingleByte_Other_UsesDirectPush()
    {
        // 0x17 = 23, should be direct push not an OP_N
        var script = new ScriptBuilder()
            .PushData(new byte[] { 0x17 })
            .Build();

        script.Length.Should().Be(2);
        script.AsSpan()[0].Should().Be(0x01); // Push 1 byte
        script.AsSpan()[1].Should().Be(0x17); // The data
    }

    [Fact]
    public void PushData_75Bytes_UsesDirectPush()
    {
        var data = new byte[75];
        data[0] = 0xaa;
        data[74] = 0xbb;

        var script = new ScriptBuilder()
            .PushData(data)
            .Build();

        script.Length.Should().Be(76); // 1 length byte + 75 data
        script.AsSpan()[0].Should().Be(75);
        script.AsSpan()[1].Should().Be(0xaa);
        script.AsSpan()[75].Should().Be(0xbb);
    }

    [Fact]
    public void PushData_76Bytes_UsesOP_PUSHDATA1()
    {
        var data = new byte[76];
        data[0] = 0xcc;

        var script = new ScriptBuilder()
            .PushData(data)
            .Build();

        script.Length.Should().Be(78); // OP_PUSHDATA1 + 1 len byte + 76 data
        script.AsSpan()[0].Should().Be(0x4c); // OP_PUSHDATA1
        script.AsSpan()[1].Should().Be(76);
        script.AsSpan()[2].Should().Be(0xcc);
    }

    [Fact]
    public void PushData_255Bytes_UsesOP_PUSHDATA1()
    {
        var data = new byte[255];
        var script = new ScriptBuilder()
            .PushData(data)
            .Build();

        script.Length.Should().Be(257); // OP_PUSHDATA1 + 1 len byte + 255 data
        script.AsSpan()[0].Should().Be(0x4c); // OP_PUSHDATA1
        script.AsSpan()[1].Should().Be(255);
    }

    [Fact]
    public void PushData_256Bytes_UsesOP_PUSHDATA2()
    {
        var data = new byte[256];
        var script = new ScriptBuilder()
            .PushData(data)
            .Build();

        script.Length.Should().Be(259); // OP_PUSHDATA2 + 2 len bytes + 256 data
        script.AsSpan()[0].Should().Be(0x4d); // OP_PUSHDATA2
        script.AsSpan()[1].Should().Be(0x00); // 256 in LE = 0x0100
        script.AsSpan()[2].Should().Be(0x01);
    }

    [Fact]
    public void PushData_ByteArray_Overload()
    {
        var data = new byte[] { 0xab, 0xcd };
        var script = new ScriptBuilder()
            .PushData(data)
            .Build();

        script.Length.Should().Be(3); // 1 length byte + 2 data bytes
        script.AsSpan()[0].Should().Be(2);
        script.AsSpan()[1].Should().Be(0xab);
        script.AsSpan()[2].Should().Be(0xcd);
    }

    // ── PushNumber tests ────────────────────────────────────────────

    [Fact]
    public void PushNumber_Zero_ProducesOP_0()
    {
        var script = new ScriptBuilder()
            .PushNumber(0)
            .Build();

        script.Length.Should().Be(1);
        script.AsSpan()[0].Should().Be(0x00); // OP_0
    }

    [Fact]
    public void PushNumber_MinusOne_ProducesOP_1NEGATE()
    {
        var script = new ScriptBuilder()
            .PushNumber(-1)
            .Build();

        script.Length.Should().Be(1);
        script.AsSpan()[0].Should().Be(0x4f); // OP_1NEGATE
    }

    [Theory]
    [InlineData(1, 0x51)]
    [InlineData(2, 0x52)]
    [InlineData(15, 0x5f)]
    [InlineData(16, 0x60)]
    public void PushNumber_1Through16_ProducesOpcodes(int value, int expectedOpcode)
    {
        var script = new ScriptBuilder()
            .PushNumber(value)
            .Build();

        script.Length.Should().Be(1);
        script.AsSpan()[0].Should().Be((byte)expectedOpcode);
    }

    [Fact]
    public void PushNumber_17_ProducesEncodedBytes()
    {
        var script = new ScriptBuilder()
            .PushNumber(17)
            .Build();

        // 17 = 0x11, encoded as 1-byte push: [0x01, 0x11]
        script.Length.Should().Be(2);
        script.AsSpan()[0].Should().Be(0x01); // Push 1 byte
        script.AsSpan()[1].Should().Be(0x11); // 17
    }

    [Fact]
    public void PushNumber_128_ProducesEncodedBytes()
    {
        var script = new ScriptBuilder()
            .PushNumber(128)
            .Build();

        // 128 = 0x80, but high bit is sign bit, so needs extra byte: [0x80, 0x00]
        script.Length.Should().Be(3);
        script.AsSpan()[0].Should().Be(0x02); // Push 2 bytes
        script.AsSpan()[1].Should().Be(0x80);
        script.AsSpan()[2].Should().Be(0x00);
    }

    [Fact]
    public void PushNumber_Negative2_ProducesEncodedBytes()
    {
        var script = new ScriptBuilder()
            .PushNumber(-2)
            .Build();

        // -2: absolute value 2 = 0x02, with sign bit: 0x82
        script.Length.Should().Be(2);
        script.AsSpan()[0].Should().Be(0x01); // Push 1 byte
        script.AsSpan()[1].Should().Be(0x82); // -2 in script number encoding
    }

    [Fact]
    public void PushNumber_256_ProducesEncodedBytes()
    {
        var script = new ScriptBuilder()
            .PushNumber(256)
            .Build();

        // 256 = 0x0100 LE
        script.Length.Should().Be(3);
        script.AsSpan()[0].Should().Be(0x02); // Push 2 bytes
        script.AsSpan()[1].Should().Be(0x00);
        script.AsSpan()[2].Should().Be(0x01);
    }

    // ── Complex script building tests ───────────────────────────────

    [Fact]
    public void ScriptBuilder_ManualP2PKH_MatchesFactory()
    {
        var hash = new byte[20];
        for (int i = 0; i < 20; i++) hash[i] = (byte)i;

        var fromFactory = ScriptBuilder.P2Pkh(hash);
        var manual = new ScriptBuilder()
            .Op(Opcode.OP_DUP)
            .Op(Opcode.OP_HASH160)
            .PushData(hash)
            .Op(Opcode.OP_EQUALVERIFY)
            .Op(Opcode.OP_CHECKSIG)
            .Build();

        fromFactory.Should().Be(manual);
    }

    [Fact]
    public void ScriptBuilder_Multisig_2of3()
    {
        // Build a simple 2-of-3 multisig script
        var key1 = new byte[33];
        var key2 = new byte[33];
        var key3 = new byte[33];
        key1[0] = 0x02;
        key2[0] = 0x03;
        key3[0] = 0x02;

        var script = new ScriptBuilder()
            .PushNumber(2)
            .PushData(key1)
            .PushData(key2)
            .PushData(key3)
            .PushNumber(3)
            .Op(Opcode.OP_CHECKMULTISIG)
            .Build();

        var bytes = script.ToBytes();
        bytes[0].Should().Be(0x52); // OP_2
        bytes[1].Should().Be(33);   // Push 33 bytes (key1)
        // Each key is: 1 (length byte) + 33 (data) = 34 bytes
        // OP_3 is at index: 1 (OP_2) + 34 (key1) + 34 (key2) + 34 (key3) = 103
        bytes[103].Should().Be(0x53); // OP_3
        bytes[^1].Should().Be(0xae); // OP_CHECKMULTISIG
    }
}
