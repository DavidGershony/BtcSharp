using BtcSharp.Cryptography;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Cryptography;

public class UInt256Tests
{
    [Fact]
    public void Zero_IsZero()
    {
        UInt256.Zero.IsZero.Should().BeTrue();
    }

    [Fact]
    public void Create_FromBytes_RoundTrips()
    {
        var bytes = new byte[32];
        bytes[0] = 0xAB;
        bytes[31] = 0xCD;

        var hash = new UInt256(bytes);
        hash.ToBytes().Should().Equal(bytes);
    }

    [Fact]
    public void Parse_HexString()
    {
        var hex = "000000000000000000000000000000000000000000000000000000000000002a";
        var hash = UInt256.Parse(hex);
        var bytes = hash.ToBytes();
        bytes[31].Should().Be(0x2a);
    }

    [Fact]
    public void ToString_ProducesHex()
    {
        var bytes = new byte[32];
        bytes[31] = 0x2a;
        var hash = new UInt256(bytes);
        hash.ToString().Should().EndWith("2a");
    }

    [Fact]
    public void Equality_SameValues()
    {
        var a = new UInt256(new byte[32]);
        var b = new UInt256(new byte[32]);
        a.Should().Be(b);
    }
}
