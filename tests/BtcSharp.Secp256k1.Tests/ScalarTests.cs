using FluentAssertions;
using Xunit;

namespace BtcSharp.Secp256k1.Tests;

public class ScalarTests
{
    [Fact]
    public void Zero_IsZero()
    {
        Scalar.Zero.IsZero.Should().BeTrue();
    }

    [Fact]
    public void One_IsNotZero()
    {
        Scalar.One.IsZero.Should().BeFalse();
        Scalar.One.IsOne.Should().BeTrue();
    }

    [Fact]
    public void Create_FromBytes_RoundTrips()
    {
        // Known 32-byte value
        var bytes = new byte[32];
        bytes[31] = 42;
        var scalar = Scalar.Create(bytes, out int overflow);
        overflow.Should().Be(0);

        Span<byte> output = stackalloc byte[32];
        scalar.WriteTo(output);
        output.ToArray().Should().Equal(bytes);
    }

    [Fact]
    public void Create_OverflowDetected_WhenGreaterThanOrEqualToN()
    {
        // N (group order) itself should overflow
        var nBytes = Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
        var scalar = Scalar.Create(nBytes, out int overflow);
        overflow.Should().NotBe(0);
    }

    [Fact]
    public void TryCreate_RejectsOverflow()
    {
        var nBytes = Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
        var result = Scalar.TryCreate(nBytes, out var scalar);
        result.Should().BeFalse();
        scalar.IsZero.Should().BeTrue();
    }

    [Fact]
    public void TryCreate_AcceptsValidValue()
    {
        var bytes = new byte[32];
        bytes[31] = 42;
        var result = Scalar.TryCreate(bytes, out var scalar);
        result.Should().BeTrue();
        scalar.IsZero.Should().BeFalse();
    }

    [Fact]
    public void Add_OneAndOne_Equals_Two()
    {
        var two = Scalar.One.Add(in Scalar.One, out int overflow);
        overflow.Should().Be(0);

        Span<byte> bytes = stackalloc byte[32];
        two.WriteTo(bytes);
        bytes[31].Should().Be(2);
    }

    [Fact]
    public void Negate_One_Equals_NMinusOne()
    {
        var neg = Scalar.One.Negate();
        neg.IsZero.Should().BeFalse();

        // neg + 1 should be 0
        var sum = neg.Add(in Scalar.One, out _);
        sum.IsZero.Should().BeTrue();
    }

    [Fact]
    public void Negate_Zero_IsZero()
    {
        var neg = Scalar.Zero.Negate();
        neg.IsZero.Should().BeTrue();
    }

    [Fact]
    public void Multiply_OneTimesX_Equals_X()
    {
        var bytes = new byte[32];
        bytes[31] = 7;
        var x = Scalar.Create(bytes, out _);

        var result = Scalar.One.Multiply(in x);

        Span<byte> outBytes = stackalloc byte[32];
        result.WriteTo(outBytes);
        outBytes.ToArray().Should().Equal(bytes);
    }

    [Fact]
    public void Multiply_ZeroTimesX_IsZero()
    {
        var bytes = new byte[32];
        bytes[31] = 42;
        var x = Scalar.Create(bytes, out _);

        var result = Scalar.Zero.Multiply(in x);
        result.IsZero.Should().BeTrue();
    }

    [Fact]
    public void Inverse_OfOne_IsOne()
    {
        var inv = Scalar.One.Inverse();
        inv.IsOne.Should().BeTrue();
    }

    [Fact]
    public void Inverse_TimesOriginal_IsOne()
    {
        // Use some non-trivial scalar
        var bytes = new byte[32];
        bytes[31] = 42;
        var x = Scalar.Create(bytes, out _);

        var inv = x.Inverse();
        var product = x.Multiply(in inv);
        product.IsOne.Should().BeTrue();
    }

    [Fact]
    public void Sqr_OfTwo_IsFour()
    {
        var bytes = new byte[32];
        bytes[31] = 2;
        var two = Scalar.Create(bytes, out _);

        var four = two.Sqr();

        Span<byte> outBytes = stackalloc byte[32];
        four.WriteTo(outBytes);
        outBytes[31].Should().Be(4);
    }

    [Fact]
    public void IsHigh_ForSmallValue_IsFalse()
    {
        Scalar.One.IsHigh.Should().BeFalse();
    }

    [Fact]
    public void IsHigh_ForNMinusOne_IsTrue()
    {
        // N-1 should be high (it's > N/2)
        var nMinus1Bytes = Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140");
        var nMinus1 = Scalar.Create(nMinus1Bytes, out int overflow);
        overflow.Should().Be(0);
        nMinus1.IsHigh.Should().BeTrue();
    }

    [Fact]
    public void Half_OfTwo_IsOne()
    {
        var bytes = new byte[32];
        bytes[31] = 2;
        var two = Scalar.Create(bytes, out _);

        var half = two.Half();
        half.IsOne.Should().BeTrue();
    }

    [Fact]
    public void Half_OfOne_TimesTwo_IsOne()
    {
        // Half of 1 should give (N+1)/2, and (N+1)/2 * 2 should give 1
        var half = Scalar.One.Half();

        var bytes = new byte[32];
        bytes[31] = 2;
        var two = Scalar.Create(bytes, out _);

        var product = half.Multiply(in two);
        product.IsOne.Should().BeTrue();
    }

    [Fact]
    public void Equality_SameValues_AreEqual()
    {
        var bytes = new byte[32];
        bytes[31] = 100;
        var a = Scalar.Create(bytes, out _);
        var b = Scalar.Create(bytes, out _);
        a.Should().Be(b);
        (a == b).Should().BeTrue();
        (a != b).Should().BeFalse();
    }

    [Fact]
    public void Equality_DifferentValues_AreNotEqual()
    {
        var bytesA = new byte[32];
        bytesA[31] = 1;
        var bytesB = new byte[32];
        bytesB[31] = 2;
        var a = Scalar.Create(bytesA, out _);
        var b = Scalar.Create(bytesB, out _);
        a.Should().NotBe(b);
        (a == b).Should().BeFalse();
        (a != b).Should().BeTrue();
    }

    [Fact]
    public void ToBytes_RoundTrips()
    {
        var bytes = new byte[32];
        bytes[31] = 42;
        bytes[0] = 1;
        var scalar = Scalar.Create(bytes, out _);
        var result = scalar.ToBytes();
        result.Should().Equal(bytes);
    }

    [Fact]
    public void GetBits_ExtractsCorrectBits()
    {
        // Value 0xFF in the lowest byte means bits 0..7 are all set
        var bytes = new byte[32];
        bytes[31] = 0xFF;
        var scalar = Scalar.Create(bytes, out _);

        scalar.GetBits(0, 8).Should().Be(0xFF);
        scalar.GetBits(0, 4).Should().Be(0x0F);
        scalar.GetBits(4, 4).Should().Be(0x0F);
    }

    [Fact]
    public void IsEven_ForOne_IsOdd()
    {
        Scalar.One.IsEven.Should().Be(0); // 1 is odd
    }

    [Fact]
    public void IsEven_ForTwo_IsEven()
    {
        var bytes = new byte[32];
        bytes[31] = 2;
        var two = Scalar.Create(bytes, out _);
        two.IsEven.Should().Be(1); // 2 is even
    }
}
