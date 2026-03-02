using FluentAssertions;
using Xunit;

namespace BtcSharp.Secp256k1.Tests;

public class FieldElementTests
{
    [Fact]
    public void Zero_IsZero()
    {
        FieldElement.Zero.IsZero.Should().BeTrue();
    }

    [Fact]
    public void One_IsNotZero()
    {
        FieldElement.One.IsZero.Should().BeFalse();
    }

    [Fact]
    public void Create_RoundTrips()
    {
        var bytes = new byte[32];
        bytes[31] = 7;
        var fe = FieldElement.Create(bytes, out bool overflow);
        overflow.Should().BeFalse();

        Span<byte> output = stackalloc byte[32];
        fe.WriteTo(output);
        output.ToArray().Should().Equal(bytes);
    }

    [Fact]
    public void Create_OverflowDetected_WhenGreaterThanOrEqualToP()
    {
        // p = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
        // Use p itself, which should overflow
        var pBytes = Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
        FieldElement.Create(pBytes, out bool overflow);
        overflow.Should().BeTrue();
    }

    [Fact]
    public void TryCreate_RejectsOverflow()
    {
        var pBytes = Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
        var result = FieldElement.TryCreate(pBytes, out var fe);
        result.Should().BeFalse();
        fe.IsZero.Should().BeTrue();
    }

    [Fact]
    public void Add_OneAndOne()
    {
        var two = FieldElement.One.Add(in FieldElement.One);
        two.IsZero.Should().BeFalse();

        Span<byte> bytes = stackalloc byte[32];
        two.WriteTo(bytes);
        bytes[31].Should().Be(2);
    }

    [Fact]
    public void Mul_OneTimesX_Equals_X()
    {
        var bytes = new byte[32];
        bytes[31] = 42;
        var x = FieldElement.Create(bytes, out _);

        var result = FieldElement.One.Mul(in x);

        Span<byte> outBytes = stackalloc byte[32];
        result.WriteTo(outBytes);
        outBytes.ToArray().Should().Equal(bytes);
    }

    [Fact]
    public void Mul_ZeroTimesX_IsZero()
    {
        var bytes = new byte[32];
        bytes[31] = 42;
        var x = FieldElement.Create(bytes, out _);

        var result = FieldElement.Zero.Mul(in x);
        result.IsZero.Should().BeTrue();
    }

    [Fact]
    public void Inverse_TimesOriginal_IsOne()
    {
        var bytes = new byte[32];
        bytes[31] = 42;
        var x = FieldElement.Create(bytes, out _);

        var inv = x.Inverse();
        var product = x.Mul(in inv);

        Span<byte> outBytes = stackalloc byte[32];
        product.WriteTo(outBytes);
        // Should be 1
        outBytes[31].Should().Be(1);
        for (int i = 0; i < 31; i++)
            outBytes[i].Should().Be(0);
    }

    [Fact]
    public void Sqr_OfTwo_IsFour()
    {
        var bytes = new byte[32];
        bytes[31] = 2;
        var two = FieldElement.Create(bytes, out _);

        var four = two.Sqr();

        Span<byte> outBytes = stackalloc byte[32];
        four.WriteTo(outBytes);
        outBytes[31].Should().Be(4);
    }

    [Fact]
    public void Negate_PlusOriginal_IsZero()
    {
        var bytes = new byte[32];
        bytes[31] = 42;
        var x = FieldElement.Create(bytes, out _);

        // Negate with magnitude 1 (the element is normalized, so magnitude is 1)
        var neg = x.Negate(1);
        var sum = x.Add(in neg);
        sum.IsZero.Should().BeTrue();
    }

    [Fact]
    public void Sqrt_OfFour_IsTwo()
    {
        // 4 is a quadratic residue, sqrt(4) should be 2 or p-2
        var bytes = new byte[32];
        bytes[31] = 4;
        var four = FieldElement.Create(bytes, out _);

        var hasSqrt = four.Sqrt(out var root);
        hasSqrt.Should().BeTrue();

        // root^2 should equal 4
        var squared = root.Sqr();
        Span<byte> outBytes = stackalloc byte[32];
        squared.WriteTo(outBytes);
        outBytes[31].Should().Be(4);
        for (int i = 0; i < 31; i++)
            outBytes[i].Should().Be(0);
    }

    [Fact]
    public void IsOdd_ForOne_IsTrue()
    {
        FieldElement.One.IsOdd.Should().BeTrue();
    }

    [Fact]
    public void IsEven_ForTwo_IsTrue()
    {
        var bytes = new byte[32];
        bytes[31] = 2;
        var two = FieldElement.Create(bytes, out _);
        two.IsEven.Should().BeTrue();
    }

    [Fact]
    public void Equality_SameValues_AreEqual()
    {
        var bytes = new byte[32];
        bytes[31] = 100;
        var a = FieldElement.Create(bytes, out _);
        var b = FieldElement.Create(bytes, out _);
        a.Should().Be(b);
        (a == b).Should().BeTrue();
    }

    [Fact]
    public void Equality_DifferentValues_AreNotEqual()
    {
        var bytesA = new byte[32];
        bytesA[31] = 1;
        var bytesB = new byte[32];
        bytesB[31] = 2;
        var a = FieldElement.Create(bytesA, out _);
        var b = FieldElement.Create(bytesB, out _);
        a.Should().NotBe(b);
        (a != b).Should().BeTrue();
    }

    [Fact]
    public void ToBytes_RoundTrips()
    {
        var bytes = new byte[32];
        bytes[31] = 42;
        bytes[0] = 1;
        var fe = FieldElement.Create(bytes, out _);
        var result = fe.ToBytes();
        result.Should().Equal(bytes);
    }

    [Fact]
    public void MulSmallInt_Multiplies()
    {
        // 3 * 7 = 21
        var bytes = new byte[32];
        bytes[31] = 7;
        var seven = FieldElement.Create(bytes, out _);

        var result = seven.Mul(3);

        Span<byte> outBytes = stackalloc byte[32];
        result.WriteTo(outBytes);
        outBytes[31].Should().Be(21);
    }

    [Fact]
    public void Normalize_ProducesCanonicalForm()
    {
        var bytes = new byte[32];
        bytes[31] = 42;
        var fe = FieldElement.Create(bytes, out _);

        // Add fe to itself (non-normalized), then normalize
        var sum = fe.Add(in fe);
        var normalized = sum.Normalize();

        Span<byte> outBytes = stackalloc byte[32];
        normalized.WriteTo(outBytes);
        outBytes[31].Should().Be(84);
    }

    [Fact]
    public void FromBytes_IgnoresOverflow()
    {
        // p itself should be reduced to 0
        var pBytes = Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
        var fe = FieldElement.FromBytes(pBytes);
        fe.IsZero.Should().BeTrue();
    }

    [Fact]
    public void CompareToVariable_OrdersCorrectly()
    {
        var bytesA = new byte[32];
        bytesA[31] = 1;
        var bytesB = new byte[32];
        bytesB[31] = 2;
        var a = FieldElement.Create(bytesA, out _);
        var b = FieldElement.Create(bytesB, out _);

        a.CompareToVariable(in b).Should().BeNegative();
        b.CompareToVariable(in a).Should().BePositive();
        a.CompareToVariable(in a).Should().Be(0);
    }

    [Fact]
    public void ToStorage_AndBack_RoundTrips()
    {
        var bytes = new byte[32];
        bytes[31] = 42;
        bytes[15] = 0xAB;
        var fe = FieldElement.Create(bytes, out _).Normalize();

        var storage = fe.ToStorage();
        var recovered = FieldElement.FromStorage(in storage);

        Span<byte> outBytes = stackalloc byte[32];
        recovered.WriteTo(outBytes);
        outBytes.ToArray().Should().Equal(bytes);
    }
}
