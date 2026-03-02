using FluentAssertions;
using Xunit;

namespace BtcSharp.Secp256k1.Tests;

public class GroupElementTests
{
    [Fact]
    public void Generator_IsValid()
    {
        GroupElement.G.IsInfinity.Should().BeFalse();
        GroupElement.G.IsValidVariable().Should().BeTrue();
    }

    [Fact]
    public void Generator_HasCorrectXCoordinate()
    {
        Span<byte> xBytes = stackalloc byte[32];
        GroupElement.G.X.WriteTo(xBytes);
        var hex = Convert.ToHexString(xBytes).ToLowerInvariant();
        hex.Should().Be("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    }

    [Fact]
    public void Generator_HasCorrectYCoordinate()
    {
        Span<byte> yBytes = stackalloc byte[32];
        GroupElement.G.Y.WriteTo(yBytes);
        var hex = Convert.ToHexString(yBytes).ToLowerInvariant();
        hex.Should().Be("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
    }

    [Fact]
    public void Negate_DoubleNegate_IsOriginal()
    {
        var neg = GroupElement.G.Negate();
        var doubleNeg = neg.Negate();

        Span<byte> origX = stackalloc byte[32];
        Span<byte> resultX = stackalloc byte[32];
        Span<byte> origY = stackalloc byte[32];
        Span<byte> resultY = stackalloc byte[32];

        GroupElement.G.X.WriteTo(origX);
        doubleNeg.X.WriteTo(resultX);
        resultX.ToArray().Should().Equal(origX.ToArray());

        GroupElement.G.Y.WriteTo(origY);
        doubleNeg.Y.WriteTo(resultY);
        resultY.ToArray().Should().Equal(origY.ToArray());
    }

    [Fact]
    public void Negate_FlipsYCoordinate()
    {
        var neg = GroupElement.G.Negate();

        // Negated point should have same x
        Span<byte> origX = stackalloc byte[32];
        Span<byte> negX = stackalloc byte[32];
        GroupElement.G.X.WriteTo(origX);
        neg.X.WriteTo(negX);
        negX.ToArray().Should().Equal(origX.ToArray());

        // But different y
        Span<byte> origY = stackalloc byte[32];
        Span<byte> negY = stackalloc byte[32];
        GroupElement.G.Y.WriteTo(origY);
        neg.Y.WriteTo(negY);
        negY.ToArray().Should().NotEqual(origY.ToArray());
    }

    [Fact]
    public void InfinityPoint_IsInfinity()
    {
        GroupElement.InfinityPoint.IsInfinity.Should().BeTrue();
    }

    [Fact]
    public void InfinityPoint_IsNotValid()
    {
        // The point at infinity should not pass curve validation (by design of IsValidVariable)
        GroupElement.InfinityPoint.IsValidVariable().Should().BeFalse();
    }

    [Fact]
    public void Create_ValidPoint_Succeeds()
    {
        // G is on the curve, so Create should succeed
        var point = GroupElement.Create(in GroupElement.G.X, in GroupElement.G.Y);
        point.IsInfinity.Should().BeFalse();
    }

    [Fact]
    public void Create_InvalidPoint_Throws()
    {
        // (1, 1) is not on the curve y^2 = x^3 + 7
        var act = () => GroupElement.Create(in FieldElement.One, in FieldElement.One);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void CreateXOnly_EvenY()
    {
        var gx = GroupElement.G.X;
        var point = GroupElement.CreateXOnly(in gx, false);
        point.IsInfinity.Should().BeFalse();
        point.Y.Normalize().IsEven.Should().BeTrue();
    }

    [Fact]
    public void CreateXOnly_OddY()
    {
        var gx = GroupElement.G.X;
        var point = GroupElement.CreateXOnly(in gx, true);
        point.IsInfinity.Should().BeFalse();
        point.Y.Normalize().IsOdd.Should().BeTrue();
    }

    [Fact]
    public void ToJacobian_RoundTrips()
    {
        var jac = GroupElement.G.ToJacobian();
        var affine = jac.ToAffine();

        Span<byte> origX = stackalloc byte[32];
        Span<byte> resultX = stackalloc byte[32];
        GroupElement.G.X.WriteTo(origX);
        affine.X.WriteTo(resultX);
        resultX.ToArray().Should().Equal(origX.ToArray());
    }

    [Fact]
    public void Equality_SamePoints_AreEqual()
    {
        var a = GroupElement.G;
        var b = GroupElement.G;
        a.Should().Be(b);
        (a == b).Should().BeTrue();
    }

    [Fact]
    public void Equality_DifferentPoints_AreNotEqual()
    {
        var neg = GroupElement.G.Negate();
        GroupElement.G.Equals(neg).Should().BeFalse();
    }

    [Fact]
    public void ToStorage_AndBack_RoundTrips()
    {
        var storage = GroupElement.G.ToStorage();
        var recovered = GroupElement.FromStorage(in storage);

        Span<byte> origX = stackalloc byte[32];
        Span<byte> resultX = stackalloc byte[32];
        GroupElement.G.X.WriteTo(origX);
        recovered.X.WriteTo(resultX);
        resultX.ToArray().Should().Equal(origX.ToArray());

        Span<byte> origY = stackalloc byte[32];
        Span<byte> resultY = stackalloc byte[32];
        GroupElement.G.Y.WriteTo(origY);
        recovered.Y.WriteTo(resultY);
        resultY.ToArray().Should().Equal(origY.ToArray());
    }
}
