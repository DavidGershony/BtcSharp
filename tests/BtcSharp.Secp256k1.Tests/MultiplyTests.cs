using FluentAssertions;
using Xunit;

namespace BtcSharp.Secp256k1.Tests;

public class MultiplyTests
{
    [Fact]
    public void GeneratorMultiply_ByOne_ReturnsGenerator()
    {
        var result = Secp256k1Context.Instance.GeneratorMultiply(in Scalar.One);
        result.IsInfinity.Should().BeFalse();

        Span<byte> xBytes = stackalloc byte[32];
        result.X.WriteTo(xBytes);
        var hex = Convert.ToHexString(xBytes).ToLowerInvariant();
        hex.Should().Be("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    }

    [Fact]
    public void GeneratorMultiply_ByTwo_ReturnsKnownPoint()
    {
        // 2*G is a well-known point
        var bytes = new byte[32];
        bytes[31] = 2;
        var two = Scalar.Create(bytes, out _);

        var result = Secp256k1Context.Instance.GeneratorMultiply(in two);
        result.IsInfinity.Should().BeFalse();

        // 2*G x = c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5
        Span<byte> xBytes = stackalloc byte[32];
        result.X.WriteTo(xBytes);
        var hex = Convert.ToHexString(xBytes).ToLowerInvariant();
        hex.Should().Be("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
    }

    [Fact]
    public void GeneratorMultiply_ByThree_ReturnsKnownPoint()
    {
        // 3*G is a well-known point
        var bytes = new byte[32];
        bytes[31] = 3;
        var three = Scalar.Create(bytes, out _);

        var result = Secp256k1Context.Instance.GeneratorMultiply(in three);
        result.IsInfinity.Should().BeFalse();

        // 3*G x = f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9
        Span<byte> xBytes = stackalloc byte[32];
        result.X.WriteTo(xBytes);
        var hex = Convert.ToHexString(xBytes).ToLowerInvariant();
        hex.Should().Be("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");
    }

    [Fact]
    public void GeneratorMultiply_ByZero_ReturnsInfinity()
    {
        var result = Secp256k1Context.Instance.GeneratorMultiply(in Scalar.Zero);
        result.IsInfinity.Should().BeTrue();
    }

    [Fact]
    public void ArbitraryMultiply_ByOne_ReturnsOriginal()
    {
        var result = Secp256k1Context.Multiply(in GroupElement.G, in Scalar.One);

        Span<byte> xBytes = stackalloc byte[32];
        result.X.WriteTo(xBytes);
        var hex = Convert.ToHexString(xBytes).ToLowerInvariant();
        hex.Should().Be("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    }

    [Fact]
    public void ArbitraryMultiply_ByTwo_MatchesGeneratorMultiply()
    {
        var bytes = new byte[32];
        bytes[31] = 2;
        var two = Scalar.Create(bytes, out _);

        var genResult = Secp256k1Context.Instance.GeneratorMultiply(in two);
        var arbResult = Secp256k1Context.Multiply(in GroupElement.G, in two);

        Span<byte> genX = stackalloc byte[32];
        Span<byte> arbX = stackalloc byte[32];
        genResult.X.WriteTo(genX);
        arbResult.X.WriteTo(arbX);
        arbX.ToArray().Should().Equal(genX.ToArray());
    }

    [Fact]
    public void MultiplySumGeneratorAndPoint_IdentityProperty()
    {
        // scalar1 * G + scalar2 * point where scalar2 = 0 should equal scalar1 * G
        var bytes = new byte[32];
        bytes[31] = 5;
        var five = Scalar.Create(bytes, out _);

        var expected = Secp256k1Context.Instance.GeneratorMultiply(in five);
        var combined = Secp256k1Context.Instance.MultiplySumGeneratorAndPoint(in five, in GroupElement.G, in Scalar.Zero);

        Span<byte> expectedX = stackalloc byte[32];
        Span<byte> combinedX = stackalloc byte[32];
        expected.X.WriteTo(expectedX);
        combined.X.WriteTo(combinedX);
        combinedX.ToArray().Should().Equal(expectedX.ToArray());
    }

    [Fact]
    public void MultiplySumGeneratorAndPoint_SumProperty()
    {
        // 1*G + 1*G should equal 2*G
        var bytes = new byte[32];
        bytes[31] = 2;
        var two = Scalar.Create(bytes, out _);

        var expected = Secp256k1Context.Instance.GeneratorMultiply(in two);
        var combined = Secp256k1Context.Instance.MultiplySumGeneratorAndPoint(in Scalar.One, in GroupElement.G, in Scalar.One);

        Span<byte> expectedX = stackalloc byte[32];
        Span<byte> combinedX = stackalloc byte[32];
        expected.X.WriteTo(expectedX);
        combined.X.WriteTo(combinedX);
        combinedX.ToArray().Should().Equal(expectedX.ToArray());
    }

    [Fact]
    public void GeneratorMultiply_KnownVector_PrivateKey7()
    {
        // Private key = 7, known public key x-coordinate
        var bytes = new byte[32];
        bytes[31] = 7;
        var seven = Scalar.Create(bytes, out _);

        var result = Secp256k1Context.Instance.GeneratorMultiply(in seven);
        result.IsInfinity.Should().BeFalse();

        // 7*G x = 5cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc
        Span<byte> xBytes = stackalloc byte[32];
        result.X.WriteTo(xBytes);
        var hex = Convert.ToHexString(xBytes).ToLowerInvariant();
        hex.Should().Be("5cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc");
    }

    [Fact]
    public void GeneratorMultiplyJacobian_ToAffine_MatchesDirect()
    {
        var bytes = new byte[32];
        bytes[31] = 5;
        var five = Scalar.Create(bytes, out _);

        var affine = Secp256k1Context.Instance.GeneratorMultiply(in five);
        var jacobian = Secp256k1Context.Instance.GeneratorMultiplyJacobian(in five);
        var converted = jacobian.ToAffine();

        Span<byte> directX = stackalloc byte[32];
        Span<byte> convertedX = stackalloc byte[32];
        affine.X.WriteTo(directX);
        converted.X.WriteTo(convertedX);
        convertedX.ToArray().Should().Equal(directX.ToArray());
    }
}
