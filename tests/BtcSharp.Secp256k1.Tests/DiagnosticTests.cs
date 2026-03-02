using FluentAssertions;
using Xunit;
using Xunit.Abstractions;

namespace BtcSharp.Secp256k1.Tests;

public class DiagnosticTests
{
    private readonly ITestOutputHelper _output;

    public DiagnosticTests(ITestOutputHelper output) => _output = output;

    [Fact]
    public void DoubleG_Direct_ReturnsKnown2G()
    {
        // 2*G via direct Jacobian doubling (no Wnaf, no table lookup)
        var twoG = GroupElement.G.ToJacobian().DoubleVariable().ToAffine();
        twoG.IsInfinity.Should().BeFalse();

        Span<byte> xBytes = stackalloc byte[32];
        twoG.X.Normalize().WriteTo(xBytes);
        var hex = Convert.ToHexString(xBytes).ToLowerInvariant();
        _output.WriteLine($"2*G (direct double) x = {hex}");
        hex.Should().Be("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
    }

    [Fact]
    public void ThreeG_Direct_ReturnsKnown3G()
    {
        // 3*G = 2*G + G
        var twoGj = GroupElement.G.ToJacobian().DoubleVariable();
        var threeGj = twoGj.AddVariable(in GroupElement.G, out _);
        var threeG = threeGj.ToAffine();
        threeG.IsInfinity.Should().BeFalse();

        Span<byte> xBytes = stackalloc byte[32];
        threeG.X.Normalize().WriteTo(xBytes);
        var hex = Convert.ToHexString(xBytes).ToLowerInvariant();
        _output.WriteLine($"3*G (direct add) x = {hex}");
        hex.Should().Be("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");
    }

    [Fact]
    public void ThreeG_MinusG_Equals2G()
    {
        // Test the skew correction path: 3*G - G = 2*G
        var threeG_table = GroupElement.G.ToJacobian().DoubleVariable()
            .AddVariable(in GroupElement.G, out _).ToAffine();

        var negG = GroupElement.G.Negate();
        var result = threeG_table.ToJacobian().AddVariable(in negG, out _).ToAffine();

        Span<byte> xBytes = stackalloc byte[32];
        result.X.Normalize().WriteTo(xBytes);
        var hex = Convert.ToHexString(xBytes).ToLowerInvariant();
        _output.WriteLine($"3*G - G = {hex}");
        hex.Should().Be("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
    }

    [Fact]
    public void ScalarMultiply_42_Times_Inverse42_IsOne()
    {
        // Test Scalar.Multiply with a known product
        var bytes = new byte[32];
        bytes[31] = 42;
        var x = Scalar.Create(bytes, out _);

        // First: does x * 1 = x?
        var product1 = x.Multiply(in Scalar.One);
        product1.Equals(x).Should().BeTrue("x * 1 should equal x");

        // Square x
        var x2 = x.Sqr();
        Span<byte> x2Bytes = stackalloc byte[32];
        x2.WriteTo(x2Bytes);
        _output.WriteLine($"42^2 = {Convert.ToHexString(x2Bytes).ToLowerInvariant()}");

        // 42^2 = 1764
        x2Bytes[31].Should().Be((byte)(1764 & 0xFF)); // 0xe4
        x2Bytes[30].Should().Be((byte)((1764 >> 8) & 0xFF)); // 0x06

        // Test the inverse
        var inv = x.Inverse();
        Span<byte> invBytes = stackalloc byte[32];
        inv.WriteTo(invBytes);
        _output.WriteLine($"42^(-1) mod N = {Convert.ToHexString(invBytes).ToLowerInvariant()}");

        var product = x.Multiply(in inv);
        Span<byte> prodBytes = stackalloc byte[32];
        product.WriteTo(prodBytes);
        _output.WriteLine($"42 * 42^(-1) = {Convert.ToHexString(prodBytes).ToLowerInvariant()}");
        product.IsOne.Should().BeTrue();
    }

    [Fact]
    public void Scalar_Reduce512_SimpleTest()
    {
        // Test that multiplying two small scalars gives the right result
        var bytes2 = new byte[32];
        bytes2[31] = 2;
        var two = Scalar.Create(bytes2, out _);

        var bytes3 = new byte[32];
        bytes3[31] = 3;
        var three = Scalar.Create(bytes3, out _);

        var six = two.Multiply(in three);
        Span<byte> sixBytes = stackalloc byte[32];
        six.WriteTo(sixBytes);
        _output.WriteLine($"2 * 3 = {Convert.ToHexString(sixBytes).ToLowerInvariant()}");
        sixBytes[31].Should().Be(6);
        for (int i = 0; i < 31; i++)
            sixBytes[i].Should().Be(0);
    }

    [Fact]
    public void Scalar_NMinus1_Squared_CrossValidate()
    {
        var N = System.Numerics.BigInteger.Parse(
            "0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
            System.Globalization.NumberStyles.HexNumber);

        // N-1 = -1 mod N
        var nMinus1 = Scalar.One.Negate();

        Span<byte> nm1Bytes = stackalloc byte[32];
        nMinus1.WriteTo(nm1Bytes);
        _output.WriteLine($"N-1 = {Convert.ToHexString(nm1Bytes).ToLowerInvariant()}");

        // Get N-1 as BigInteger
        var nm1Big = System.Numerics.BigInteger.Zero;
        for (int i = 0; i < 32; i++)
            nm1Big = (nm1Big << 8) | nm1Bytes[i];
        _output.WriteLine($"N-1 (bigint) = {nm1Big:X}");

        // Compute (N-1)^2 mod N with BigInteger
        var expectedBig = (nm1Big * nm1Big) % N;
        _output.WriteLine($"(N-1)^2 mod N (bigint) = {expectedBig:X}");

        // Compute with our Scalar
        var product = nMinus1.Multiply(in nMinus1);
        Span<byte> prodBytes = stackalloc byte[32];
        product.WriteTo(prodBytes);
        _output.WriteLine($"(N-1)^2 mod N (scalar) = {Convert.ToHexString(prodBytes).ToLowerInvariant()}");

        // Compare
        var expectedBytes = expectedBig.ToByteArray(isUnsigned: true, isBigEndian: true);
        var expected32 = new byte[32];
        expectedBytes.CopyTo(expected32.AsSpan(32 - expectedBytes.Length));
        prodBytes.ToArray().Should().Equal(expected32);
    }

    [Fact]
    public void Scalar_Multiply_CrossValidate_WithBigInteger()
    {
        // Cross-validate Scalar.Multiply against System.Numerics.BigInteger
        var N = System.Numerics.BigInteger.Parse(
            "0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
            System.Globalization.NumberStyles.HexNumber);

        // Test with two known values
        var bytesA = new byte[32];
        bytesA[31] = 42;
        var bytesB = new byte[32];
        bytesB[31] = 137;

        var a = Scalar.Create(bytesA, out _);
        var b = Scalar.Create(bytesB, out _);

        var product = a.Multiply(in b);
        Span<byte> prodBytes = stackalloc byte[32];
        product.WriteTo(prodBytes);
        _output.WriteLine($"42 * 137 = {Convert.ToHexString(prodBytes).ToLowerInvariant()}");

        // 42 * 137 = 5754 = 0x167A
        prodBytes[31].Should().Be(0x7A);
        prodBytes[30].Should().Be(0x16);

        // Now test with larger values
        // a = 0xFF repeated (255 in each byte position)
        // This is a large scalar: 0xFFFF...FF = 2^256 - 1, which reduces to 2^256 - 1 - N = N_C - 1
        var largeBytes = new byte[32];
        for (int i = 0; i < 32; i++) largeBytes[i] = 0xFF;
        var large = Scalar.Create(largeBytes, out int overflow);
        _output.WriteLine($"0xFF*32 overflow: {overflow}");

        Span<byte> largeOut = stackalloc byte[32];
        large.WriteTo(largeOut);
        _output.WriteLine($"0xFF*32 as scalar = {Convert.ToHexString(largeOut).ToLowerInvariant()}");

        // Compute large * large using BigInteger
        var largeVal = System.Numerics.BigInteger.Zero;
        for (int i = 0; i < 32; i++)
            largeVal = (largeVal << 8) | largeOut[i];

        var expectedProduct = (largeVal * largeVal) % N;
        var expectedBytes = expectedProduct.ToByteArray(isUnsigned: true, isBigEndian: true);

        // Compute using our Scalar
        var scalarProduct = large.Multiply(in large);
        Span<byte> scalarProdBytes = stackalloc byte[32];
        scalarProduct.WriteTo(scalarProdBytes);
        _output.WriteLine($"large^2 (scalar) = {Convert.ToHexString(scalarProdBytes).ToLowerInvariant()}");
        _output.WriteLine($"large^2 (bigint) = {Convert.ToHexString(expectedBytes).ToLowerInvariant()}");

        // Pad expected to 32 bytes
        var expected32 = new byte[32];
        expectedBytes.CopyTo(expected32.AsSpan(32 - expectedBytes.Length));
        scalarProdBytes.ToArray().Should().Equal(expected32);
    }

    [Fact]
    public void FieldElement_Inverse_Test()
    {
        // Create a field element and test that x * x^(-1) = 1
        var bytes = new byte[32];
        bytes[31] = 42;
        var fe = FieldElement.Create(bytes, out _);
        var inv = fe.Inverse();
        var product = fe.Mul(in inv).Normalize();

        Span<byte> prodBytes = stackalloc byte[32];
        product.WriteTo(prodBytes);
        _output.WriteLine($"42 * 42^(-1) mod p = {Convert.ToHexString(prodBytes).ToLowerInvariant()}");

        // Should be 1
        prodBytes[31].Should().Be(1);
        for (int i = 0; i < 31; i++)
            prodBytes[i].Should().Be(0);
    }

    [Fact]
    public void GeneratorMultiply_ByTwo_DebugOutput()
    {
        var bytes = new byte[32];
        bytes[31] = 2;
        var two = Scalar.Create(bytes, out _);

        _output.WriteLine($"two.IsEven: {two.IsEven}");

        var result = Secp256k1Context.Instance.GeneratorMultiply(in two);

        Span<byte> xBytes = stackalloc byte[32];
        Span<byte> yBytes = stackalloc byte[32];
        result.X.Normalize().WriteTo(xBytes);
        result.Y.Normalize().WriteTo(yBytes);
        _output.WriteLine($"GenMul(2) x = {Convert.ToHexString(xBytes).ToLowerInvariant()}");
        _output.WriteLine($"GenMul(2) y = {Convert.ToHexString(yBytes).ToLowerInvariant()}");
    }

    [Fact]
    public void Scalar_Multiply_AllMax_CrossValidate()
    {
        // All limbs near 0xFFFFFFFF - maximum stress on carry propagation
        var N = System.Numerics.BigInteger.Parse(
            "0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
            System.Globalization.NumberStyles.HexNumber);

        // Create a scalar with all bytes = 0xFF (will be reduced mod N)
        var maxBytes = new byte[32];
        for (int i = 0; i < 32; i++) maxBytes[i] = 0xFF;
        var maxScalar = Scalar.Create(maxBytes, out _);

        Span<byte> maxOut = stackalloc byte[32];
        maxScalar.WriteTo(maxOut);

        var maxBig = System.Numerics.BigInteger.Zero;
        for (int i = 0; i < 32; i++)
            maxBig = (maxBig << 8) | maxOut[i];

        // Compute max * max with BigInteger
        var expectedProduct = (maxBig * maxBig) % N;
        var expectedBytes = expectedProduct.ToByteArray(isUnsigned: true, isBigEndian: true);
        var expected32 = new byte[32];
        if (expectedBytes.Length <= 32)
            expectedBytes.CopyTo(expected32.AsSpan(32 - expectedBytes.Length));

        // Compute with our Scalar
        var scalarProduct = maxScalar.Multiply(in maxScalar);
        Span<byte> scalarProdBytes = stackalloc byte[32];
        scalarProduct.WriteTo(scalarProdBytes);

        _output.WriteLine($"max^2 (scalar) = {Convert.ToHexString(scalarProdBytes).ToLowerInvariant()}");
        _output.WriteLine($"max^2 (bigint) = {Convert.ToHexString(expected32).ToLowerInvariant()}");
        scalarProdBytes.ToArray().Should().Equal(expected32);
    }

    [Theory]
    [InlineData(0xAA)]
    [InlineData(0x55)]
    [InlineData(0x01)]
    [InlineData(0x80)]
    [InlineData(0xFE)]
    public void Scalar_Multiply_PatternBytes_CrossValidate(byte pattern)
    {
        var N = System.Numerics.BigInteger.Parse(
            "0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
            System.Globalization.NumberStyles.HexNumber);

        var bytesA = new byte[32];
        var bytesB = new byte[32];
        for (int i = 0; i < 32; i++)
        {
            bytesA[i] = pattern;
            bytesB[i] = (byte)(~pattern);
        }

        var a = Scalar.Create(bytesA, out _);
        var b = Scalar.Create(bytesB, out _);

        Span<byte> aOut = stackalloc byte[32];
        Span<byte> bOut = stackalloc byte[32];
        a.WriteTo(aOut);
        b.WriteTo(bOut);

        var aBig = System.Numerics.BigInteger.Zero;
        var bBig = System.Numerics.BigInteger.Zero;
        for (int i = 0; i < 32; i++)
        {
            aBig = (aBig << 8) | aOut[i];
            bBig = (bBig << 8) | bOut[i];
        }

        var expectedProduct = (aBig * bBig) % N;
        var expectedBytes = expectedProduct.ToByteArray(isUnsigned: true, isBigEndian: true);
        var expected32 = new byte[32];
        if (expectedBytes.Length <= 32)
            expectedBytes.CopyTo(expected32.AsSpan(32 - expectedBytes.Length));

        var scalarProduct = a.Multiply(in b);
        Span<byte> scalarProdBytes = stackalloc byte[32];
        scalarProduct.WriteTo(scalarProdBytes);

        _output.WriteLine($"0x{pattern:X2} * 0x{(byte)~pattern:X2} (scalar) = {Convert.ToHexString(scalarProdBytes).ToLowerInvariant()}");
        _output.WriteLine($"0x{pattern:X2} * 0x{(byte)~pattern:X2} (bigint) = {Convert.ToHexString(expected32).ToLowerInvariant()}");
        scalarProdBytes.ToArray().Should().Equal(expected32);
    }

    [Fact]
    public void Scalar_Multiply_NMinus2_Times_NMinus1_CrossValidate()
    {
        // (N-1) * (N-2) mod N should equal 2 (since -1 * -2 = 2 mod N)
        var nMinus1 = Scalar.One.Negate();
        var bytes2 = new byte[32];
        bytes2[31] = 2;
        var two = Scalar.Create(bytes2, out _);
        var nMinus2 = two.Negate();

        var product = nMinus1.Multiply(in nMinus2);
        Span<byte> prodBytes = stackalloc byte[32];
        product.WriteTo(prodBytes);

        _output.WriteLine($"(N-1)*(N-2) mod N = {Convert.ToHexString(prodBytes).ToLowerInvariant()}");

        // (-1) * (-2) = 2 mod N
        prodBytes[31].Should().Be(2);
        for (int i = 0; i < 31; i++)
            prodBytes[i].Should().Be(0);
    }

    [Fact]
    public void Scalar_Inverse_MultipleValues_CrossValidate()
    {
        // Test inverse for several values: x * x^(-1) = 1
        byte[] testValues = { 2, 3, 7, 42, 100, 137, 255 };
        foreach (var val in testValues)
        {
            var bytes = new byte[32];
            bytes[31] = val;
            var x = Scalar.Create(bytes, out _);
            var inv = x.Inverse();
            var product = x.Multiply(in inv);
            product.IsOne.Should().BeTrue($"{val} * {val}^(-1) should equal 1");
        }

        // Also test with N-1
        var nMinus1 = Scalar.One.Negate();
        var nMinus1Inv = nMinus1.Inverse();
        var nMinus1Product = nMinus1.Multiply(in nMinus1Inv);
        nMinus1Product.IsOne.Should().BeTrue("(N-1) * (N-1)^(-1) should equal 1");
    }
}
