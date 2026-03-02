using FluentAssertions;
using Xunit;

namespace BtcSharp.Secp256k1.Tests;

public class ECKeyTests
{
    // Known test vector: private key 1 (the simplest valid key)
    private static readonly byte[] PrivateKeyOne = new byte[32]
    {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };

    [Fact]
    public void CreateFromBytes_ValidKey()
    {
        var result = ECPrivateKey.TryCreate(PrivateKeyOne, out var key);
        result.Should().BeTrue();
        key.Should().NotBeNull();
    }

    [Fact]
    public void CreateFromBytes_ZeroKey_Fails()
    {
        var result = ECPrivateKey.TryCreate(new byte[32], out _);
        result.Should().BeFalse();
    }

    [Fact]
    public void CreateFromBytes_NKey_Fails()
    {
        // N (group order) should be rejected
        var nBytes = Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
        var result = ECPrivateKey.TryCreate(nBytes, out _);
        result.Should().BeFalse();
    }

    [Fact]
    public void CreateFromBytes_WrongLength_Fails()
    {
        var result = ECPrivateKey.TryCreate(new byte[31], out _);
        result.Should().BeFalse();
    }

    [Fact]
    public void CreateFromScalar_ValidScalar()
    {
        var key = ECPrivateKey.Create(in Scalar.One);
        key.Should().NotBeNull();
    }

    [Fact]
    public void CreateFromScalar_ZeroScalar_Throws()
    {
        var act = () => ECPrivateKey.Create(in Scalar.Zero);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void DerivePublicKey_FromKeyOne()
    {
        // Private key = 1 => public key = generator point G
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        var pubKey = privKey!.CreatePublicKey();

        // Should be the generator point
        Span<byte> compressed = stackalloc byte[33];
        pubKey.WriteCompressed(compressed);

        // G compressed: 02 + x-coordinate (G.y is even)
        compressed[0].Should().Be(0x02);
        var xHex = Convert.ToHexString(compressed.Slice(1).ToArray()).ToLowerInvariant();
        xHex.Should().Be("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    }

    [Fact]
    public void DerivePublicKey_Uncompressed_FromKeyOne()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        var pubKey = privKey!.CreatePublicKey();

        var uncompressed = new byte[65];
        pubKey.WriteUncompressed(uncompressed);

        uncompressed[0].Should().Be(0x04);
        var xHex = Convert.ToHexString(uncompressed.AsSpan(1, 32).ToArray()).ToLowerInvariant();
        xHex.Should().Be("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        var yHex = Convert.ToHexString(uncompressed.AsSpan(33, 32).ToArray()).ToLowerInvariant();
        yHex.Should().Be("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
    }

    [Fact]
    public void ParseCompressed_RoundTrips()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        var pubKey = privKey!.CreatePublicKey();

        var compressed = pubKey.ToCompressedBytes();
        var parsed = ECPublicKey.TryParse(compressed, out var parsed2);
        parsed.Should().BeTrue();
        parsed2.Should().NotBeNull();

        parsed2!.ToCompressedBytes().Should().Equal(compressed);
    }

    [Fact]
    public void ParseUncompressed_RoundTrips()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        var pubKey = privKey!.CreatePublicKey();

        var uncompressed = new byte[65];
        pubKey.WriteUncompressed(uncompressed);

        var parsed = ECPublicKey.TryParse(uncompressed, out var parsed2);
        parsed.Should().BeTrue();
        parsed2.Should().NotBeNull();

        var reencoded = new byte[65];
        parsed2!.WriteUncompressed(reencoded);
        reencoded.Should().Equal(uncompressed);
    }

    [Fact]
    public void ParseCompressed_InvalidPrefix_Fails()
    {
        var bad = new byte[33];
        bad[0] = 0x05; // invalid prefix
        bad[32] = 1;
        var result = ECPublicKey.TryParse(bad, out _);
        result.Should().BeFalse();
    }

    [Fact]
    public void ParseCompressed_WrongLength_Fails()
    {
        var result = ECPublicKey.TryParse(new byte[32], out _);
        result.Should().BeFalse();
    }

    [Fact]
    public void Dispose_ClearsKeyMaterial()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        privKey!.Dispose();

        var act = () => privKey.ToScalar();
        act.Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public void Dispose_MultipleTimes_DoesNotThrow()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        privKey!.Dispose();
        var act = () => privKey.Dispose();
        act.Should().NotThrow();
    }

    [Fact]
    public void ToScalar_ReturnsCorrectValue()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        var scalar = privKey!.ToScalar();
        scalar.IsOne.Should().BeTrue();
        privKey.Dispose();
    }

    [Fact]
    public void ToBytes_ReturnsCorrectValue()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        var bytes = privKey!.ToBytes();
        bytes.Should().Equal(PrivateKeyOne);
        privKey.Dispose();
    }

    [Fact]
    public void XOnlyPublicKey_FromKeyOne()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        var xonly = privKey!.CreateXOnlyPublicKey();

        var bytes = xonly.ToBytes();
        var hex = Convert.ToHexString(bytes).ToLowerInvariant();
        hex.Should().Be("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        privKey.Dispose();
    }

    [Fact]
    public void XOnlyPublicKey_ParseRoundTrips()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        var xonly = privKey!.CreateXOnlyPublicKey();

        var bytes = xonly.ToBytes();
        var parsed = ECXOnlyPublicKey.TryParse(bytes, out var parsed2);
        parsed.Should().BeTrue();
        parsed2.Should().NotBeNull();
        parsed2!.ToBytes().Should().Equal(bytes);
        privKey.Dispose();
    }

    [Fact]
    public void XOnlyPublicKey_ToGroupElement_RecoverEvenY()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        var xonly = privKey!.CreateXOnlyPublicKey();

        var point = xonly.ToGroupElement();
        point.IsInfinity.Should().BeFalse();
        point.Y.Normalize().IsEven.Should().BeTrue();
        privKey.Dispose();
    }

    [Fact]
    public void PublicKey_ToXOnlyPublicKey_ReportsParityCorrectly()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        var pubKey = privKey!.CreatePublicKey();
        var xonly = pubKey.ToXOnlyPublicKey(out bool yWasOdd);

        // G has even y, so yWasOdd should be false
        yWasOdd.Should().BeFalse();

        var bytes = xonly.ToBytes();
        var hex = Convert.ToHexString(bytes).ToLowerInvariant();
        hex.Should().Be("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        privKey.Dispose();
    }

    [Fact]
    public void ECPrivateKey_Equality()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var a);
        ECPrivateKey.TryCreate(PrivateKeyOne, out var b);

        a!.Equals(b).Should().BeTrue();

        a.Dispose();
        b!.Dispose();
    }

    [Fact]
    public void ECPublicKey_Equality()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        var pubA = privKey!.CreatePublicKey();
        var pubB = privKey.CreatePublicKey();

        pubA.Should().Be(pubB);
        (pubA == pubB).Should().BeTrue();
        (pubA != pubB).Should().BeFalse();
        privKey.Dispose();
    }

    [Fact]
    public void ECPublicKey_Create_InfinityPoint_Throws()
    {
        var act = () => ECPublicKey.Create(in GroupElement.InfinityPoint);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void ECXOnlyPublicKey_Equality()
    {
        ECPrivateKey.TryCreate(PrivateKeyOne, out var privKey);
        var a = privKey!.CreateXOnlyPublicKey();
        var b = privKey.CreateXOnlyPublicKey();

        a.Should().Be(b);
        (a == b).Should().BeTrue();
        (a != b).Should().BeFalse();
        privKey.Dispose();
    }
}
