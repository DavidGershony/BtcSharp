using System.Security.Cryptography;
using BtcSharp.Secp256k1;
using BtcSharp.Secp256k1.Signature;
using FluentAssertions;
using Xunit;
using Xunit.Abstractions;

namespace BtcSharp.Secp256k1.Tests;

public class EcdsaSignatureTests
{
    private readonly ITestOutputHelper _output;

    /// <summary>
    /// The secp256k1 group order N.
    /// </summary>
    private static readonly byte[] GroupOrderN =
        Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");

    public EcdsaSignatureTests(ITestOutputHelper output)
    {
        _output = output;
    }

    /// <summary>
    /// Creates a 32-byte private key with the specified value in the lowest byte(s).
    /// </summary>
    private static byte[] MakePrivateKey(byte value)
    {
        var key = new byte[32];
        key[31] = value;
        return key;
    }

    /// <summary>
    /// Derives the public key point for a given 32-byte private key.
    /// </summary>
    private static GroupElement DerivePublicKey(byte[] privateKeyBytes)
    {
        var keyScalar = Scalar.Create(privateKeyBytes, out _);
        return Secp256k1Context.Instance.GeneratorMultiply(in keyScalar);
    }

    [Fact]
    public void Sign_PrivateKey1_ProducesValidSignature()
    {
        // Private key = 1 => public key = G (the generator point)
        var privateKey = MakePrivateKey(1);
        var messageHash = SHA256.HashData(""u8);
        var publicKey = DerivePublicKey(privateKey);

        var signed = EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var signature);

        signed.Should().BeTrue("signing with a valid private key should succeed");
        _output.WriteLine($"Signature: {signature}");

        var verified = EcdsaSignatureAlgorithm.Verify(in signature, messageHash, in publicKey);
        verified.Should().BeTrue("the signature should verify against the correct public key");
    }

    [Fact]
    public void Sign_PrivateKey42_ProducesValidSignature()
    {
        // Private key = 42 => public key = 42*G
        var privateKey = MakePrivateKey(42);
        var messageHash = SHA256.HashData("hello world"u8);
        var publicKey = DerivePublicKey(privateKey);

        var signed = EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var signature);

        signed.Should().BeTrue("signing with private key 42 should succeed");
        _output.WriteLine($"Signature: {signature}");

        var verified = EcdsaSignatureAlgorithm.Verify(in signature, messageHash, in publicKey);
        verified.Should().BeTrue("the signature should verify against 42*G");
    }

    [Fact]
    public void Sign_IsDeterministic()
    {
        // RFC 6979 mandates that signing the same message with the same key
        // produces the same signature every time.
        var privateKey = MakePrivateKey(7);
        var messageHash = SHA256.HashData("deterministic test"u8);

        EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var sig1).Should().BeTrue();
        EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var sig2).Should().BeTrue();

        // Compare compact serialized bytes for exact equality
        var compact1 = new byte[64];
        var compact2 = new byte[64];
        sig1.WriteCompact(compact1);
        sig2.WriteCompact(compact2);

        compact1.Should().Equal(compact2, "RFC 6979 signatures must be deterministic");
        sig1.Should().Be(sig2);
    }

    [Fact]
    public void Sign_DifferentMessages_DifferentSignatures()
    {
        var privateKey = MakePrivateKey(10);
        var messageHash1 = SHA256.HashData("message one"u8);
        var messageHash2 = SHA256.HashData("message two"u8);

        EcdsaSignatureAlgorithm.TrySign(messageHash1, privateKey, out var sig1).Should().BeTrue();
        EcdsaSignatureAlgorithm.TrySign(messageHash2, privateKey, out var sig2).Should().BeTrue();

        var compact1 = new byte[64];
        var compact2 = new byte[64];
        sig1.WriteCompact(compact1);
        sig2.WriteCompact(compact2);

        compact1.Should().NotEqual(compact2,
            "different messages should produce different signatures");
        sig1.Should().NotBe(sig2);
    }

    [Theory]
    [InlineData(1, "")]
    [InlineData(2, "a")]
    [InlineData(42, "test message")]
    [InlineData(100, "another message")]
    [InlineData(255, "yet another")]
    public void Sign_AlwaysProducesLowS(byte keyValue, string message)
    {
        var privateKey = MakePrivateKey(keyValue);
        var messageHash = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(message));

        var signed = EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var signature);

        signed.Should().BeTrue();
        signature.IsLowS.Should().BeTrue(
            "TrySign must normalize signatures to low-S form per BIP 62");

        _output.WriteLine($"Key={keyValue}, Msg=\"{message}\", IsLowS={signature.IsLowS}");
    }

    [Fact]
    public void Verify_RejectsWrongMessage()
    {
        var privateKey = MakePrivateKey(5);
        var correctHash = SHA256.HashData("correct message"u8);
        var wrongHash = SHA256.HashData("wrong message"u8);
        var publicKey = DerivePublicKey(privateKey);

        EcdsaSignatureAlgorithm.TrySign(correctHash, privateKey, out var signature).Should().BeTrue();

        // Verify with the wrong message hash
        var verified = EcdsaSignatureAlgorithm.Verify(in signature, wrongHash, in publicKey);
        verified.Should().BeFalse("a signature should not verify against a different message");
    }

    [Fact]
    public void Verify_RejectsWrongPublicKey()
    {
        var privateKey = MakePrivateKey(5);
        var messageHash = SHA256.HashData("signed message"u8);
        var publicKey = DerivePublicKey(privateKey);

        // Use a different public key (key = 99)
        var wrongKey = MakePrivateKey(99);
        var wrongPublicKey = DerivePublicKey(wrongKey);

        EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var signature).Should().BeTrue();

        // Verify with the wrong public key
        var verified = EcdsaSignatureAlgorithm.Verify(in signature, messageHash, in wrongPublicKey);
        verified.Should().BeFalse("a signature should not verify against a different public key");

        // But it should verify with the correct public key
        var correctVerified = EcdsaSignatureAlgorithm.Verify(in signature, messageHash, in publicKey);
        correctVerified.Should().BeTrue();
    }

    [Fact]
    public void CompactSerialization_RoundTrips()
    {
        var privateKey = MakePrivateKey(33);
        var messageHash = SHA256.HashData("compact round trip"u8);

        EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var original).Should().BeTrue();

        // Serialize to compact 64 bytes
        var compact = new byte[64];
        original.WriteCompact(compact);

        _output.WriteLine($"Compact hex: {Convert.ToHexString(compact)}");

        // Parse back from compact bytes
        var parsed = EcdsaSignature.TryParseCompact(compact, out var restored);
        parsed.Should().BeTrue("parsing a valid compact signature should succeed");

        // The restored signature should equal the original
        restored.Should().Be(original);
        restored.R.Should().Be(original.R);
        restored.S.Should().Be(original.S);

        // Verify the restored signature still works
        var publicKey = DerivePublicKey(privateKey);
        EcdsaSignatureAlgorithm.Verify(in restored, messageHash, in publicKey)
            .Should().BeTrue("the round-tripped signature should still verify");
    }

    [Fact]
    public void DerSerialization_RoundTrips()
    {
        var privateKey = MakePrivateKey(77);
        var messageHash = SHA256.HashData("DER round trip"u8);

        EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var original).Should().BeTrue();

        // Serialize to DER
        var derBuffer = new byte[EcdsaSignature.MaxDerLength];
        var derLength = original.WriteDer(derBuffer);
        var der = derBuffer.AsSpan(0, derLength).ToArray();

        _output.WriteLine($"DER hex ({derLength} bytes): {Convert.ToHexString(der)}");

        // DER should start with SEQUENCE tag
        der[0].Should().Be(0x30);

        // Parse back from DER bytes
        var parsed = EcdsaSignature.TryParse(der, out var restored);
        parsed.Should().BeTrue("parsing a valid DER signature should succeed");

        // The restored signature should equal the original
        restored.Should().Be(original);
        restored.R.Should().Be(original.R);
        restored.S.Should().Be(original.S);

        // Verify the restored signature still works
        var publicKey = DerivePublicKey(privateKey);
        EcdsaSignatureAlgorithm.Verify(in restored, messageHash, in publicKey)
            .Should().BeTrue("the round-tripped DER signature should still verify");
    }

    [Fact]
    public void Sign_RejectsZeroPrivateKey()
    {
        var zeroKey = new byte[32]; // all zeros
        var messageHash = SHA256.HashData("zero key test"u8);

        var result = EcdsaSignatureAlgorithm.TrySign(messageHash, zeroKey, out _);

        result.Should().BeFalse("a zero private key is invalid and should be rejected");
    }

    [Fact]
    public void Sign_RejectsInvalidLengthInputs()
    {
        var validKey = MakePrivateKey(1);
        var validHash = SHA256.HashData("test"u8);

        // Wrong-length message hash (31 bytes instead of 32)
        EcdsaSignatureAlgorithm.TrySign(new byte[31], validKey, out _)
            .Should().BeFalse("a 31-byte message hash should be rejected");

        // Wrong-length message hash (33 bytes instead of 32)
        EcdsaSignatureAlgorithm.TrySign(new byte[33], validKey, out _)
            .Should().BeFalse("a 33-byte message hash should be rejected");

        // Wrong-length private key (31 bytes instead of 32)
        EcdsaSignatureAlgorithm.TrySign(validHash, new byte[31], out _)
            .Should().BeFalse("a 31-byte private key should be rejected");

        // Wrong-length private key (33 bytes instead of 32)
        EcdsaSignatureAlgorithm.TrySign(validHash, new byte[33], out _)
            .Should().BeFalse("a 33-byte private key should be rejected");

        // Empty inputs
        EcdsaSignatureAlgorithm.TrySign(Array.Empty<byte>(), validKey, out _)
            .Should().BeFalse("an empty message hash should be rejected");

        EcdsaSignatureAlgorithm.TrySign(validHash, Array.Empty<byte>(), out _)
            .Should().BeFalse("an empty private key should be rejected");
    }

    [Fact]
    public void Sign_LargePrivateKey_NearN()
    {
        // N-1 is the largest valid private key for secp256k1
        // N = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        // N-1 = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140
        var nMinus1Bytes = Convert.FromHexString(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140");

        var messageHash = SHA256.HashData("max key test"u8);
        var publicKey = DerivePublicKey(nMinus1Bytes);

        _output.WriteLine($"N-1 key hex: {Convert.ToHexString(nMinus1Bytes)}");

        // Signing with N-1 should succeed
        var signed = EcdsaSignatureAlgorithm.TrySign(messageHash, nMinus1Bytes, out var signature);
        signed.Should().BeTrue("N-1 is a valid private key and signing should succeed");

        _output.WriteLine($"Signature: {signature}");

        // Verification should succeed
        var verified = EcdsaSignatureAlgorithm.Verify(in signature, messageHash, in publicKey);
        verified.Should().BeTrue("signature with N-1 key should verify against (N-1)*G");

        // The signature should have low S
        signature.IsLowS.Should().BeTrue();
    }

    [Fact]
    public void Sign_RejectsPrivateKeyEqualToN()
    {
        // The group order N itself is not a valid private key (it reduces to 0 mod N)
        var result = EcdsaSignatureAlgorithm.TrySign(
            SHA256.HashData("N key test"u8), GroupOrderN, out _);

        result.Should().BeFalse("a private key equal to N should be rejected");
    }

    [Fact]
    public void NormalizeLowS_AlreadyLow_ReportsTrue()
    {
        var privateKey = MakePrivateKey(20);
        var messageHash = SHA256.HashData("normalize test"u8);

        EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var signature).Should().BeTrue();

        // TrySign already normalizes, so this should report wasAlreadyLow = true
        var normalized = signature.NormalizeLowS(out bool wasAlreadyLow);
        wasAlreadyLow.Should().BeTrue("TrySign already produces low-S signatures");
        normalized.Should().Be(signature);
    }

    [Fact]
    public void CompactSerialization_InvalidLength_Fails()
    {
        // 63 bytes is not valid
        EcdsaSignature.TryParseCompact(new byte[63], out _)
            .Should().BeFalse("compact signatures must be exactly 64 bytes");

        // 65 bytes is not valid
        EcdsaSignature.TryParseCompact(new byte[65], out _)
            .Should().BeFalse("compact signatures must be exactly 64 bytes");

        // Empty is not valid
        EcdsaSignature.TryParseCompact(Array.Empty<byte>(), out _)
            .Should().BeFalse("empty input should be rejected");
    }

    [Fact]
    public void DerParse_InvalidInput_Fails()
    {
        // Too short
        EcdsaSignature.TryParse(new byte[7], out _)
            .Should().BeFalse("DER signatures must be at least 8 bytes");

        // Wrong tag
        var badTag = new byte[8];
        badTag[0] = 0x31; // should be 0x30
        EcdsaSignature.TryParse(badTag, out _)
            .Should().BeFalse("DER signatures must start with SEQUENCE tag 0x30");

        // Empty
        EcdsaSignature.TryParse(Array.Empty<byte>(), out _)
            .Should().BeFalse("empty input should be rejected");
    }

    [Fact]
    public void CompactAndDer_ProduceDifferentEncodings()
    {
        var privateKey = MakePrivateKey(15);
        var messageHash = SHA256.HashData("encoding comparison"u8);

        EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var signature).Should().BeTrue();

        var compact = new byte[64];
        signature.WriteCompact(compact);

        var derBuffer = new byte[EcdsaSignature.MaxDerLength];
        var derLength = signature.WriteDer(derBuffer);
        var der = derBuffer.AsSpan(0, derLength).ToArray();

        _output.WriteLine($"Compact ({compact.Length} bytes): {Convert.ToHexString(compact)}");
        _output.WriteLine($"DER ({derLength} bytes): {Convert.ToHexString(der)}");

        // DER encoding should be different length (variable) than compact (always 64)
        derLength.Should().NotBe(64,
            "DER encoding uses variable-length integers and should differ from compact");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(42)]
    [InlineData(128)]
    [InlineData(255)]
    public void Sign_Verify_MultipleKeys(byte keyValue)
    {
        var privateKey = MakePrivateKey(keyValue);
        var messageHash = SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes($"test with key {keyValue}"));
        var publicKey = DerivePublicKey(privateKey);

        EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var signature).Should().BeTrue();

        EcdsaSignatureAlgorithm.Verify(in signature, messageHash, in publicKey)
            .Should().BeTrue($"signature with key {keyValue} should verify");

        signature.IsLowS.Should().BeTrue();

        _output.WriteLine($"Key={keyValue}: Signature verified successfully");
    }

    [Fact]
    public void Verify_RejectsInfinityPublicKey()
    {
        var privateKey = MakePrivateKey(1);
        var messageHash = SHA256.HashData("infinity test"u8);

        EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var signature).Should().BeTrue();

        var infinity = GroupElement.InfinityPoint;
        var verified = EcdsaSignatureAlgorithm.Verify(in signature, messageHash, in infinity);
        verified.Should().BeFalse("verification against the point at infinity should fail");
    }

    [Fact]
    public void CompactSerialization_AllZeroR_Fails()
    {
        // A compact signature with r = 0 should fail to parse
        var compact = new byte[64];
        // r is all zeros, s has a valid value
        compact[63] = 1; // s = 1
        EcdsaSignature.TryParseCompact(compact, out _)
            .Should().BeFalse("a signature with r = 0 is invalid");
    }

    [Fact]
    public void CompactSerialization_AllZeroS_Fails()
    {
        // A compact signature with s = 0 should fail to parse
        var compact = new byte[64];
        // r has a valid value, s is all zeros
        compact[31] = 1; // r = 1
        EcdsaSignature.TryParseCompact(compact, out _)
            .Should().BeFalse("a signature with s = 0 is invalid");
    }

    [Fact]
    public void Signature_Equality()
    {
        var privateKey = MakePrivateKey(50);
        var messageHash = SHA256.HashData("equality test"u8);

        EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var sig1).Should().BeTrue();
        EcdsaSignatureAlgorithm.TrySign(messageHash, privateKey, out var sig2).Should().BeTrue();

        sig1.Should().Be(sig2);
        (sig1 == sig2).Should().BeTrue();
        (sig1 != sig2).Should().BeFalse();
        sig1.GetHashCode().Should().Be(sig2.GetHashCode());
    }

    [Fact]
    public void Signature_Inequality()
    {
        var privateKey = MakePrivateKey(50);
        var hash1 = SHA256.HashData("message A"u8);
        var hash2 = SHA256.HashData("message B"u8);

        EcdsaSignatureAlgorithm.TrySign(hash1, privateKey, out var sig1).Should().BeTrue();
        EcdsaSignatureAlgorithm.TrySign(hash2, privateKey, out var sig2).Should().BeTrue();

        sig1.Should().NotBe(sig2);
        (sig1 == sig2).Should().BeFalse();
        (sig1 != sig2).Should().BeTrue();
    }
}
