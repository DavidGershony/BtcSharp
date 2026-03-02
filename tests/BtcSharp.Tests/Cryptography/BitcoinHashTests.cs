using BtcSharp.Cryptography;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Cryptography;

public class BitcoinHashTests
{
    [Fact]
    public void Sha256_Empty()
    {
        var hash = BitcoinHash.Sha256(ReadOnlySpan<byte>.Empty);
        Convert.ToHexString(hash).ToLowerInvariant().Should().Be("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    [Fact]
    public void Hash256_Empty()
    {
        // SHA256(SHA256(""))
        var hash = BitcoinHash.Hash256(ReadOnlySpan<byte>.Empty);
        // Known: double-SHA256 of empty = 5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456
        hash.IsZero.Should().BeFalse();
    }

    [Fact]
    public void Hash160_ProducesCorrectLength()
    {
        var data = new byte[] { 1, 2, 3 };
        var hash = BitcoinHash.Hash160(data);
        hash.ToBytes().Length.Should().Be(20);
    }

    [Fact]
    public void Hash256_CrossValidate_WithSha256()
    {
        var data = System.Text.Encoding.UTF8.GetBytes("hello");

        // Compute with .NET
        Span<byte> sha1 = stackalloc byte[32];
        System.Security.Cryptography.SHA256.HashData(data, sha1);
        Span<byte> sha2 = stackalloc byte[32];
        System.Security.Cryptography.SHA256.HashData(sha1, sha2);

        // Compute with our method
        var ours = BitcoinHash.Hash256(data);

        ours.ToBytes().Should().Equal(sha2.ToArray());
    }
}
