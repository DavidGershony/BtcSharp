using BtcSharp.Cryptography;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Cryptography;

public class Ripemd160Tests
{
    [Fact]
    public void Hash_EmptyInput()
    {
        // RIPEMD-160("") = 9c1185a5c5e9fc54612808977ee8f548b2258d31
        var result = Ripemd160.Hash(ReadOnlySpan<byte>.Empty);
        Convert.ToHexString(result).ToLowerInvariant().Should().Be("9c1185a5c5e9fc54612808977ee8f548b2258d31");
    }

    [Fact]
    public void Hash_Abc()
    {
        // RIPEMD-160("abc") = 8eb208f7e05d987a9b044a8e98c6b087f15a0bfc
        var input = System.Text.Encoding.ASCII.GetBytes("abc");
        var result = Ripemd160.Hash(input);
        Convert.ToHexString(result).ToLowerInvariant().Should().Be("8eb208f7e05d987a9b044a8e98c6b087f15a0bfc");
    }

    [Fact]
    public void Hash_MessageDigest()
    {
        // RIPEMD-160("message digest") = 5d0689ef49d2fae572b881b123a85ffa21595f36
        var input = System.Text.Encoding.ASCII.GetBytes("message digest");
        var result = Ripemd160.Hash(input);
        Convert.ToHexString(result).ToLowerInvariant().Should().Be("5d0689ef49d2fae572b881b123a85ffa21595f36");
    }
}
