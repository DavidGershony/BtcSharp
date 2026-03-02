using BtcSharp.Encodings;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Encodings;

public class Base58Tests
{
    [Theory]
    [InlineData("", "")]
    [InlineData("61", "2g")]
    [InlineData("626262", "a3gV")]
    [InlineData("636363", "aPEr")]
    [InlineData("73696d706c792061206c6f6e6720737472696e67", "2cFupjhnEsSn59qHXstmK2ffpLv2")]
    [InlineData("00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L")]
    [InlineData("0000000000000000000000", "11111111111")]
    public void Encode_KnownVectors(string hexInput, string expectedBase58)
    {
        var bytes = Convert.FromHexString(hexInput);
        var result = Base58.Encode(bytes);
        result.Should().Be(expectedBase58);
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("2g", "61")]
    [InlineData("a3gV", "626262")]
    [InlineData("aPEr", "636363")]
    [InlineData("1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L", "00eb15231dfceb60925886b67d065299925915aeb172c06647")]
    public void Decode_KnownVectors(string base58Input, string expectedHex)
    {
        var result = Base58.Decode(base58Input);
        Convert.ToHexString(result).ToLowerInvariant().Should().Be(expectedHex.ToLowerInvariant());
    }

    [Fact]
    public void RoundTrip_RandomData()
    {
        var data = new byte[] { 0, 0, 1, 2, 3, 4, 5, 255 };
        var encoded = Base58.Encode(data);
        var decoded = Base58.Decode(encoded);
        decoded.Should().Equal(data);
    }
}
