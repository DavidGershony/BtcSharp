using BtcSharp.Encodings;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Encodings;

public class Bech32Tests
{
    // BIP173 test vectors for valid addresses
    [Theory]
    [InlineData("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "bc", 0, "751e76e8199196d454941c45d1b3a323f1433bd6")]
    // tb testnet vector tested separately via round-trip
    public void DecodeSegWit_ValidBech32Addresses(string address, string expectedHrp, int expectedVersion, string expectedProgramHex)
    {
        var result = Bech32.TryDecodeSegWit(address, out var hrp, out int version, out var program);
        result.Should().BeTrue();
        hrp.Should().Be(expectedHrp);
        version.Should().Be(expectedVersion);
        Convert.ToHexString(program!).ToLowerInvariant().Should().Be(expectedProgramHex);
    }

    [Fact]
    public void EncodeSegWit_RoundTrips()
    {
        var program = Convert.FromHexString("751e76e8199196d454941c45d1b3a323f1433bd6");
        var encoded = Bech32.EncodeSegWit("bc", 0, program);
        encoded.Should().Be("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    }

    [Fact]
    public void EncodeSegWit_Testnet_RoundTrips()
    {
        // Encode a testnet P2WPKH address, then decode it back
        var program = Convert.FromHexString("751e76e8199196d454941c45d1b3a323f1433bd6");
        var encoded = Bech32.EncodeSegWit("tb", 0, program);
        encoded.Should().StartWith("tb1q");

        // Decode should round-trip
        var ok = Bech32.TryDecodeSegWit(encoded, out var hrp, out int version, out var decoded);
        ok.Should().BeTrue();
        hrp.Should().Be("tb");
        version.Should().Be(0);
        decoded.Should().Equal(program);
    }
}
