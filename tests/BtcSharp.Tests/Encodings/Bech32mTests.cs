using BtcSharp.Encodings;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Encodings;

public class Bech32mTests
{
    // BIP350 test vectors
    [Theory]
    [InlineData("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "bc", 1, 32)]
    public void DecodeSegWit_ValidBech32mAddresses(string address, string expectedHrp, int expectedVersion, int expectedProgramLength)
    {
        var result = Bech32m.TryDecodeSegWit(address, out var hrp, out int version, out var program);
        result.Should().BeTrue();
        hrp.Should().Be(expectedHrp);
        version.Should().Be(expectedVersion);
        program!.Length.Should().Be(expectedProgramLength);
    }
}
