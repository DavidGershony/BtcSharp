using BtcSharp.Keys;
using BtcSharp.Network;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Keys;

public class PrivateKeyTests
{
    // Known WIF test vector (mainnet, compressed)
    // Private key (hex): 0000000000000000000000000000000000000000000000000000000000000001
    // WIF compressed: KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn

    [Fact]
    public void Create_GeneratesValidKey()
    {
        using var key = PrivateKey.Create();
        key.Should().NotBeNull();
        key.Network.Should().Be(KnownNetworks.Main);
        key.IsCompressed.Should().BeTrue();
    }

    [Fact]
    public void ToWif_KnownVector()
    {
        var keyBytes = new byte[32];
        keyBytes[31] = 1;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, true, out var key);
        key.Should().NotBeNull();

        using (key)
        {
            var wif = key!.ToWif();
            wif.Should().Be("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn");
        }
    }

    [Fact]
    public void ParseWif_KnownVector()
    {
        using var key = PrivateKey.Parse("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn");
        key.Should().NotBeNull();
        key.Network.Should().Be(KnownNetworks.Main);
        key.IsCompressed.Should().BeTrue();
    }

    [Fact]
    public void WIF_RoundTrips()
    {
        using var key = PrivateKey.Create();
        var wif = key.ToWif();
        using var parsed = PrivateKey.Parse(wif);
        parsed.ToWif().Should().Be(wif);
    }

    [Fact]
    public void GetPublicKey_Succeeds()
    {
        using var key = PrivateKey.Create();
        var pubKey = key.GetPublicKey();
        pubKey.Should().NotBeNull();
        pubKey.IsCompressed.Should().BeTrue();
    }
}
