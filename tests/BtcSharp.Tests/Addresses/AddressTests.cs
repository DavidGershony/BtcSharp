using BtcSharp.Addresses;
using BtcSharp.Keys;
using BtcSharp.Network;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Addresses;

public class AddressTests
{
    // Known test vector: private key = 1
    // Compressed pubkey: 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
    // P2PKH (mainnet): 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH
    // P2WPKH (mainnet): bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4

    [Fact]
    public void P2PKH_FromPrivateKeyOne()
    {
        var keyBytes = new byte[32];
        keyBytes[31] = 1;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, true, out var privKey);

        using (privKey)
        {
            var pubKey = privKey!.GetPublicKey();
            var address = pubKey.GetP2PkhAddress();
            address.ToString().Should().Be("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
            address.Type.Should().Be(AddressType.P2Pkh);
        }
    }

    [Fact]
    public void P2WPKH_FromPrivateKeyOne()
    {
        var keyBytes = new byte[32];
        keyBytes[31] = 1;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, true, out var privKey);

        using (privKey)
        {
            var pubKey = privKey!.GetPublicKey();
            var address = pubKey.GetP2WpkhAddress();
            address.ToString().Should().Be("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
            address.Type.Should().Be(AddressType.P2Wpkh);
        }
    }

    [Fact]
    public void Parse_P2PKH_Address()
    {
        var address = BitcoinAddress.Parse("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
        address.Should().NotBeNull();
        address.Type.Should().Be(AddressType.P2Pkh);
        address.Network.Should().Be(KnownNetworks.Main);
    }

    [Fact]
    public void Parse_P2WPKH_Address()
    {
        var address = BitcoinAddress.Parse("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        address.Should().NotBeNull();
        address.Type.Should().Be(AddressType.P2Wpkh);
        address.Network.Should().Be(KnownNetworks.Main);
    }

    [Fact]
    public void Parse_P2TR_Address()
    {
        // A known P2TR address
        var address = BitcoinAddress.Parse("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
        address.Should().NotBeNull();
        address.Type.Should().Be(AddressType.P2Tr);
        address.Network.Should().Be(KnownNetworks.Main);
    }

    [Fact]
    public void Address_StringRoundTrip()
    {
        var addrStr = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
        var address = BitcoinAddress.Parse(addrStr);
        address.ToString().Should().Be(addrStr);
    }

    [Fact]
    public void TestNet_Address()
    {
        var keyBytes = new byte[32];
        keyBytes[31] = 1;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.TestNet, true, out var privKey);

        using (privKey)
        {
            var pubKey = privKey!.GetPublicKey();
            var address = pubKey.GetP2PkhAddress();
            // Testnet P2PKH starts with m or n
            address.ToString().Should().MatchRegex("^[mn]");
        }
    }
}
