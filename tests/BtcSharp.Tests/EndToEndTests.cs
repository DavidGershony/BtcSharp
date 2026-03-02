using BtcSharp.Addresses;
using BtcSharp.Keys;
using BtcSharp.Network;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests;

public class EndToEndTests
{
    [Fact]
    public void GenerateKey_DeriveAllAddresses_Smoke()
    {
        // Generate random key
        using var keyPair = KeyPair.Create();

        // Derive all address types
        var p2pkh = keyPair.PublicKey.GetP2PkhAddress();
        var p2wpkh = keyPair.PublicKey.GetP2WpkhAddress();
        var p2tr = keyPair.PublicKey.GetP2TrAddress();

        // All should produce valid strings
        p2pkh.ToString().Should().StartWith("1");
        p2wpkh.ToString().Should().StartWith("bc1q");
        p2tr.ToString().Should().StartWith("bc1p");

        // WIF round-trip
        var wif = keyPair.PrivateKey.ToWif();
        using var restored = PrivateKey.Parse(wif);
        restored.GetPublicKey().GetP2PkhAddress().ToString().Should().Be(p2pkh.ToString());
    }

    [Fact]
    public void KnownVector_PrivateKey1_AllAddresses()
    {
        var keyBytes = new byte[32];
        keyBytes[31] = 1;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, true, out var privKey);

        using (privKey)
        {
            var pubKey = privKey!.GetPublicKey();

            // Verify public key hex
            pubKey.ToHex().Should().Be("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");

            // P2PKH
            pubKey.GetP2PkhAddress().ToString().Should().Be("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");

            // P2WPKH
            pubKey.GetP2WpkhAddress().ToString().Should().Be("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        }
    }
}
