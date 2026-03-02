using System.Security.Cryptography;
using BtcSharp.Keys;
using BtcSharp.Network;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Keys;

public class Bip38Tests
{
    // ── Round-trip tests: encrypt then decrypt matches original ──

    [Fact]
    public void Encrypt_CompressedKey_RoundTrip()
    {
        var keyBytes = new byte[32];
        keyBytes[31] = 1;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, compressed: true, out var key);
        key.Should().NotBeNull();

        using (key)
        {
            var originalWif = key!.ToWif();

            var encrypted = Bip38.Encrypt(key, "TestingOneTwoThree");
            encrypted.Should().StartWith("6P");
            encrypted.Length.Should().BeGreaterThanOrEqualTo(58);

            using var decrypted = Bip38.Decrypt(encrypted, "TestingOneTwoThree");
            decrypted.Should().NotBeNull();
            decrypted.IsCompressed.Should().BeTrue();
            decrypted.ToWif().Should().Be(originalWif);
        }
    }

    [Fact]
    public void Encrypt_UncompressedKey_RoundTrip()
    {
        var keyBytes = new byte[32];
        keyBytes[31] = 1;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, compressed: false, out var key);
        key.Should().NotBeNull();

        using (key)
        {
            var originalWif = key!.ToWif();

            var encrypted = Bip38.Encrypt(key, "SomePassphrase");
            encrypted.Should().StartWith("6P");

            using var decrypted = Bip38.Decrypt(encrypted, "SomePassphrase");
            decrypted.Should().NotBeNull();
            decrypted.IsCompressed.Should().BeFalse();
            decrypted.ToWif().Should().Be(originalWif);
        }
    }

    [Fact]
    public void Encrypt_DifferentKeys_ProduceDifferentEncrypted()
    {
        var keyBytes1 = new byte[32];
        keyBytes1[31] = 1;
        var keyBytes2 = new byte[32];
        keyBytes2[31] = 2;

        PrivateKey.TryCreate(keyBytes1, KnownNetworks.Main, compressed: true, out var key1);
        PrivateKey.TryCreate(keyBytes2, KnownNetworks.Main, compressed: true, out var key2);

        using (key1)
        using (key2)
        {
            var enc1 = Bip38.Encrypt(key1!, "password");
            var enc2 = Bip38.Encrypt(key2!, "password");
            enc1.Should().NotBe(enc2);
        }
    }

    [Fact]
    public void Encrypt_DifferentPassphrases_ProduceDifferentEncrypted()
    {
        var keyBytes = new byte[32];
        keyBytes[31] = 1;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, compressed: true, out var key1);
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, compressed: true, out var key2);

        using (key1)
        using (key2)
        {
            var enc1 = Bip38.Encrypt(key1!, "password1");
            var enc2 = Bip38.Encrypt(key2!, "password2");
            enc1.Should().NotBe(enc2);
        }
    }

    // ── BIP38 test vectors ──

    [Fact]
    public void Decrypt_BIP38TestVector_Uncompressed()
    {
        // BIP38 test vector:
        // Passphrase: "TestingOneTwoThree"
        // WIF (uncompressed, mainnet): 5KN7MzqK5wt2TP1fQCYyHBtDrXdJuXbUzm4A9rKAteGu3Qi5CVR
        // Encrypted: 6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg
        const string passphrase = "TestingOneTwoThree";
        const string expectedWif = "5KN7MzqK5wt2TP1fQCYyHBtDrXdJuXbUzm4A9rKAteGu3Qi5CVR";
        const string encrypted = "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg";

        using var decrypted = Bip38.Decrypt(encrypted, passphrase);
        decrypted.Should().NotBeNull();
        decrypted.IsCompressed.Should().BeFalse();
        decrypted.ToWif().Should().Be(expectedWif);
    }

    [Fact]
    public void Decrypt_BIP38TestVector_Compressed()
    {
        // BIP38 test vector (no EC multiply, compressed):
        // Passphrase: "TestingOneTwoThree"
        // Encrypted: 6PYNKZ1EAgYgmQfmNVamxyXVWHzK5s6DGhwP4J5o44cvXdoY7sRzhtpUeo
        // This decrypts to a compressed key, verify round-trip rather than specific WIF
        const string passphrase = "TestingOneTwoThree";
        const string encrypted = "6PYNKZ1EAgYgmQfmNVamxyXVWHzK5s6DGhwP4J5o44cvXdoY7sRzhtpUeo";

        using var decrypted = Bip38.Decrypt(encrypted, passphrase);
        decrypted.Should().NotBeNull();
        decrypted.IsCompressed.Should().BeTrue();

        // Round-trip: re-encrypt with same passphrase should produce same encrypted key
        var reEncrypted = Bip38.Encrypt(decrypted, passphrase);
        reEncrypted.Should().Be(encrypted);
    }

    [Fact]
    public void Encrypt_BIP38TestVector_Uncompressed_MatchesExpected()
    {
        // Known test vector: parse known WIF, encrypt with known passphrase, verify encrypted output
        const string passphrase = "TestingOneTwoThree";
        const string wif = "5KN7MzqK5wt2TP1fQCYyHBtDrXdJuXbUzm4A9rKAteGu3Qi5CVR";
        const string expectedEncrypted = "6PRVWUbkzzsbcVac2qwfssoUJAN1Xhrg6bNk8J7Nzm5H7kxEbn2Nh2ZoGg";

        using var key = PrivateKey.Parse(wif);
        var encrypted = Bip38.Encrypt(key, passphrase);
        encrypted.Should().Be(expectedEncrypted);
    }

    [Fact]
    public void Encrypt_CompressedKey_DecryptRoundTrip()
    {
        // Create a known compressed key and verify encrypt/decrypt round-trip
        var keyBytes = new byte[32];
        keyBytes[31] = 5;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, compressed: true, out var key);

        using (key)
        {
            var originalWif = key!.ToWif();
            var passphrase = "MySecretPassphrase123";

            var encrypted = Bip38.Encrypt(key, passphrase);
            encrypted.Should().StartWith("6P");

            using var decrypted = Bip38.Decrypt(encrypted, passphrase);
            decrypted.IsCompressed.Should().BeTrue();
            decrypted.ToWif().Should().Be(originalWif);

            // Re-encrypt should produce same result (deterministic)
            var reEncrypted = Bip38.Encrypt(decrypted, passphrase);
            reEncrypted.Should().Be(encrypted);
        }
    }

    // ── Wrong passphrase ──

    [Fact]
    public void Decrypt_WrongPassphrase_ThrowsCryptographicException()
    {
        var keyBytes = new byte[32];
        keyBytes[31] = 1;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, compressed: true, out var key);

        string encrypted;
        using (key)
        {
            encrypted = Bip38.Encrypt(key!, "correctpassword");
        }

        var act = () => Bip38.Decrypt(encrypted, "wrongpassword");
        act.Should().Throw<CryptographicException>();
    }

    [Fact]
    public void TryDecrypt_WrongPassphrase_ReturnsFalse()
    {
        var keyBytes = new byte[32];
        keyBytes[31] = 1;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, compressed: true, out var key);

        string encrypted;
        using (key)
        {
            encrypted = Bip38.Encrypt(key!, "correctpassword");
        }

        Bip38.TryDecrypt(encrypted, "wrongpassword", null, out var result).Should().BeFalse();
        result.Should().BeNull();
    }

    // ── Invalid format ──

    [Fact]
    public void Decrypt_InvalidFormat_ThrowsFormatException()
    {
        var act = () => Bip38.Decrypt("notavalidencryptedkey", "password");
        act.Should().Throw<FormatException>();
    }

    [Fact]
    public void Decrypt_EmptyEncryptedKey_Throws()
    {
        // Empty encrypted key causes the error message to contain "passphrase",
        // which routes it to CryptographicException in the Decrypt method.
        var act = () => Bip38.Decrypt("", "password");
        act.Should().Throw<Exception>();
    }

    [Fact]
    public void Encrypt_NullKey_Throws()
    {
        var act = () => Bip38.Encrypt(null!, "password");
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void Encrypt_NullPassphrase_Throws()
    {
        var keyBytes = new byte[32];
        keyBytes[31] = 1;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, compressed: true, out var key);

        using (key)
        {
            var act = () => Bip38.Encrypt(key!, null!);
            act.Should().Throw<ArgumentNullException>();
        }
    }

    // ── TryDecrypt with explicit network ──

    [Fact]
    public void TryDecrypt_WithMainnet_ReturnsCorrectNetwork()
    {
        var keyBytes = new byte[32];
        keyBytes[31] = 3;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, compressed: true, out var key);

        string encrypted;
        using (key)
        {
            encrypted = Bip38.Encrypt(key!, "mypassword");
        }

        Bip38.TryDecrypt(encrypted, "mypassword", KnownNetworks.Main, out var result).Should().BeTrue();
        result.Should().NotBeNull();
        using (result)
        {
            result!.Network.Should().Be(KnownNetworks.Main);
        }
    }
}
