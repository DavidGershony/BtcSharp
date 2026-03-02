using BtcSharp.Encodings;
using BtcSharp.Keys;
using BtcSharp.Network;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Keys;

public class ExtendedKeyTests
{
    // ===================================================================
    // BIP32 Test Vector 1
    // Seed: 000102030405060708090a0b0c0d0e0f
    // ===================================================================

    private static readonly byte[] TestVector1Seed = HexEncoding.Decode("000102030405060708090a0b0c0d0e0f");

    private const string TV1_M_Xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    private const string TV1_M_Xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";

    private const string TV1_M_0H_Xpub = "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw";
    private const string TV1_M_0H_Xprv = "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7";

    private const string TV1_M_0H_1_Xpub = "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ";
    private const string TV1_M_0H_1_Xprv = "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs";

    private const string TV1_M_0H_1_2H_Xpub = "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5";
    private const string TV1_M_0H_1_2H_Xprv = "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM";

    private const string TV1_M_0H_1_2H_2_Xpub = "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV";
    private const string TV1_M_0H_1_2H_2_Xprv = "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334";

    private const string TV1_M_0H_1_2H_2_1000000000_Xpub = "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy";
    private const string TV1_M_0H_1_2H_2_1000000000_Xprv = "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76";

    // ===================================================================
    // BIP32 Test Vector 2
    // Seed: fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542
    // ===================================================================

    private static readonly byte[] TestVector2Seed = HexEncoding.Decode(
        "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542");

    private const string TV2_M_Xpub = "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB";
    private const string TV2_M_Xprv = "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U";

    private const string TV2_M_0_Xpub = "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH";
    private const string TV2_M_0_Xprv = "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt";

    private const string TV2_M_0_2147483647H_Xpub = "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a";
    private const string TV2_M_0_2147483647H_Xprv = "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9";

    // ===================================================================
    // Test Vector 1: Master key
    // ===================================================================

    [Fact]
    public void TV1_MasterKey_FromSeed()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);

        master.ToBase58().Should().Be(TV1_M_Xprv);
        master.GetExtendedPublicKey().ToBase58().Should().Be(TV1_M_Xpub);
        master.Depth.Should().Be(0);
        master.ParentFingerprint.Should().Be(0u);
        master.ChildIndex.Should().Be(0u);
    }

    [Fact]
    public void TV1_Chain_m_0H()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        using var child = master.DeriveChild(0x80000000);

        child.ToBase58().Should().Be(TV1_M_0H_Xprv);
        child.GetExtendedPublicKey().ToBase58().Should().Be(TV1_M_0H_Xpub);
        child.Depth.Should().Be(1);
    }

    [Fact]
    public void TV1_Chain_m_0H_1()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        using var child0h = master.DeriveChild(0x80000000);
        using var child1 = child0h.DeriveChild(1);

        child1.ToBase58().Should().Be(TV1_M_0H_1_Xprv);
        child1.GetExtendedPublicKey().ToBase58().Should().Be(TV1_M_0H_1_Xpub);
        child1.Depth.Should().Be(2);
    }

    [Fact]
    public void TV1_Chain_m_0H_1_2H()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        using var child0h = master.DeriveChild(0x80000000);
        using var child1 = child0h.DeriveChild(1);
        using var child2h = child1.DeriveChild(0x80000002);

        child2h.ToBase58().Should().Be(TV1_M_0H_1_2H_Xprv);
        child2h.GetExtendedPublicKey().ToBase58().Should().Be(TV1_M_0H_1_2H_Xpub);
        child2h.Depth.Should().Be(3);
    }

    [Fact]
    public void TV1_Chain_m_0H_1_2H_2()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        using var child0h = master.DeriveChild(0x80000000);
        using var child1 = child0h.DeriveChild(1);
        using var child2h = child1.DeriveChild(0x80000002);
        using var child2 = child2h.DeriveChild(2);

        child2.ToBase58().Should().Be(TV1_M_0H_1_2H_2_Xprv);
        child2.GetExtendedPublicKey().ToBase58().Should().Be(TV1_M_0H_1_2H_2_Xpub);
        child2.Depth.Should().Be(4);
    }

    [Fact]
    public void TV1_Chain_m_0H_1_2H_2_1000000000()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        using var child0h = master.DeriveChild(0x80000000);
        using var child1 = child0h.DeriveChild(1);
        using var child2h = child1.DeriveChild(0x80000002);
        using var child2 = child2h.DeriveChild(2);
        using var child1b = child2.DeriveChild(1000000000);

        child1b.ToBase58().Should().Be(TV1_M_0H_1_2H_2_1000000000_Xprv);
        child1b.GetExtendedPublicKey().ToBase58().Should().Be(TV1_M_0H_1_2H_2_1000000000_Xpub);
        child1b.Depth.Should().Be(5);
    }

    // ===================================================================
    // Test Vector 2: Master key and derivations
    // ===================================================================

    [Fact]
    public void TV2_MasterKey_FromSeed()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector2Seed);

        master.ToBase58().Should().Be(TV2_M_Xprv);
        master.GetExtendedPublicKey().ToBase58().Should().Be(TV2_M_Xpub);
        master.Depth.Should().Be(0);
    }

    [Fact]
    public void TV2_Chain_m_0()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector2Seed);
        using var child0 = master.DeriveChild(0);

        child0.ToBase58().Should().Be(TV2_M_0_Xprv);
        child0.GetExtendedPublicKey().ToBase58().Should().Be(TV2_M_0_Xpub);
    }

    [Fact]
    public void TV2_Chain_m_0_2147483647H()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector2Seed);
        using var child0 = master.DeriveChild(0);
        using var child = child0.DeriveChild(0x80000000 | 2147483647);

        child.ToBase58().Should().Be(TV2_M_0_2147483647H_Xprv);
        child.GetExtendedPublicKey().ToBase58().Should().Be(TV2_M_0_2147483647H_Xpub);
    }

    // ===================================================================
    // KeyDerivationPath parsing tests
    // ===================================================================

    [Fact]
    public void KeyDerivationPath_Parse_FullPath()
    {
        var path = KeyDerivationPath.Parse("m/44'/0'/0'/0/0");

        path.Indices.Should().HaveCount(5);
        path.Indices[0].Should().Be(0x8000002C); // 44'
        path.Indices[1].Should().Be(0x80000000); // 0'
        path.Indices[2].Should().Be(0x80000000); // 0'
        path.Indices[3].Should().Be(0u);          // 0
        path.Indices[4].Should().Be(0u);          // 0
    }

    [Fact]
    public void KeyDerivationPath_Parse_WithoutPrefix()
    {
        var path = KeyDerivationPath.Parse("44'/0'/0'/0/0");

        path.Indices.Should().HaveCount(5);
        path.Indices[0].Should().Be(0x8000002C);
    }

    [Fact]
    public void KeyDerivationPath_Parse_MasterOnly()
    {
        var path = KeyDerivationPath.Parse("m");

        path.Indices.Should().BeEmpty();
    }

    [Fact]
    public void KeyDerivationPath_Parse_HNotation()
    {
        var path = KeyDerivationPath.Parse("m/44h/0h/0h/0/0");

        path.Indices.Should().HaveCount(5);
        path.Indices[0].Should().Be(0x8000002C);
    }

    [Fact]
    public void KeyDerivationPath_ToString_RoundTrip()
    {
        var original = "m/44'/0'/0'/0/0";
        var path = KeyDerivationPath.Parse(original);
        path.ToString().Should().Be(original);
    }

    [Fact]
    public void KeyDerivationPath_ToString_MasterOnly()
    {
        var path = KeyDerivationPath.Parse("m");
        path.ToString().Should().Be("m");
    }

    [Theory]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData("m/abc")]
    [InlineData("m/-1")]
    public void KeyDerivationPath_TryParse_InvalidInputs(string input)
    {
        KeyDerivationPath.TryParse(input, out var result).Should().BeFalse();
        result.Should().BeNull();
    }

    // ===================================================================
    // Standard path factory tests
    // ===================================================================

    [Fact]
    public void Bip44_Factory()
    {
        var path = KeyDerivationPath.Bip44(0, 0, false, 0);
        path.ToString().Should().Be("m/44'/0'/0'/0/0");
    }

    [Fact]
    public void Bip49_Factory()
    {
        var path = KeyDerivationPath.Bip49(0, 0, false, 0);
        path.ToString().Should().Be("m/49'/0'/0'/0/0");
    }

    [Fact]
    public void Bip84_Factory()
    {
        var path = KeyDerivationPath.Bip84(0, 0, false, 0);
        path.ToString().Should().Be("m/84'/0'/0'/0/0");
    }

    [Fact]
    public void Bip86_Factory()
    {
        var path = KeyDerivationPath.Bip86(0, 0, false, 0);
        path.ToString().Should().Be("m/86'/0'/0'/0/0");
    }

    [Fact]
    public void Bip84_Factory_ChangeChain()
    {
        var path = KeyDerivationPath.Bip84(0, 0, true, 5);
        path.ToString().Should().Be("m/84'/0'/0'/1/5");
    }

    [Fact]
    public void Bip44_Factory_Testnet()
    {
        var path = KeyDerivationPath.Bip44(1, 2, false, 3);
        path.ToString().Should().Be("m/44'/1'/2'/0/3");
    }

    // ===================================================================
    // xpub from xprv: derive xpub and verify match
    // ===================================================================

    [Fact]
    public void XpubFromXprv_Matches_TV1()
    {
        using var xprv = ExtendedPrivateKey.Parse(TV1_M_Xprv);
        var xpub = xprv.GetExtendedPublicKey();

        xpub.ToBase58().Should().Be(TV1_M_Xpub);
        xpub.Depth.Should().Be(xprv.Depth);
        xpub.ParentFingerprint.Should().Be(xprv.ParentFingerprint);
        xpub.ChildIndex.Should().Be(xprv.ChildIndex);
    }

    // ===================================================================
    // Public key derivation: child from xpub matches xprv-derived xpub
    // ===================================================================

    [Fact]
    public void PublicChildDerivation_MatchesPrivateDerivation()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector2Seed);

        // Derive normal child from private key side
        using var privChild = master.DeriveChild(0);
        var xpubFromPriv = privChild.GetExtendedPublicKey();

        // Derive normal child from public key side
        var masterPub = master.GetExtendedPublicKey();
        var xpubFromPub = masterPub.DeriveChild(0);

        // Both should produce the same xpub
        xpubFromPub.ToBase58().Should().Be(xpubFromPriv.ToBase58());
    }

    [Fact]
    public void PublicChildDerivation_MatchesTV1_m_0H_1()
    {
        // m/0' is hardened, so we can't derive it from xpub.
        // But m/0'/1 is a normal derivation from m/0'.
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        using var child0h = master.DeriveChild(0x80000000);

        // Derive child 1 from the public key of m/0'
        var xpub0h = child0h.GetExtendedPublicKey();
        var xpubChild1 = xpub0h.DeriveChild(1);

        xpubChild1.ToBase58().Should().Be(TV1_M_0H_1_Xpub);
    }

    // ===================================================================
    // Hardened derivation from xpub fails
    // ===================================================================

    [Fact]
    public void HardenedDerivation_FromXpub_Throws()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        var xpub = master.GetExtendedPublicKey();

        var act = () => xpub.DeriveChild(0x80000000);
        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*hardened*");
    }

    // ===================================================================
    // Parse/serialize round-trip
    // ===================================================================

    [Fact]
    public void ParseSerialize_RoundTrip_Xprv()
    {
        using var parsed = ExtendedPrivateKey.Parse(TV1_M_Xprv);
        parsed.ToBase58().Should().Be(TV1_M_Xprv);
    }

    [Fact]
    public void ParseSerialize_RoundTrip_Xpub()
    {
        var parsed = ExtendedPublicKey.Parse(TV1_M_Xpub);
        parsed.ToBase58().Should().Be(TV1_M_Xpub);
    }

    [Fact]
    public void ParseSerialize_RoundTrip_ChildXprv()
    {
        using var parsed = ExtendedPrivateKey.Parse(TV1_M_0H_Xprv);
        parsed.ToBase58().Should().Be(TV1_M_0H_Xprv);
        parsed.Depth.Should().Be(1);
    }

    [Fact]
    public void ParseSerialize_RoundTrip_ChildXpub()
    {
        var parsed = ExtendedPublicKey.Parse(TV1_M_0H_Xpub);
        parsed.ToBase58().Should().Be(TV1_M_0H_Xpub);
        parsed.Depth.Should().Be(1);
    }

    // ===================================================================
    // GetPrivateKey / GetPublicKey: verify usable objects
    // ===================================================================

    [Fact]
    public void GetPrivateKey_ReturnsUsableKey()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        using var privKey = master.GetPrivateKey();

        privKey.Should().NotBeNull();
        privKey.Network.Should().Be(KnownNetworks.Main);
        privKey.IsCompressed.Should().BeTrue();

        var wif = privKey.ToWif();
        wif.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public void GetPublicKey_ReturnsUsableKey()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        var xpub = master.GetExtendedPublicKey();
        var pubKey = xpub.GetPublicKey();

        pubKey.Should().NotBeNull();
        pubKey.IsCompressed.Should().BeTrue();
        pubKey.Network.Should().Be(KnownNetworks.Main);

        var hex = pubKey.ToHex();
        hex.Should().NotBeNullOrEmpty();
        hex.Should().HaveLength(66); // compressed = 33 bytes = 66 hex chars
    }

    [Fact]
    public void GetPrivateKey_MatchesPublicKey()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        using var privKey = master.GetPrivateKey();
        var pubFromPriv = privKey.GetPublicKey();

        var xpub = master.GetExtendedPublicKey();
        var pubFromXpub = xpub.GetPublicKey();

        pubFromPriv.ToHex().Should().Be(pubFromXpub.ToHex());
    }

    // ===================================================================
    // DerivePath: derive along full path
    // ===================================================================

    [Fact]
    public void DerivePath_TV1_FullChain()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        var path = KeyDerivationPath.Parse("m/0'/1/2'/2/1000000000");
        using var derived = master.DerivePath(path);

        derived.ToBase58().Should().Be(TV1_M_0H_1_2H_2_1000000000_Xprv);
        derived.GetExtendedPublicKey().ToBase58().Should().Be(TV1_M_0H_1_2H_2_1000000000_Xpub);
    }

    [Fact]
    public void DerivePath_TV2_Chain()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector2Seed);
        var path = KeyDerivationPath.Parse("m/0/2147483647'/1");

        using var derived = master.DerivePath(path);

        // Manually derive to compare
        using var c0 = master.DeriveChild(0);
        using var c1 = c0.DeriveChild(0x80000000 | 2147483647);
        using var c2 = c1.DeriveChild(1);

        derived.ToBase58().Should().Be(c2.ToBase58());
    }

    [Fact]
    public void DerivePath_Bip84_Standard()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        var path = KeyDerivationPath.Bip84(0, 0, false, 0);
        using var derived = master.DerivePath(path);

        derived.Depth.Should().Be(5);
        derived.Should().NotBeNull();
    }

    // ===================================================================
    // ExtendedPublicKey DerivePath
    // ===================================================================

    [Fact]
    public void ExtendedPublicKey_DerivePath_NonHardened()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector2Seed);
        using var account = master.DeriveChild(0);
        var accountPub = account.GetExtendedPublicKey();

        // Should be able to derive a non-hardened path from xpub
        // No hardened components, just testing the path works
        var path = new KeyDerivationPath([0u, 1u, 2u]);
        var derived = accountPub.DerivePath(path);

        derived.Should().NotBeNull();
        derived.Depth.Should().Be((byte)(accountPub.Depth + 3));
    }

    [Fact]
    public void ExtendedPublicKey_DerivePath_HardenedThrows()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        var xpub = master.GetExtendedPublicKey();
        var path = KeyDerivationPath.Parse("m/44'/0'/0'/0/0");

        var act = () => xpub.DerivePath(path);
        act.Should().Throw<InvalidOperationException>();
    }

    // ===================================================================
    // TryParse: invalid inputs
    // ===================================================================

    [Fact]
    public void TryParse_InvalidXprv_ReturnsFalse()
    {
        ExtendedPrivateKey.TryParse("invalid", out var result).Should().BeFalse();
        result.Should().BeNull();
    }

    [Fact]
    public void TryParse_InvalidXpub_ReturnsFalse()
    {
        ExtendedPublicKey.TryParse("invalid", out var result).Should().BeFalse();
        result.Should().BeNull();
    }

    [Fact]
    public void TryParse_XpubAsXprv_ReturnsFalse()
    {
        // An xpub string should not parse as an xprv
        ExtendedPrivateKey.TryParse(TV1_M_Xpub, out var result).Should().BeFalse();
        result.Should().BeNull();
    }

    [Fact]
    public void TryParse_XprvAsXpub_ReturnsFalse()
    {
        // An xprv string should not parse as an xpub
        ExtendedPublicKey.TryParse(TV1_M_Xprv, out var result).Should().BeFalse();
        result.Should().BeNull();
    }

    // ===================================================================
    // Network association
    // ===================================================================

    [Fact]
    public void MasterKey_DefaultsToMainnet()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        master.Network.Should().Be(KnownNetworks.Main);
    }

    [Fact]
    public void ChildKey_InheritsNetwork()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        using var child = master.DeriveChild(0x80000000);
        child.Network.Should().Be(KnownNetworks.Main);
    }

    // ===================================================================
    // Dispose behavior
    // ===================================================================

    [Fact]
    public void Dispose_PreventsSubsequentOperations()
    {
        var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        master.Dispose();

        var act = () => master.DeriveChild(0);
        act.Should().Throw<ObjectDisposedException>();
    }

    // ===================================================================
    // ToString
    // ===================================================================

    [Fact]
    public void ToString_Xprv_ReturnsBase58()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        master.ToString().Should().Be(TV1_M_Xprv);
    }

    [Fact]
    public void ToString_Xpub_ReturnsBase58()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        var xpub = master.GetExtendedPublicKey();
        xpub.ToString().Should().Be(TV1_M_Xpub);
    }

    // ===================================================================
    // Fingerprint checks
    // ===================================================================

    [Fact]
    public void MasterKey_HasZeroFingerprint()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        master.ParentFingerprint.Should().Be(0u);
    }

    [Fact]
    public void ChildKey_HasParentFingerprint()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        var masterFingerprint = master.GetFingerprint();
        using var child = master.DeriveChild(0x80000000);

        child.ParentFingerprint.Should().Be(masterFingerprint);
        child.ParentFingerprint.Should().NotBe(0u);
    }

    [Fact]
    public void Fingerprint_ConsistentBetweenPrivAndPub()
    {
        using var master = ExtendedPrivateKey.FromSeed(TestVector1Seed);
        var xpub = master.GetExtendedPublicKey();

        master.GetFingerprint().Should().Be(xpub.GetFingerprint());
    }
}
