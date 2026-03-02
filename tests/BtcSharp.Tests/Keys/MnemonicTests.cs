using BtcSharp.Encodings;
using BtcSharp.Keys;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Keys;

public class MnemonicTests
{
    // BIP39 test vectors from https://github.com/trezor/python-mnemonic/blob/master/vectors.json
    // Format: (entropy_hex, mnemonic, seed_with_passphrase_TREZOR)

    [Fact]
    public void WordList_Has2048Words()
    {
        WordList.English.Should().HaveCount(2048);
    }

    [Fact]
    public void WordList_FirstWord_IsAbandon()
    {
        WordList.English[0].Should().Be("abandon");
    }

    [Fact]
    public void WordList_LastWord_IsZoo()
    {
        WordList.English[2047].Should().Be("zoo");
    }

    [Fact]
    public void WordList_IndexOf_ReturnsCorrectIndex()
    {
        WordList.IndexOf("abandon").Should().Be(0);
        WordList.IndexOf("zoo").Should().Be(2047);
        WordList.IndexOf("ability").Should().Be(1);
        WordList.IndexOf("notaword").Should().Be(-1);
    }

    // --- BIP39 Vector 1: 128-bit entropy (12 words) ---
    [Fact]
    public void FromEntropy_Vector1_AllZeros_12Words()
    {
        var entropy = HexEncoding.Decode("00000000000000000000000000000000");
        var mnemonic = Mnemonic.FromEntropy(entropy);

        mnemonic.Words.Should().HaveCount(12);
        mnemonic.Sentence.Should().Be(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
    }

    [Fact]
    public void FromEntropy_Vector1_AllZeros_Seed()
    {
        var entropy = HexEncoding.Decode("00000000000000000000000000000000");
        var mnemonic = Mnemonic.FromEntropy(entropy);
        var seed = mnemonic.DeriveSeed("TREZOR");

        HexEncoding.Encode(seed).Should().Be(
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e" +
            "53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f" +
            "001698e7463b04");
    }

    // --- BIP39 Vector 2: 128-bit entropy (12 words) ---
    [Fact]
    public void FromEntropy_Vector2_7f7f7f_12Words()
    {
        var entropy = HexEncoding.Decode("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f");
        var mnemonic = Mnemonic.FromEntropy(entropy);

        mnemonic.Sentence.Should().Be(
            "legal winner thank year wave sausage worth useful legal winner thank yellow");
    }

    [Fact]
    public void FromEntropy_Vector2_Seed()
    {
        var entropy = HexEncoding.Decode("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f");
        var mnemonic = Mnemonic.FromEntropy(entropy);
        var seed = mnemonic.DeriveSeed("TREZOR");

        HexEncoding.Encode(seed).Should().Be(
            "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440" +
            "c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e" +
            "8d9739fce1f607");
    }

    // --- BIP39 Vector 3: 128-bit entropy (12 words) ---
    [Fact]
    public void FromEntropy_Vector3_80808080_12Words()
    {
        var entropy = HexEncoding.Decode("80808080808080808080808080808080");
        var mnemonic = Mnemonic.FromEntropy(entropy);

        mnemonic.Sentence.Should().Be(
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage above");
    }

    [Fact]
    public void FromEntropy_Vector3_Seed()
    {
        var entropy = HexEncoding.Decode("80808080808080808080808080808080");
        var mnemonic = Mnemonic.FromEntropy(entropy);
        var seed = mnemonic.DeriveSeed("TREZOR");

        HexEncoding.Encode(seed).Should().Be(
            "d71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed" +
            "5511a30fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec817" +
            "78c1b370b652a8");
    }

    // --- BIP39 Vector 4: 128-bit entropy (12 words) ---
    [Fact]
    public void FromEntropy_Vector4_ffffffff_12Words()
    {
        var entropy = HexEncoding.Decode("ffffffffffffffffffffffffffffffff");
        var mnemonic = Mnemonic.FromEntropy(entropy);

        mnemonic.Sentence.Should().Be(
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong");
    }

    [Fact]
    public void FromEntropy_Vector4_Seed()
    {
        var entropy = HexEncoding.Decode("ffffffffffffffffffffffffffffffff");
        var mnemonic = Mnemonic.FromEntropy(entropy);
        var seed = mnemonic.DeriveSeed("TREZOR");

        HexEncoding.Encode(seed).Should().Be(
            "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218" +
            "e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e" +
            "18231052e48c069");
    }

    // --- BIP39 Vector 5: 192-bit entropy (18 words) ---
    [Fact]
    public void FromEntropy_Vector5_AllZeros_18Words()
    {
        var entropy = HexEncoding.Decode("000000000000000000000000000000000000000000000000");
        var mnemonic = Mnemonic.FromEntropy(entropy);

        mnemonic.Words.Should().HaveCount(18);
        mnemonic.Sentence.Should().Be(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent");
    }

    [Fact]
    public void FromEntropy_Vector5_Seed()
    {
        var entropy = HexEncoding.Decode("000000000000000000000000000000000000000000000000");
        var mnemonic = Mnemonic.FromEntropy(entropy);
        var seed = mnemonic.DeriveSeed("TREZOR");

        HexEncoding.Encode(seed).Should().Be(
            "035895f2f481b1b0f01fcf8c289c794660b289981a78f8106447707fdd9666" +
            "ca06da5a9a565181599b79f53b844d8a71dd9f439c52a3d7b3e8a79c906ac" +
            "845fa");
    }

    // --- BIP39 Vector 6: 256-bit entropy (24 words) ---
    [Fact]
    public void FromEntropy_Vector6_AllZeros_24Words()
    {
        var entropy = HexEncoding.Decode("0000000000000000000000000000000000000000000000000000000000000000");
        var mnemonic = Mnemonic.FromEntropy(entropy);

        mnemonic.Words.Should().HaveCount(24);
        mnemonic.Sentence.Should().Be(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art");
    }

    [Fact]
    public void FromEntropy_Vector6_Seed()
    {
        var entropy = HexEncoding.Decode("0000000000000000000000000000000000000000000000000000000000000000");
        var mnemonic = Mnemonic.FromEntropy(entropy);
        var seed = mnemonic.DeriveSeed("TREZOR");

        HexEncoding.Encode(seed).Should().Be(
            "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd309" +
            "7170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f9" +
            "2fcc8");
    }

    // --- BIP39 Vector 7: 256-bit entropy (24 words) ---
    [Fact]
    public void FromEntropy_Vector7_7f_24Words()
    {
        var entropy = HexEncoding.Decode("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f");
        var mnemonic = Mnemonic.FromEntropy(entropy);

        mnemonic.Sentence.Should().Be(
            "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title");
    }

    [Fact]
    public void FromEntropy_Vector7_Seed()
    {
        var entropy = HexEncoding.Decode("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f");
        var mnemonic = Mnemonic.FromEntropy(entropy);
        var seed = mnemonic.DeriveSeed("TREZOR");

        HexEncoding.Encode(seed).Should().Be(
            "bc09fca1804f7e69da93c2f2028eb238c227f2e9dda30cd63699232578480a" +
            "4021b146ad717fbb7e451ce9eb835f43620bf5c514db0f8add49f5d121449d" +
            "3e87");
    }

    // --- BIP39 Vector 8: 256-bit entropy (24 words) with specific pattern ---
    [Fact]
    public void FromEntropy_Vector8_ff_24Words()
    {
        var entropy = HexEncoding.Decode("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        var mnemonic = Mnemonic.FromEntropy(entropy);

        mnemonic.Sentence.Should().Be(
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote");
    }

    [Fact]
    public void FromEntropy_Vector8_Seed()
    {
        var entropy = HexEncoding.Decode("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        var mnemonic = Mnemonic.FromEntropy(entropy);
        var seed = mnemonic.DeriveSeed("TREZOR");

        HexEncoding.Encode(seed).Should().Be(
            "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e" +
            "1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69" +
            "890ad");
    }

    // --- BIP39 Vector 9: mixed entropy (24 words) ---
    [Fact]
    public void FromEntropy_Vector9_Mixed()
    {
        var entropy = HexEncoding.Decode("68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c");
        var mnemonic = Mnemonic.FromEntropy(entropy);

        mnemonic.Sentence.Should().Be(
            "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length");
    }

    // --- Parse and validation ---
    [Fact]
    public void Parse_Valid12WordMnemonic_Succeeds()
    {
        var sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        var mnemonic = Mnemonic.Parse(sentence);

        mnemonic.Words.Should().HaveCount(12);
        mnemonic.Sentence.Should().Be(sentence);
    }

    [Fact]
    public void Parse_Valid24WordMnemonic_Succeeds()
    {
        var sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        var mnemonic = Mnemonic.Parse(sentence);

        mnemonic.Words.Should().HaveCount(24);
    }

    [Fact]
    public void TryParse_InvalidChecksum_ReturnsFalse()
    {
        // "about" changed to "abandon" - invalid checksum
        var sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        Mnemonic.TryParse(sentence, out _).Should().BeFalse();
    }

    [Fact]
    public void TryParse_InvalidWordCount_ReturnsFalse()
    {
        var sentence = "abandon abandon abandon abandon abandon";
        Mnemonic.TryParse(sentence, out _).Should().BeFalse();
    }

    [Fact]
    public void TryParse_InvalidWord_ReturnsFalse()
    {
        var sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword";
        Mnemonic.TryParse(sentence, out _).Should().BeFalse();
    }

    [Fact]
    public void TryParse_Empty_ReturnsFalse()
    {
        Mnemonic.TryParse("", out _).Should().BeFalse();
        Mnemonic.TryParse("  ", out _).Should().BeFalse();
    }

    [Fact]
    public void GetEntropy_RoundTrip_128bit()
    {
        var originalEntropy = HexEncoding.Decode("00000000000000000000000000000000");
        var mnemonic = Mnemonic.FromEntropy(originalEntropy);
        var recovered = mnemonic.GetEntropy();

        recovered.Should().Equal(originalEntropy);
    }

    [Fact]
    public void GetEntropy_RoundTrip_256bit()
    {
        var originalEntropy = HexEncoding.Decode("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f");
        var mnemonic = Mnemonic.FromEntropy(originalEntropy);
        var recovered = mnemonic.GetEntropy();

        recovered.Should().Equal(originalEntropy);
    }

    [Fact]
    public void GetEntropy_RoundTrip_Mixed()
    {
        var originalEntropy = HexEncoding.Decode("68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c");
        var mnemonic = Mnemonic.FromEntropy(originalEntropy);
        var recovered = mnemonic.GetEntropy();

        recovered.Should().Equal(originalEntropy);
    }

    [Fact]
    public void Parse_ThenGetEntropy_RoundTrip()
    {
        var sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        var mnemonic = Mnemonic.Parse(sentence);
        var entropy = mnemonic.GetEntropy();

        HexEncoding.Encode(entropy).Should().Be("00000000000000000000000000000000");
    }

    [Fact]
    public void DeriveSeed_EmptyPassphrase()
    {
        var mnemonic = Mnemonic.Parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
        var seed = mnemonic.DeriveSeed("");

        HexEncoding.Encode(seed).Should().Be(
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5f" +
            "c19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e" +
            "38e4");
    }

    [Fact]
    public void Generate_12Words_CreatesValid()
    {
        var mnemonic = Mnemonic.Generate(12);
        mnemonic.Words.Should().HaveCount(12);

        // Should be parseable
        Mnemonic.TryParse(mnemonic.Sentence, out var parsed).Should().BeTrue();
        parsed!.Sentence.Should().Be(mnemonic.Sentence);
    }

    [Fact]
    public void Generate_24Words_CreatesValid()
    {
        var mnemonic = Mnemonic.Generate(24);
        mnemonic.Words.Should().HaveCount(24);

        Mnemonic.TryParse(mnemonic.Sentence, out var parsed).Should().BeTrue();
        parsed!.Sentence.Should().Be(mnemonic.Sentence);
    }

    [Fact]
    public void Generate_InvalidWordCount_Throws()
    {
        var act = () => Mnemonic.Generate(13);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void FromEntropy_InvalidSize_Throws()
    {
        var act = () => Mnemonic.FromEntropy(new byte[15]);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void DeriveSeed_ProducesDifferentSeedWithPassphrase()
    {
        var mnemonic = Mnemonic.Parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
        var seedNoPass = mnemonic.DeriveSeed("");
        var seedWithPass = mnemonic.DeriveSeed("TREZOR");

        seedNoPass.Should().NotEqual(seedWithPass);
    }

    [Fact]
    public void Mnemonic_ToString_ReturnsSentence()
    {
        var sentence = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        var mnemonic = Mnemonic.Parse(sentence);
        mnemonic.ToString().Should().Be(sentence);
    }

    // --- Integration: mnemonic -> seed -> BIP32 master key ---
    [Fact]
    public void Mnemonic_To_ExtendedKey_Integration()
    {
        var mnemonic = Mnemonic.Parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
        var seed = mnemonic.DeriveSeed("");

        using var masterKey = ExtendedPrivateKey.FromSeed(seed);
        // Master key should be derivable
        masterKey.Depth.Should().Be(0);
        masterKey.ChildIndex.Should().Be(0u);
        masterKey.ParentFingerprint.Should().Be(0u);

        // Should produce a valid xprv
        var xprv = masterKey.ToBase58();
        xprv.Should().StartWith("xprv");
    }

    // --- BIP39 Vector: 192-bit entropy (scissors invite...) from official TREZOR vectors ---
    [Fact]
    public void FromEntropy_192bit_ScissorsInvite()
    {
        var entropy = HexEncoding.Decode("c10ec20dc3cd9f652c7fac2f1230f7a3c828389a14392f05");
        var mnemonic = Mnemonic.FromEntropy(entropy);

        mnemonic.Words.Should().HaveCount(18);
        mnemonic.Sentence.Should().Be(
            "scissors invite lock maple supreme raw rapid void congress muscle digital elegant little brisk hair mango congress clump");
    }

    [Fact]
    public void FromEntropy_192bit_ScissorsInvite_Seed()
    {
        var entropy = HexEncoding.Decode("c10ec20dc3cd9f652c7fac2f1230f7a3c828389a14392f05");
        var mnemonic = Mnemonic.FromEntropy(entropy);
        var seed = mnemonic.DeriveSeed("TREZOR");

        HexEncoding.Encode(seed).Should().Be(
            "7b4a10be9d98e6cba265566db7f136718e1398c71cb581e1b2f464cac1cee" +
            "df4f3e274dc270003c670ad8d02c4558b2f8e39edea2775c9e232c7cb798b" +
            "069e88");
    }

    // --- BIP39: 160-bit entropy (15 words) ---
    [Fact]
    public void FromEntropy_160bit_15Words()
    {
        var entropy = HexEncoding.Decode("0000000000000000000000000000000000000000");
        var mnemonic = Mnemonic.FromEntropy(entropy);

        mnemonic.Words.Should().HaveCount(15);
    }

    // --- BIP39: 224-bit entropy (21 words) ---
    [Fact]
    public void FromEntropy_224bit_21Words()
    {
        var entropy = HexEncoding.Decode("00000000000000000000000000000000000000000000000000000000");
        var mnemonic = Mnemonic.FromEntropy(entropy);

        mnemonic.Words.Should().HaveCount(21);
    }

    [Fact]
    public void Generate_15Words_CreatesValid()
    {
        var mnemonic = Mnemonic.Generate(15);
        mnemonic.Words.Should().HaveCount(15);
        Mnemonic.TryParse(mnemonic.Sentence, out _).Should().BeTrue();
    }

    [Fact]
    public void Generate_18Words_CreatesValid()
    {
        var mnemonic = Mnemonic.Generate(18);
        mnemonic.Words.Should().HaveCount(18);
        Mnemonic.TryParse(mnemonic.Sentence, out _).Should().BeTrue();
    }

    [Fact]
    public void Generate_21Words_CreatesValid()
    {
        var mnemonic = Mnemonic.Generate(21);
        mnemonic.Words.Should().HaveCount(21);
        Mnemonic.TryParse(mnemonic.Sentence, out _).Should().BeTrue();
    }
}
