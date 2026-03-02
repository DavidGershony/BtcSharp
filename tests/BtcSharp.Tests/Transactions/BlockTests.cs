using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Transactions;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Transactions;

public class BlockTests
{
    // ── Bitcoin genesis block constants ──

    // Genesis block header (80 bytes) in hex
    // Version: 1 (01000000)
    // PrevHash: 00...00 (32 bytes of zeros)
    // MerkleRoot: 4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b (internal byte order as in block)
    // Timestamp: 1231006505 (0x495FAB29) -> LE: 29ab5f49
    // Bits: 0x1d00ffff -> LE: ffff001d
    // Nonce: 2083236893 (0x7C2BAC1D) -> LE: 1dac2b7c
    private const string GenesisHeaderHex =
        "01000000" +
        "0000000000000000000000000000000000000000000000000000000000000000" +
        "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a" +
        "29ab5f49" +
        "ffff001d" +
        "1dac2b7c";

    private const string GenesisHashDisplay = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

    // ── BlockHeader construction and round-trip ──

    [Fact]
    public void BlockHeader_Constructor_SetsFields()
    {
        var prevHash = UInt256.Zero;
        var merkleRoot = UInt256.Parse("0102030405060708091011121314151617181920212223242526272829303132");

        var header = new BlockHeader(1, prevHash, merkleRoot, 1231006505, 0x1d00ffff, 2083236893);

        header.Version.Should().Be(1);
        header.PreviousBlockHash.Should().Be(prevHash);
        header.MerkleRoot.Should().Be(merkleRoot);
        header.Timestamp.Should().Be(1231006505);
        header.Bits.Should().Be(0x1d00ffff);
        header.Nonce.Should().Be(2083236893);
    }

    [Fact]
    public void BlockHeader_RoundTrip_WriteThenRead()
    {
        var prevHash = UInt256.Parse("aabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccddaabbccdd");
        var merkleRoot = UInt256.Parse("1122334455667788112233445566778811223344556677881122334455667788");

        var original = new BlockHeader(2, prevHash, merkleRoot, 1700000000, 0x17034567, 12345);

        // Serialize
        var bytes = original.ToBytes();
        bytes.Length.Should().Be(80);

        // Deserialize
        var restored = BlockHeader.Read(bytes);

        restored.Version.Should().Be(original.Version);
        restored.PreviousBlockHash.Should().Be(original.PreviousBlockHash);
        restored.MerkleRoot.Should().Be(original.MerkleRoot);
        restored.Timestamp.Should().Be(original.Timestamp);
        restored.Bits.Should().Be(original.Bits);
        restored.Nonce.Should().Be(original.Nonce);
    }

    [Fact]
    public void BlockHeader_WriteTo_SpanTooSmall_Throws()
    {
        var header = new BlockHeader(1, UInt256.Zero, UInt256.Zero, 0, 0, 0);
        var act = () => header.WriteTo(new byte[79]);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void BlockHeader_Read_InsufficientData_Throws()
    {
        var act = () => BlockHeader.Read(new byte[79]);
        act.Should().Throw<FormatException>();
    }

    [Fact]
    public void BlockHeader_Parse_ValidHex_Succeeds()
    {
        var header = BlockHeader.Parse(GenesisHeaderHex);
        header.Should().NotBeNull();
        header.Version.Should().Be(1);
        header.Timestamp.Should().Be(1231006505);
        header.Bits.Should().Be(0x1d00ffff);
        header.Nonce.Should().Be(2083236893);
    }

    [Fact]
    public void BlockHeader_TryParse_ValidHex_ReturnsTrue()
    {
        BlockHeader.TryParse(GenesisHeaderHex, out var header).Should().BeTrue();
        header.Should().NotBeNull();
    }

    [Fact]
    public void BlockHeader_TryParse_Null_ReturnsFalse()
    {
        BlockHeader.TryParse(null, out var header).Should().BeFalse();
        header.Should().BeNull();
    }

    [Fact]
    public void BlockHeader_TryParse_InvalidHex_ReturnsFalse()
    {
        BlockHeader.TryParse("not valid hex", out var header).Should().BeFalse();
        header.Should().BeNull();
    }

    [Fact]
    public void BlockHeader_ToString_RoundTrip()
    {
        var header = BlockHeader.Parse(GenesisHeaderHex);
        header.ToString().Should().Be(GenesisHeaderHex);
    }

    [Fact]
    public void BlockHeader_GetSerializedSize_Returns80()
    {
        var header = new BlockHeader(1, UInt256.Zero, UInt256.Zero, 0, 0, 0);
        header.GetSerializedSize().Should().Be(80);
    }

    // ── Genesis block hash ──

    [Fact]
    public void BlockHeader_GenesisBlock_GetHashString_MatchesKnownHash()
    {
        var header = BlockHeader.Parse(GenesisHeaderHex);
        var hashStr = header.GetHashString();

        hashStr.Should().Be(GenesisHashDisplay);
    }

    [Fact]
    public void BlockHeader_GenesisBlock_GetHash_IsNonZero()
    {
        var header = BlockHeader.Parse(GenesisHeaderHex);
        var hash = header.GetHash();

        hash.Should().NotBe(UInt256.Zero);
    }

    // ── GetTarget ──

    [Fact]
    public void BlockHeader_GetTarget_GenesisBits()
    {
        // Genesis bits = 0x1d00ffff
        // Target = 0x00ffff * 2^(8*(0x1d-3)) = 0x00ffff * 2^(8*26) = 0x00ffff0000...00 (208 zero bits)
        // That is: 00000000ffff0000000000000000000000000000000000000000000000000000 in big-endian hex
        var header = BlockHeader.Parse(GenesisHeaderHex);
        var target = header.GetTarget();

        target.Should().NotBe(UInt256.Zero);

        // The target in LE bytes (as stored by UInt256) would have the significant bytes at the end
        // Convert to big-endian hex for verification
        var targetBytes = target.ToBytes();
        // Reverse for big-endian display
        var reversed = new byte[32];
        for (int i = 0; i < 32; i++)
            reversed[i] = targetBytes[31 - i];

        var targetHex = HexEncoding.Encode(reversed);
        // The genesis target in big-endian hex:
        targetHex.Should().Be("00000000ffff0000000000000000000000000000000000000000000000000000");
    }

    // ── GetDifficulty ──

    [Fact]
    public void BlockHeader_GetDifficulty_GenesisBits_ReturnsOne()
    {
        // Genesis difficulty is defined as 1.0
        var header = BlockHeader.Parse(GenesisHeaderHex);
        var difficulty = header.GetDifficulty();

        difficulty.Should().Be(1.0);
    }

    [Fact]
    public void BlockHeader_GetDifficulty_HigherBits_ReturnsHigherDifficulty()
    {
        // A smaller target (lower bits value with smaller exponent) means higher difficulty
        // bits = 0x1b00ffff => exponent=27, mantissa=0x00ffff
        // difficulty = (0x00ffff / 0x00ffff) * 2^(8*(29-27)) = 1 * 2^16 = 65536
        var header = new BlockHeader(1, UInt256.Zero, UInt256.Zero, 0, 0x1b00ffff, 0);
        var difficulty = header.GetDifficulty();
        difficulty.Should().Be(65536.0);
    }

    [Fact]
    public void BlockHeader_GetDifficulty_ZeroMantissa_ReturnsZero()
    {
        var header = new BlockHeader(1, UInt256.Zero, UInt256.Zero, 0, 0x1d000000, 0);
        header.GetDifficulty().Should().Be(0.0);
    }

    // ── BlockHeader with offset-based Read ──

    [Fact]
    public void BlockHeader_Read_WithOffset_AdvancesOffset()
    {
        var headerBytes = HexEncoding.Decode(GenesisHeaderHex);
        // Put some prefix bytes before the header
        var data = new byte[10 + headerBytes.Length];
        Array.Copy(headerBytes, 0, data, 10, headerBytes.Length);

        int offset = 10;
        var header = BlockHeader.Read(data, ref offset);

        offset.Should().Be(10 + 80);
        header.Version.Should().Be(1);
    }

    // ── MerkleTree tests ──

    [Fact]
    public void MerkleTree_EmptyList_ReturnsZero()
    {
        var result = MerkleTree.ComputeRoot(ReadOnlySpan<UInt256>.Empty);
        result.Should().Be(UInt256.Zero);
    }

    [Fact]
    public void MerkleTree_SingleHash_ReturnsSelf()
    {
        var hash = BitcoinHash.Hash256(new byte[] { 0x01, 0x02 });
        var result = MerkleTree.ComputeRoot(new[] { hash });
        result.Should().Be(hash);
    }

    [Fact]
    public void MerkleTree_TwoHashes_CombinesCorrectly()
    {
        var h1 = BitcoinHash.Hash256(new byte[] { 0x01 });
        var h2 = BitcoinHash.Hash256(new byte[] { 0x02 });

        var result = MerkleTree.ComputeRoot(new[] { h1, h2 });

        // Manually compute: Hash256(h1 || h2)
        var combined = new byte[64];
        h1.WriteTo(combined.AsSpan(0, 32));
        h2.WriteTo(combined.AsSpan(32, 32));
        var expected = BitcoinHash.Hash256(combined);

        result.Should().Be(expected);
    }

    [Fact]
    public void MerkleTree_ThreeHashes_DuplicatesLastForOdd()
    {
        var h1 = BitcoinHash.Hash256(new byte[] { 0x01 });
        var h2 = BitcoinHash.Hash256(new byte[] { 0x02 });
        var h3 = BitcoinHash.Hash256(new byte[] { 0x03 });

        var result = MerkleTree.ComputeRoot(new[] { h1, h2, h3 });

        // Level 1: pair(h1,h2) and pair(h3,h3)
        var combined12 = new byte[64];
        h1.WriteTo(combined12.AsSpan(0, 32));
        h2.WriteTo(combined12.AsSpan(32, 32));
        var node12 = BitcoinHash.Hash256(combined12);

        var combined33 = new byte[64];
        h3.WriteTo(combined33.AsSpan(0, 32));
        h3.WriteTo(combined33.AsSpan(32, 32));
        var node33 = BitcoinHash.Hash256(combined33);

        // Level 2: pair(node12, node33)
        var combinedRoot = new byte[64];
        node12.WriteTo(combinedRoot.AsSpan(0, 32));
        node33.WriteTo(combinedRoot.AsSpan(32, 32));
        var expected = BitcoinHash.Hash256(combinedRoot);

        result.Should().Be(expected);
    }

    [Fact]
    public void MerkleTree_FourHashes_BalancedTree()
    {
        var h1 = BitcoinHash.Hash256(new byte[] { 0x01 });
        var h2 = BitcoinHash.Hash256(new byte[] { 0x02 });
        var h3 = BitcoinHash.Hash256(new byte[] { 0x03 });
        var h4 = BitcoinHash.Hash256(new byte[] { 0x04 });

        var result = MerkleTree.ComputeRoot(new[] { h1, h2, h3, h4 });

        // Level 1: pair(h1,h2), pair(h3,h4)
        var combined12 = new byte[64];
        h1.WriteTo(combined12.AsSpan(0, 32));
        h2.WriteTo(combined12.AsSpan(32, 32));
        var node12 = BitcoinHash.Hash256(combined12);

        var combined34 = new byte[64];
        h3.WriteTo(combined34.AsSpan(0, 32));
        h4.WriteTo(combined34.AsSpan(32, 32));
        var node34 = BitcoinHash.Hash256(combined34);

        // Level 2: pair(node12, node34)
        var combinedRoot = new byte[64];
        node12.WriteTo(combinedRoot.AsSpan(0, 32));
        node34.WriteTo(combinedRoot.AsSpan(32, 32));
        var expected = BitcoinHash.Hash256(combinedRoot);

        result.Should().Be(expected);
    }

    [Fact]
    public void MerkleTree_TwoIdenticalHashes_ProducesNonZero()
    {
        var h = BitcoinHash.Hash256(new byte[] { 0xab });
        var result = MerkleTree.ComputeRoot(new[] { h, h });
        result.Should().NotBe(UInt256.Zero);
        result.Should().NotBe(h); // combining two identical hashes gives a different result
    }

    // ── Block construction and round-trip ──

    [Fact]
    public void Block_Constructor_SetsFields()
    {
        var header = new BlockHeader(1, UInt256.Zero, UInt256.Zero, 1231006505, 0x1d00ffff, 2083236893);
        var block = new Block(header, Array.Empty<Transaction>());

        block.Header.Should().Be(header);
        block.Transactions.Should().BeEmpty();
    }

    [Fact]
    public void Block_Constructor_NullHeader_Throws()
    {
        var act = () => new Block(null!, Array.Empty<Transaction>());
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void Block_Constructor_NullTransactions_Throws()
    {
        var header = new BlockHeader(1, UInt256.Zero, UInt256.Zero, 0, 0, 0);
        var act = () => new Block(header, null!);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void Block_GetHash_DelegatesToHeader()
    {
        var header = BlockHeader.Parse(GenesisHeaderHex);
        var block = new Block(header, Array.Empty<Transaction>());

        block.GetHash().Should().Be(header.GetHash());
        block.GetHashString().Should().Be(header.GetHashString());
    }

    [Fact]
    public void Block_EmptyBlock_RoundTrip()
    {
        var header = new BlockHeader(1, UInt256.Zero, UInt256.Zero, 1231006505, 0x1d00ffff, 2083236893);
        var block = new Block(header, Array.Empty<Transaction>());

        // Serialize
        var bytes = block.ToBytes();
        // Header(80) + CompactSize(0, 1 byte) = 81
        bytes.Length.Should().Be(81);

        // Deserialize
        var restored = Block.Read(bytes);
        restored.Header.Version.Should().Be(1);
        restored.Transactions.Should().BeEmpty();
        restored.GetHash().Should().Be(block.GetHash());
    }

    [Fact]
    public void Block_GetSerializedSize_EmptyBlock()
    {
        var header = new BlockHeader(1, UInt256.Zero, UInt256.Zero, 0, 0, 0);
        var block = new Block(header, Array.Empty<Transaction>());
        block.GetSerializedSize().Should().Be(81); // 80 header + 1 compact size (0 txs)
    }

    [Fact]
    public void Block_TryParse_Null_ReturnsFalse()
    {
        Block.TryParse(null, out var block).Should().BeFalse();
        block.Should().BeNull();
    }

    [Fact]
    public void Block_TryParse_InvalidHex_ReturnsFalse()
    {
        Block.TryParse("zzzz", out var block).Should().BeFalse();
        block.Should().BeNull();
    }

    [Fact]
    public void Block_EmptyBlock_ToStringAndParseRoundTrip()
    {
        var header = new BlockHeader(2, UInt256.Zero, UInt256.Zero, 1000000, 0x1d00ffff, 42);
        var block = new Block(header, Array.Empty<Transaction>());

        var hex = block.ToString();
        var restored = Block.Parse(hex);

        restored.Header.Version.Should().Be(2);
        restored.Header.Timestamp.Should().Be(1000000);
        restored.Header.Nonce.Should().Be(42u);
        restored.Transactions.Should().BeEmpty();
    }

    // ── BlockHeader: GetTarget edge cases ──

    [Fact]
    public void BlockHeader_GetTarget_NegativeMantissa_ReturnsZero()
    {
        // If bit 0x00800000 is set in nBits, the mantissa is negative -> target is zero
        var header = new BlockHeader(1, UInt256.Zero, UInt256.Zero, 0, 0x1d800001, 0);
        header.GetTarget().Should().Be(UInt256.Zero);
    }

    [Fact]
    public void BlockHeader_GetTarget_ZeroExponent_ReturnsZero()
    {
        var header = new BlockHeader(1, UInt256.Zero, UInt256.Zero, 0, 0x00000001, 0);
        header.GetTarget().Should().Be(UInt256.Zero);
    }

    [Fact]
    public void BlockHeader_GetTarget_SmallExponent_Works()
    {
        // Exponent 3, mantissa 0x010000 -> target = 0x010000 (shifted by 0 bytes)
        var header = new BlockHeader(1, UInt256.Zero, UInt256.Zero, 0, 0x03010000, 0);
        var target = header.GetTarget();
        target.Should().NotBe(UInt256.Zero);
    }
}
