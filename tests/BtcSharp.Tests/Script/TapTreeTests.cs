using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Keys;
using BtcSharp.Network;
using BtcSharp.Script;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Tests.Script;

public class TapTreeTests
{
    // ── Helper to create a deterministic x-only internal key (32 bytes) ──

    private static byte[] GetInternalKey(byte seed)
    {
        var keyBytes = new byte[32];
        keyBytes[31] = seed == 0 ? (byte)1 : seed;
        PrivateKey.TryCreate(keyBytes, KnownNetworks.Main, compressed: true, out var key);
        var pub = key!.GetPublicKey();
        // Compressed pub key is 33 bytes; x-only is bytes 1..32
        var pubHex = pub.ToHex();
        var pubBytes = HexEncoding.Decode(pubHex);
        key.Dispose();
        // Return x-only (skip the 02/03 prefix byte)
        var xOnly = new byte[32];
        Array.Copy(pubBytes, 1, xOnly, 0, 32);
        return xOnly;
    }

    private static BtcSharp.Script.Script MakeSimpleScript(byte opData)
    {
        // Create a simple script: OP_1 <push 1 byte of data>
        return new ScriptBuilder()
            .Op(Opcode.OP_1)
            .PushData(new byte[] { opData })
            .Build();
    }

    // ── TapLeaf tests ──

    [Fact]
    public void TapLeaf_Constructor_SetsFields()
    {
        var script = MakeSimpleScript(0xaa);
        var leaf = new TapLeaf(script);

        leaf.Script.Should().Be(script);
        leaf.LeafVersion.Should().Be(0xc0);
    }

    [Fact]
    public void TapLeaf_CustomLeafVersion()
    {
        var script = MakeSimpleScript(0xbb);
        var leaf = new TapLeaf(script, 0xc2);

        leaf.LeafVersion.Should().Be(0xc2);
    }

    [Fact]
    public void TapLeaf_NullScript_Throws()
    {
        var act = () => new TapLeaf(null!);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void TapLeaf_GetLeafHash_ProducesNonZero()
    {
        var script = MakeSimpleScript(0x01);
        var leaf = new TapLeaf(script);
        var hash = leaf.GetLeafHash();

        hash.Should().NotBe(UInt256.Zero);
    }

    [Fact]
    public void TapLeaf_GetLeafHash_IsTaggedHash()
    {
        // Verify the leaf hash matches manual computation of TaggedHash("TapLeaf", leafVersion || compactSize(script) || script)
        var script = MakeSimpleScript(0x42);
        var leaf = new TapLeaf(script);

        // Build the expected preimage
        var scriptBytes = script.ToBytes();
        int compactSizeLen = scriptBytes.Length < 0xFD ? 1 : 3;
        var buffer = new byte[1 + compactSizeLen + scriptBytes.Length];
        buffer[0] = 0xc0; // default leaf version
        // For small scripts, compact size is just the length byte
        buffer[1] = (byte)scriptBytes.Length;
        Array.Copy(scriptBytes, 0, buffer, 1 + compactSizeLen, scriptBytes.Length);

        var expected = BitcoinHash.TaggedHash("TapLeaf", buffer);
        leaf.GetLeafHash().Should().Be(expected);
    }

    [Fact]
    public void TapLeaf_DifferentScripts_DifferentHashes()
    {
        var leaf1 = new TapLeaf(MakeSimpleScript(0x01));
        var leaf2 = new TapLeaf(MakeSimpleScript(0x02));

        leaf1.GetLeafHash().Should().NotBe(leaf2.GetLeafHash());
    }

    [Fact]
    public void TapLeaf_SameScript_SameHash()
    {
        var script = MakeSimpleScript(0xaa);
        var leaf1 = new TapLeaf(script);
        var leaf2 = new TapLeaf(script);

        leaf1.GetLeafHash().Should().Be(leaf2.GetLeafHash());
    }

    [Fact]
    public void TapLeaf_DifferentVersion_DifferentHash()
    {
        var script = MakeSimpleScript(0xaa);
        var leaf1 = new TapLeaf(script, 0xc0);
        var leaf2 = new TapLeaf(script, 0xc2);

        leaf1.GetLeafHash().Should().NotBe(leaf2.GetLeafHash());
    }

    [Fact]
    public void TapLeaf_Equality()
    {
        var script = MakeSimpleScript(0xaa);
        var leaf1 = new TapLeaf(script);
        var leaf2 = new TapLeaf(script);

        leaf1.Equals(leaf2).Should().BeTrue();
        leaf1.GetHashCode().Should().Be(leaf2.GetHashCode());
    }

    [Fact]
    public void TapLeaf_Inequality_DifferentScript()
    {
        var leaf1 = new TapLeaf(MakeSimpleScript(0xaa));
        var leaf2 = new TapLeaf(MakeSimpleScript(0xbb));

        leaf1.Equals(leaf2).Should().BeFalse();
    }

    [Fact]
    public void TapLeaf_Inequality_Null()
    {
        var leaf = new TapLeaf(MakeSimpleScript(0xaa));
        leaf.Equals(null).Should().BeFalse();
    }

    // ── TapBranch tests ──

    [Fact]
    public void TapBranch_GetBranchHash_IsNonZero()
    {
        var h1 = BitcoinHash.TaggedHash("TapLeaf", new byte[] { 0xc0, 0x01, 0x51 });
        var h2 = BitcoinHash.TaggedHash("TapLeaf", new byte[] { 0xc0, 0x01, 0x52 });

        var branch = new TapBranch(h1, h2);
        var hash = branch.GetBranchHash();

        hash.Should().NotBe(UInt256.Zero);
    }

    [Fact]
    public void TapBranch_SortsLexicographically()
    {
        // The branch should sort the two hashes, so (a, b) and (b, a) produce the same result
        var h1 = BitcoinHash.TaggedHash("TapLeaf", new byte[] { 0xc0, 0x01, 0x51 });
        var h2 = BitcoinHash.TaggedHash("TapLeaf", new byte[] { 0xc0, 0x01, 0x52 });

        var branch1 = new TapBranch(h1, h2);
        var branch2 = new TapBranch(h2, h1);

        branch1.GetBranchHash().Should().Be(branch2.GetBranchHash());
    }

    [Fact]
    public void TapBranch_SameHashes_ProducesConsistentResult()
    {
        var h = BitcoinHash.TaggedHash("TapLeaf", new byte[] { 0xc0, 0x01, 0x51 });
        var branch = new TapBranch(h, h);
        var hash = branch.GetBranchHash();

        hash.Should().NotBe(UInt256.Zero);
        hash.Should().NotBe(h); // branch hash should differ from input
    }

    [Fact]
    public void TapBranch_GetBranchHash_MatchesManualComputation()
    {
        var h1 = BitcoinHash.TaggedHash("TapLeaf", new byte[] { 0xc0, 0x01, 0x51 });
        var h2 = BitcoinHash.TaggedHash("TapLeaf", new byte[] { 0xc0, 0x01, 0x52 });

        // Determine which is smaller
        UInt256 smaller, larger;
        if (h1.CompareTo(h2) <= 0)
        {
            smaller = h1;
            larger = h2;
        }
        else
        {
            smaller = h2;
            larger = h1;
        }

        var combined = new byte[64];
        smaller.WriteTo(combined.AsSpan(0, 32));
        larger.WriteTo(combined.AsSpan(32, 32));
        var expected = BitcoinHash.TaggedHash("TapBranch", combined);

        var branch = new TapBranch(h1, h2);
        branch.GetBranchHash().Should().Be(expected);
    }

    // ── TapTree tests ──

    [Fact]
    public void TapTree_FromLeaf_CreatesTree()
    {
        var leaf = new TapLeaf(MakeSimpleScript(0x01));
        var tree = TapTree.FromLeaf(leaf);

        tree.Should().NotBeNull();
        tree.GetMerkleRoot().Should().Be(leaf.GetLeafHash());
    }

    [Fact]
    public void TapTree_FromLeaf_Null_Throws()
    {
        var act = () => TapTree.FromLeaf(null!);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void TapTree_FromBranch_CombinesTwoLeaves()
    {
        var leaf1 = new TapLeaf(MakeSimpleScript(0x01));
        var leaf2 = new TapLeaf(MakeSimpleScript(0x02));

        var tree1 = TapTree.FromLeaf(leaf1);
        var tree2 = TapTree.FromLeaf(leaf2);
        var combined = TapTree.FromBranch(tree1, tree2);

        combined.Should().NotBeNull();

        // The merkle root should be the branch hash of the two leaf hashes
        var expectedBranch = new TapBranch(leaf1.GetLeafHash(), leaf2.GetLeafHash());
        combined.GetMerkleRoot().Should().Be(expectedBranch.GetBranchHash());
    }

    [Fact]
    public void TapTree_FromBranch_NullLeft_Throws()
    {
        var tree = TapTree.FromLeaf(new TapLeaf(MakeSimpleScript(0x01)));
        var act = () => TapTree.FromBranch(null!, tree);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void TapTree_FromBranch_NullRight_Throws()
    {
        var tree = TapTree.FromLeaf(new TapLeaf(MakeSimpleScript(0x01)));
        var act = () => TapTree.FromBranch(tree, null!);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void TapTree_FromLeaves_SingleLeaf()
    {
        var leaf = new TapLeaf(MakeSimpleScript(0x01));
        var tree = TapTree.FromLeaves(leaf);

        tree.GetMerkleRoot().Should().Be(leaf.GetLeafHash());
    }

    [Fact]
    public void TapTree_FromLeaves_TwoLeaves()
    {
        var leaf1 = new TapLeaf(MakeSimpleScript(0x01));
        var leaf2 = new TapLeaf(MakeSimpleScript(0x02));

        var tree = TapTree.FromLeaves(leaf1, leaf2);

        var expectedBranch = new TapBranch(leaf1.GetLeafHash(), leaf2.GetLeafHash());
        tree.GetMerkleRoot().Should().Be(expectedBranch.GetBranchHash());
    }

    [Fact]
    public void TapTree_FromLeaves_ThreeLeaves_BalancedTree()
    {
        var leaf1 = new TapLeaf(MakeSimpleScript(0x01));
        var leaf2 = new TapLeaf(MakeSimpleScript(0x02));
        var leaf3 = new TapLeaf(MakeSimpleScript(0x03));

        var tree = TapTree.FromLeaves(leaf1, leaf2, leaf3);
        tree.GetMerkleRoot().Should().NotBe(UInt256.Zero);

        // With 3 leaves: (leaf1, leaf2) form a branch, leaf3 is promoted
        // then that branch pairs with leaf3
        var h12 = new TapBranch(leaf1.GetLeafHash(), leaf2.GetLeafHash()).GetBranchHash();
        var expectedRoot = new TapBranch(h12, leaf3.GetLeafHash()).GetBranchHash();
        tree.GetMerkleRoot().Should().Be(expectedRoot);
    }

    [Fact]
    public void TapTree_FromLeaves_Empty_Throws()
    {
        var act = () => TapTree.FromLeaves();
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void TapTree_FromLeaves_Null_Throws()
    {
        var act = () => TapTree.FromLeaves(null!);
        act.Should().Throw<ArgumentNullException>();
    }

    // ── ComputeOutputKey ──

    [Fact]
    public void TapTree_ComputeOutputKey_Returns32Bytes()
    {
        var internalKey = GetInternalKey(1);
        var leaf = new TapLeaf(MakeSimpleScript(0x01));
        var tree = TapTree.FromLeaf(leaf);

        var outputKey = tree.ComputeOutputKey(internalKey);

        outputKey.Should().NotBeNull();
        outputKey.Length.Should().Be(32);
    }

    [Fact]
    public void TapTree_ComputeOutputKey_DiffersFromInternalKey()
    {
        var internalKey = GetInternalKey(1);
        var leaf = new TapLeaf(MakeSimpleScript(0x01));
        var tree = TapTree.FromLeaf(leaf);

        var outputKey = tree.ComputeOutputKey(internalKey);

        // The tweak should make the output key different from the internal key
        outputKey.Should().NotEqual(internalKey);
    }

    [Fact]
    public void TapTree_ComputeOutputKey_DifferentTrees_DifferentOutputKeys()
    {
        var internalKey = GetInternalKey(1);
        var tree1 = TapTree.FromLeaf(new TapLeaf(MakeSimpleScript(0x01)));
        var tree2 = TapTree.FromLeaf(new TapLeaf(MakeSimpleScript(0x02)));

        var outputKey1 = tree1.ComputeOutputKey(internalKey);
        var outputKey2 = tree2.ComputeOutputKey(internalKey);

        outputKey1.Should().NotEqual(outputKey2);
    }

    [Fact]
    public void TapTree_ComputeOutputKey_DifferentInternalKeys_DifferentOutputKeys()
    {
        var internalKey1 = GetInternalKey(1);
        var internalKey2 = GetInternalKey(2);
        var tree = TapTree.FromLeaf(new TapLeaf(MakeSimpleScript(0x01)));

        var outputKey1 = tree.ComputeOutputKey(internalKey1);
        var outputKey2 = tree.ComputeOutputKey(internalKey2);

        outputKey1.Should().NotEqual(outputKey2);
    }

    [Fact]
    public void TapTree_ComputeOutputKey_InvalidKeyLength_Throws()
    {
        var tree = TapTree.FromLeaf(new TapLeaf(MakeSimpleScript(0x01)));
        var act = () => tree.ComputeOutputKey(new byte[31]);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void TapTree_ComputeOutputKey_Deterministic()
    {
        var internalKey = GetInternalKey(1);
        var leaf = new TapLeaf(MakeSimpleScript(0x01));
        var tree = TapTree.FromLeaf(leaf);

        var outputKey1 = tree.ComputeOutputKey(internalKey);
        var outputKey2 = tree.ComputeOutputKey(internalKey);

        outputKey1.Should().Equal(outputKey2);
    }

    // ── GetControlBlock ──

    [Fact]
    public void TapTree_GetControlBlock_SingleLeaf_CorrectFormat()
    {
        var internalKey = GetInternalKey(1);
        var leaf = new TapLeaf(MakeSimpleScript(0x01));
        var tree = TapTree.FromLeaf(leaf);

        var controlBlock = tree.GetControlBlock(internalKey, leaf);

        controlBlock.Should().NotBeNull();
        // For a single-leaf tree, control block = 1 byte (version|parity) + 32 bytes (internal key) + 0 path = 33 bytes
        controlBlock!.Length.Should().Be(33);

        // First byte: leaf version OR'd with parity bit (0 or 1)
        byte firstByte = controlBlock[0];
        (firstByte & 0xFE).Should().Be(0xc0); // leaf version 0xc0, masking out the parity bit

        // Next 32 bytes should be the internal key
        controlBlock.AsSpan(1, 32).ToArray().Should().Equal(internalKey);
    }

    [Fact]
    public void TapTree_GetControlBlock_TwoLeaves_IncludesMerklePath()
    {
        var internalKey = GetInternalKey(1);
        var leaf1 = new TapLeaf(MakeSimpleScript(0x01));
        var leaf2 = new TapLeaf(MakeSimpleScript(0x02));
        var tree = TapTree.FromBranch(TapTree.FromLeaf(leaf1), TapTree.FromLeaf(leaf2));

        var controlBlock1 = tree.GetControlBlock(internalKey, leaf1);
        controlBlock1.Should().NotBeNull();
        // For a 2-leaf tree, control block = 1 + 32 + 32 = 65 bytes (one sibling hash in the path)
        controlBlock1!.Length.Should().Be(65);

        var controlBlock2 = tree.GetControlBlock(internalKey, leaf2);
        controlBlock2.Should().NotBeNull();
        controlBlock2!.Length.Should().Be(65);
    }

    [Fact]
    public void TapTree_GetControlBlock_NonExistentLeaf_ReturnsNull()
    {
        var internalKey = GetInternalKey(1);
        var leaf1 = new TapLeaf(MakeSimpleScript(0x01));
        var leaf2 = new TapLeaf(MakeSimpleScript(0x02));
        var leafNotInTree = new TapLeaf(MakeSimpleScript(0x99));

        var tree = TapTree.FromLeaf(leaf1);
        var controlBlock = tree.GetControlBlock(internalKey, leafNotInTree);

        controlBlock.Should().BeNull();
    }

    [Fact]
    public void TapTree_GetControlBlock_NullLeaf_Throws()
    {
        var internalKey = GetInternalKey(1);
        var tree = TapTree.FromLeaf(new TapLeaf(MakeSimpleScript(0x01)));

        var act = () => tree.GetControlBlock(internalKey, null!);
        act.Should().Throw<ArgumentNullException>();
    }

    [Fact]
    public void TapTree_GetControlBlock_InvalidInternalKeyLength_Throws()
    {
        var leaf = new TapLeaf(MakeSimpleScript(0x01));
        var tree = TapTree.FromLeaf(leaf);

        var act = () => tree.GetControlBlock(new byte[33], leaf);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void TapTree_GetControlBlock_MerklePathContainsSiblingHash()
    {
        var internalKey = GetInternalKey(1);
        var leaf1 = new TapLeaf(MakeSimpleScript(0x01));
        var leaf2 = new TapLeaf(MakeSimpleScript(0x02));
        var tree = TapTree.FromBranch(TapTree.FromLeaf(leaf1), TapTree.FromLeaf(leaf2));

        var controlBlock1 = tree.GetControlBlock(internalKey, leaf1);
        controlBlock1.Should().NotBeNull();

        // The merkle path (bytes 33..64) for leaf1 should be leaf2's hash
        var merklePathHash = new byte[32];
        Array.Copy(controlBlock1!, 33, merklePathHash, 0, 32);
        var leaf2Hash = leaf2.GetLeafHash();
        var leaf2HashBytes = leaf2Hash.ToBytes();
        merklePathHash.Should().Equal(leaf2HashBytes);
    }

    // ── P2TR script from TapTree output key ──

    [Fact]
    public void TapTree_OutputKey_CreatesValidP2TRScript()
    {
        var internalKey = GetInternalKey(1);
        var leaf = new TapLeaf(MakeSimpleScript(0x01));
        var tree = TapTree.FromLeaf(leaf);

        var outputKey = tree.ComputeOutputKey(internalKey);

        var p2trScript = ScriptBuilder.P2Tr(outputKey);
        p2trScript.IsP2Tr.Should().BeTrue();
        p2trScript.GetWitnessVersion().Should().Be(1);
        p2trScript.Length.Should().Be(34);
    }

    // ── Three-leaf tree: GetControlBlock for each leaf ──

    [Fact]
    public void TapTree_ThreeLeaves_GetControlBlock_AllLeavesReachable()
    {
        var internalKey = GetInternalKey(1);
        var leaf1 = new TapLeaf(MakeSimpleScript(0x01));
        var leaf2 = new TapLeaf(MakeSimpleScript(0x02));
        var leaf3 = new TapLeaf(MakeSimpleScript(0x03));

        var tree = TapTree.FromLeaves(leaf1, leaf2, leaf3);

        var cb1 = tree.GetControlBlock(internalKey, leaf1);
        var cb2 = tree.GetControlBlock(internalKey, leaf2);
        var cb3 = tree.GetControlBlock(internalKey, leaf3);

        cb1.Should().NotBeNull();
        cb2.Should().NotBeNull();
        cb3.Should().NotBeNull();

        // leaf1 and leaf2 are at depth 2, leaf3 at depth 1
        // cb1: 1 + 32 + 2*32 = 97  (path: sibling leaf2 hash, then sibling of (leaf1,leaf2) branch)
        cb1!.Length.Should().Be(97);
        cb2!.Length.Should().Be(97);
        // leaf3 is at depth 1: 1 + 32 + 1*32 = 65
        cb3!.Length.Should().Be(65);
    }

    // ── GetMerkleRoot ──

    [Fact]
    public void TapTree_GetMerkleRoot_SingleLeaf_EqualsLeafHash()
    {
        var leaf = new TapLeaf(MakeSimpleScript(0xaa));
        var tree = TapTree.FromLeaf(leaf);
        tree.GetMerkleRoot().Should().Be(leaf.GetLeafHash());
    }

    [Fact]
    public void TapTree_GetMerkleRoot_TwoLeaves_EqualsBranchHash()
    {
        var leaf1 = new TapLeaf(MakeSimpleScript(0xaa));
        var leaf2 = new TapLeaf(MakeSimpleScript(0xbb));
        var tree = TapTree.FromLeaves(leaf1, leaf2);

        var expectedBranch = new TapBranch(leaf1.GetLeafHash(), leaf2.GetLeafHash());
        tree.GetMerkleRoot().Should().Be(expectedBranch.GetBranchHash());
    }
}
