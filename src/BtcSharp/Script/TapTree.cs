using BtcSharp.Cryptography;
using BtcSharp.Secp256k1;

namespace BtcSharp.Script;

/// <summary>
/// Represents a Taproot script tree (BIP341).
/// Constructs a Merkle tree of <see cref="TapLeaf"/> nodes and computes the tweaked output key.
/// </summary>
public sealed class TapTree
{
    // Internal tree node: either a leaf or a branch with two children.
    private readonly TapLeaf? _leaf;
    private readonly TapTree? _left;
    private readonly TapTree? _right;
    private readonly UInt256 _hash;

    private TapTree(TapLeaf leaf)
    {
        _leaf = leaf;
        _hash = leaf.GetLeafHash();
    }

    private TapTree(TapTree left, TapTree right)
    {
        _left = left;
        _right = right;
        var branch = new TapBranch(left._hash, right._hash);
        _hash = branch.GetBranchHash();
    }

    /// <summary>
    /// Creates a <see cref="TapTree"/> from a single leaf.
    /// </summary>
    /// <param name="leaf">The tap leaf.</param>
    /// <returns>A new <see cref="TapTree"/> containing only this leaf.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="leaf"/> is null.</exception>
    public static TapTree FromLeaf(TapLeaf leaf)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        return new TapTree(leaf);
    }

    /// <summary>
    /// Creates a <see cref="TapTree"/> from two subtrees (or leaves).
    /// </summary>
    /// <param name="left">The left subtree.</param>
    /// <param name="right">The right subtree.</param>
    /// <returns>A new <see cref="TapTree"/> combining both subtrees as a branch.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="left"/> or <paramref name="right"/> is null.</exception>
    public static TapTree FromBranch(TapTree left, TapTree right)
    {
        ArgumentNullException.ThrowIfNull(left);
        ArgumentNullException.ThrowIfNull(right);
        return new TapTree(left, right);
    }

    /// <summary>
    /// Creates a balanced <see cref="TapTree"/> from multiple leaves.
    /// Leaves are paired bottom-up to create a balanced binary tree.
    /// </summary>
    /// <param name="leaves">One or more tap leaves. Must contain at least one leaf.</param>
    /// <returns>A new balanced <see cref="TapTree"/>.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="leaves"/> is empty.</exception>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="leaves"/> is null.</exception>
    public static TapTree FromLeaves(params TapLeaf[] leaves)
    {
        ArgumentNullException.ThrowIfNull(leaves);
        if (leaves.Length == 0)
            throw new ArgumentException("At least one leaf is required.", nameof(leaves));

        // Build leaf-level trees
        var trees = new TapTree[leaves.Length];
        for (int i = 0; i < leaves.Length; i++)
            trees[i] = FromLeaf(leaves[i]);

        // Pair nodes bottom-up until we have a single root
        while (trees.Length > 1)
        {
            int pairCount = (trees.Length + 1) / 2;
            var next = new TapTree[pairCount];
            for (int i = 0; i < pairCount; i++)
            {
                int li = i * 2;
                int ri = li + 1;
                if (ri < trees.Length)
                    next[i] = FromBranch(trees[li], trees[ri]);
                else
                    next[i] = trees[li]; // odd one out, promoted as-is
            }
            trees = next;
        }

        return trees[0];
    }

    /// <summary>
    /// Gets the Merkle root hash of the script tree.
    /// </summary>
    /// <returns>A <see cref="UInt256"/> containing the Merkle root hash.</returns>
    public UInt256 GetMerkleRoot()
    {
        return _hash;
    }

    /// <summary>
    /// Computes the tweaked output key from an internal key and this script tree per BIP341:
    /// <c>outputKey = internalKey + TaggedHash("TapTweak", internalKey || merkleRoot) * G</c>.
    /// </summary>
    /// <param name="internalKey">The 32-byte x-only internal public key.</param>
    /// <returns>The 32-byte x-only tweaked output key suitable for a P2TR scriptPubKey.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="internalKey"/> is not 32 bytes
    /// or is not a valid x-only public key.</exception>
    /// <exception cref="InvalidOperationException">Thrown when the tweak produces an invalid result.</exception>
    public byte[] ComputeOutputKey(ReadOnlySpan<byte> internalKey)
    {
        ComputeOutputKeyInternal(internalKey, out byte[] outputKey, out _);
        return outputKey;
    }

    /// <summary>
    /// Computes the control block needed to spend via a specific leaf.
    /// Format: <c>[leafVersion | parity_bit] [internalKey (32 bytes)] [merkle_path (32*depth)]</c>.
    /// </summary>
    /// <param name="internalKey">The 32-byte x-only internal public key.</param>
    /// <param name="leaf">The leaf being spent.</param>
    /// <returns>The control block bytes, or null if the leaf is not in this tree.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="leaf"/> is null.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="internalKey"/> is not 32 bytes
    /// or is not a valid x-only public key.</exception>
    public byte[]? GetControlBlock(ReadOnlySpan<byte> internalKey, TapLeaf leaf)
    {
        ArgumentNullException.ThrowIfNull(leaf);

        // Find the merkle path from the leaf to the root
        var path = new List<UInt256>();
        if (!FindMerklePath(leaf, path))
            return null;

        // Compute the output key and its parity
        ComputeOutputKeyInternal(internalKey, out _, out bool outputKeyYIsOdd);

        // Build the control block
        // [leafVersion | parity_bit] [internalKey (32)] [path (32 * depth)]
        int controlBlockLen = 1 + 32 + (path.Count * 32);
        var controlBlock = new byte[controlBlockLen];

        // First byte: leaf version OR'd with parity bit
        controlBlock[0] = (byte)(leaf.LeafVersion | (outputKeyYIsOdd ? 0x01 : 0x00));

        // Internal key (32 bytes)
        internalKey.CopyTo(controlBlock.AsSpan(1, 32));

        // Merkle path: sibling hashes from leaf to root
        for (int i = 0; i < path.Count; i++)
        {
            path[i].WriteTo(controlBlock.AsSpan(33 + i * 32, 32));
        }

        return controlBlock;
    }

    /// <summary>
    /// Computes the tweaked output key and reports the parity of the output key's y-coordinate.
    /// </summary>
    private void ComputeOutputKeyInternal(ReadOnlySpan<byte> internalKey, out byte[] outputKey, out bool outputKeyYIsOdd)
    {
        if (internalKey.Length != 32)
            throw new ArgumentException("Internal key must be exactly 32 bytes.", nameof(internalKey));

        // Parse the internal key as an x-only public key
        if (!ECXOnlyPublicKey.TryParse(internalKey, out var xOnlyKey) || xOnlyKey is null)
            throw new ArgumentException("Invalid x-only public key.", nameof(internalKey));

        // Compute the tweak: t = TaggedHash("TapTweak", internalKey || merkleRoot)
        UInt256 merkleRoot = GetMerkleRoot();
        Span<byte> tweakData = stackalloc byte[64];
        internalKey.CopyTo(tweakData.Slice(0, 32));
        merkleRoot.WriteTo(tweakData.Slice(32, 32));

        Span<byte> tweakHash = stackalloc byte[32];
        BitcoinHash.TaggedHash("TapTweak", tweakData, tweakHash);

        // Create scalar from tweak hash
        var tweakScalar = Scalar.Create(tweakHash, out int overflow);
        if (tweakScalar.IsZero)
            throw new InvalidOperationException("Invalid tweak value: tweak hash is zero.");

        // Compute t * G
        var tweakPoint = Secp256k1Context.Instance.GeneratorMultiply(in tweakScalar);

        // Lift the x-only internal key to a full point with even y
        var internalPoint = xOnlyKey.ToGroupElement();

        // Compute Q = P + t*G (add the internal point to the tweak point)
        var outputPointJ = internalPoint.ToJacobian().AddVariable(tweakPoint, out _);
        var outputPoint = outputPointJ.ToAffine();

        if (outputPoint.IsInfinity)
            throw new InvalidOperationException("Tweak resulted in the point at infinity.");

        // Extract x-only output key and parity
        var outputXOnly = ECXOnlyPublicKey.Create(in outputPoint, out outputKeyYIsOdd);
        outputKey = outputXOnly.ToBytes();
    }

    /// <summary>
    /// Recursively searches for a leaf in the tree and builds the merkle path (list of sibling hashes).
    /// </summary>
    /// <param name="leaf">The leaf to find.</param>
    /// <param name="path">The list to append sibling hashes to (from leaf towards root).</param>
    /// <returns>True if the leaf was found in this subtree.</returns>
    private bool FindMerklePath(TapLeaf leaf, List<UInt256> path)
    {
        // If this node is a leaf, check if it matches
        if (_leaf is not null)
        {
            return _leaf.Equals(leaf);
        }

        // This is a branch node. Search left, then right.
        if (_left is not null && _right is not null)
        {
            // Try left subtree: if found, add right sibling hash to path
            if (_left.FindMerklePath(leaf, path))
            {
                path.Add(_right._hash);
                return true;
            }

            // Try right subtree: if found, add left sibling hash to path
            if (_right.FindMerklePath(leaf, path))
            {
                path.Add(_left._hash);
                return true;
            }
        }

        return false;
    }
}
