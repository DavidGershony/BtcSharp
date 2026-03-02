using BtcSharp.Cryptography;

namespace BtcSharp.Script;

/// <summary>
/// Represents a branch node in a Taproot script tree (BIP341).
/// A branch combines two child hashes (each either from a leaf or another branch).
/// </summary>
public sealed class TapBranch
{
    /// <summary>The left child hash.</summary>
    public UInt256 Left { get; }

    /// <summary>The right child hash.</summary>
    public UInt256 Right { get; }

    /// <summary>
    /// Creates a new <see cref="TapBranch"/> from two child hashes.
    /// </summary>
    /// <param name="left">The hash of the left child (leaf or branch).</param>
    /// <param name="right">The hash of the right child (leaf or branch).</param>
    public TapBranch(UInt256 left, UInt256 right)
    {
        Left = left;
        Right = right;
    }

    /// <summary>
    /// Computes the tagged hash of this branch per BIP341:
    /// <c>TaggedHash("TapBranch", sorted_left || sorted_right)</c>.
    /// The two child hashes are sorted lexicographically before hashing.
    /// </summary>
    /// <returns>A <see cref="UInt256"/> containing the branch hash.</returns>
    public UInt256 GetBranchHash()
    {
        Span<byte> buffer = stackalloc byte[64];

        // Sort lexicographically: the smaller hash goes first
        if (Left.CompareTo(Right) <= 0)
        {
            Left.WriteTo(buffer.Slice(0, 32));
            Right.WriteTo(buffer.Slice(32, 32));
        }
        else
        {
            Right.WriteTo(buffer.Slice(0, 32));
            Left.WriteTo(buffer.Slice(32, 32));
        }

        return BitcoinHash.TaggedHash("TapBranch", buffer);
    }
}
