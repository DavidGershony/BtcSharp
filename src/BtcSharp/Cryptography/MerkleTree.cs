namespace BtcSharp.Cryptography;

/// <summary>
/// Computes Bitcoin merkle tree roots from transaction hashes.
/// </summary>
public static class MerkleTree
{
    /// <summary>
    /// Computes the merkle root from a list of transaction hashes (txids in internal byte order).
    /// Uses double SHA-256 for hash combination. If there is an odd number of hashes at any level,
    /// the last hash is duplicated before pairing.
    /// </summary>
    /// <param name="hashes">The transaction hashes in internal byte order.</param>
    /// <returns>The merkle root as a <see cref="UInt256"/>.</returns>
    public static UInt256 ComputeRoot(ReadOnlySpan<UInt256> hashes)
    {
        if (hashes.Length == 0)
            return UInt256.Zero;

        if (hashes.Length == 1)
            return hashes[0];

        // Copy the hashes into a working array.
        var current = new UInt256[hashes.Length];
        for (int i = 0; i < hashes.Length; i++)
        {
            current[i] = hashes[i];
        }

        int count = current.Length;

        // Combine buffer: 32 bytes left + 32 bytes right = 64 bytes.
        Span<byte> combined = stackalloc byte[64];

        while (count > 1)
        {
            // If odd, duplicate the last element.
            int pairs = (count + 1) / 2;
            var next = new UInt256[pairs];

            for (int i = 0; i < pairs; i++)
            {
                int leftIndex = i * 2;
                int rightIndex = i * 2 + 1;

                // If rightIndex is out of bounds, duplicate left.
                UInt256 left = current[leftIndex];
                UInt256 right = rightIndex < count ? current[rightIndex] : left;

                left.WriteTo(combined.Slice(0, 32));
                right.WriteTo(combined.Slice(32, 32));

                next[i] = BitcoinHash.Hash256(combined);
            }

            current = next;
            count = pairs;
        }

        return current[0];
    }
}
