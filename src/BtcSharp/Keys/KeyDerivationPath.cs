using System.Text;

namespace BtcSharp.Keys;

/// <summary>
/// Represents a BIP32 derivation path (e.g., "m/44'/0'/0'/0/0").
/// Each component is a 32-bit unsigned child index; hardened indices have bit 0x80000000 set.
/// </summary>
public sealed class KeyDerivationPath
{
    /// <summary>The hardened flag constant (0x80000000).</summary>
    public const uint HardenedOffset = 0x80000000;

    /// <summary>The individual path components (child indices). Hardened indices have bit 0x80000000 set.</summary>
    public IReadOnlyList<uint> Indices { get; }

    /// <summary>
    /// Creates a new derivation path from the given indices.
    /// </summary>
    /// <param name="indices">The child indices. Hardened indices should have bit 0x80000000 set.</param>
    public KeyDerivationPath(uint[] indices)
    {
        ArgumentNullException.ThrowIfNull(indices);
        Indices = (uint[])indices.Clone();
    }

    /// <summary>
    /// Parse from string like "m/44'/0'/0'/0/0" or "44'/0'/0'/0/0".
    /// Both <c>'</c> and <c>h</c> are accepted as hardened indicators.
    /// </summary>
    /// <param name="path">The derivation path string.</param>
    /// <returns>The parsed <see cref="KeyDerivationPath"/>.</returns>
    /// <exception cref="FormatException">Thrown when the path string is invalid.</exception>
    public static KeyDerivationPath Parse(string path)
    {
        if (!TryParse(path, out var result) || result == null)
            throw new FormatException($"Invalid derivation path: '{path}'.");
        return result;
    }

    /// <summary>
    /// Try to parse from string like "m/44'/0'/0'/0/0" or "44'/0'/0'/0/0".
    /// </summary>
    /// <param name="path">The derivation path string.</param>
    /// <param name="result">When this method returns true, contains the parsed path; otherwise null.</param>
    /// <returns>True if parsing succeeded; otherwise false.</returns>
    public static bool TryParse(string path, out KeyDerivationPath? result)
    {
        result = null;
        if (string.IsNullOrWhiteSpace(path))
            return false;

        var trimmed = path.Trim();

        // Remove leading "m/" or "m" prefix
        if (trimmed.StartsWith("m/", StringComparison.Ordinal))
            trimmed = trimmed.Substring(2);
        else if (trimmed == "m")
        {
            result = new KeyDerivationPath([]);
            return true;
        }

        if (string.IsNullOrEmpty(trimmed))
        {
            result = new KeyDerivationPath([]);
            return true;
        }

        var parts = trimmed.Split('/');
        var indices = new uint[parts.Length];

        for (int i = 0; i < parts.Length; i++)
        {
            var part = parts[i].Trim();
            if (string.IsNullOrEmpty(part))
                return false;

            bool hardened = part.EndsWith('\'') || part.EndsWith('h') || part.EndsWith('H');
            var numStr = hardened ? part.Substring(0, part.Length - 1) : part;

            if (!uint.TryParse(numStr, out uint index))
                return false;

            // Check that index fits in 31 bits (below hardened offset)
            if (index >= HardenedOffset)
                return false;

            indices[i] = hardened ? index | HardenedOffset : index;
        }

        result = new KeyDerivationPath(indices);
        return true;
    }

    /// <summary>
    /// Returns the path as a string like "m/44'/0'/0'/0/0".
    /// </summary>
    /// <returns>The canonical string representation.</returns>
    public override string ToString()
    {
        var sb = new StringBuilder("m");
        foreach (var index in Indices)
        {
            sb.Append('/');
            if ((index & HardenedOffset) != 0)
            {
                sb.Append(index & ~HardenedOffset);
                sb.Append('\'');
            }
            else
            {
                sb.Append(index);
            }
        }
        return sb.ToString();
    }

    /// <summary>
    /// BIP44 P2PKH: m/44'/coinType'/account'/change/index.
    /// </summary>
    /// <param name="coinType">The coin type (e.g., 0 for Bitcoin, 1 for testnet).</param>
    /// <param name="account">The account index.</param>
    /// <param name="isChange">True for the change chain, false for the external chain.</param>
    /// <param name="index">The address index.</param>
    /// <returns>The BIP44 derivation path.</returns>
    public static KeyDerivationPath Bip44(uint coinType, uint account, bool isChange, uint index)
    {
        return new KeyDerivationPath([
            44 | HardenedOffset,
            coinType | HardenedOffset,
            account | HardenedOffset,
            isChange ? 1u : 0u,
            index
        ]);
    }

    /// <summary>
    /// BIP49 P2SH-P2WPKH: m/49'/coinType'/account'/change/index.
    /// </summary>
    /// <param name="coinType">The coin type (e.g., 0 for Bitcoin, 1 for testnet).</param>
    /// <param name="account">The account index.</param>
    /// <param name="isChange">True for the change chain, false for the external chain.</param>
    /// <param name="index">The address index.</param>
    /// <returns>The BIP49 derivation path.</returns>
    public static KeyDerivationPath Bip49(uint coinType, uint account, bool isChange, uint index)
    {
        return new KeyDerivationPath([
            49 | HardenedOffset,
            coinType | HardenedOffset,
            account | HardenedOffset,
            isChange ? 1u : 0u,
            index
        ]);
    }

    /// <summary>
    /// BIP84 P2WPKH: m/84'/coinType'/account'/change/index.
    /// </summary>
    /// <param name="coinType">The coin type (e.g., 0 for Bitcoin, 1 for testnet).</param>
    /// <param name="account">The account index.</param>
    /// <param name="isChange">True for the change chain, false for the external chain.</param>
    /// <param name="index">The address index.</param>
    /// <returns>The BIP84 derivation path.</returns>
    public static KeyDerivationPath Bip84(uint coinType, uint account, bool isChange, uint index)
    {
        return new KeyDerivationPath([
            84 | HardenedOffset,
            coinType | HardenedOffset,
            account | HardenedOffset,
            isChange ? 1u : 0u,
            index
        ]);
    }

    /// <summary>
    /// BIP86 P2TR: m/86'/coinType'/account'/change/index.
    /// </summary>
    /// <param name="coinType">The coin type (e.g., 0 for Bitcoin, 1 for testnet).</param>
    /// <param name="account">The account index.</param>
    /// <param name="isChange">True for the change chain, false for the external chain.</param>
    /// <param name="index">The address index.</param>
    /// <returns>The BIP86 derivation path.</returns>
    public static KeyDerivationPath Bip86(uint coinType, uint account, bool isChange, uint index)
    {
        return new KeyDerivationPath([
            86 | HardenedOffset,
            coinType | HardenedOffset,
            account | HardenedOffset,
            isChange ? 1u : 0u,
            index
        ]);
    }
}
