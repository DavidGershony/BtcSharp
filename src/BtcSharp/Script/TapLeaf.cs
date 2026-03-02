using BtcSharp.Cryptography;
using BtcSharp.Encodings;

namespace BtcSharp.Script;

/// <summary>
/// Represents a Taproot script leaf (BIP341/342).
/// A leaf contains a script and its leaf version.
/// </summary>
public sealed class TapLeaf : IEquatable<TapLeaf>
{
    /// <summary>The default Tapscript leaf version (0xc0) as defined in BIP342.</summary>
    public const byte TapscriptLeafVersion = 0xc0;

    /// <summary>The script in this leaf.</summary>
    public Script Script { get; }

    /// <summary>The leaf version byte.</summary>
    public byte LeafVersion { get; }

    /// <summary>
    /// Creates a new <see cref="TapLeaf"/> with the given script and leaf version.
    /// </summary>
    /// <param name="script">The script for this leaf.</param>
    /// <param name="leafVersion">The leaf version byte. Defaults to <see cref="TapscriptLeafVersion"/> (0xc0).</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="script"/> is null.</exception>
    public TapLeaf(Script script, byte leafVersion = TapscriptLeafVersion)
    {
        ArgumentNullException.ThrowIfNull(script);
        Script = script;
        LeafVersion = leafVersion;
    }

    /// <summary>
    /// Computes the tagged hash of this leaf per BIP341:
    /// <c>TaggedHash("TapLeaf", leafVersion || compactSize(script.Length) || script)</c>.
    /// </summary>
    /// <returns>A <see cref="UInt256"/> containing the leaf hash.</returns>
    public UInt256 GetLeafHash()
    {
        ReadOnlySpan<byte> scriptBytes = Script.AsSpan();
        int compactSizeLen = CompactSize.GetEncodedSize((ulong)scriptBytes.Length);

        // Total data: 1 byte leafVersion + compactSize + script bytes
        int totalLen = 1 + compactSizeLen + scriptBytes.Length;
        Span<byte> buffer = totalLen <= 256 ? stackalloc byte[totalLen] : new byte[totalLen];

        buffer[0] = LeafVersion;
        CompactSize.Write(buffer.Slice(1), (ulong)scriptBytes.Length);
        scriptBytes.CopyTo(buffer.Slice(1 + compactSizeLen));

        return BitcoinHash.TaggedHash("TapLeaf", buffer);
    }

    /// <inheritdoc/>
    public bool Equals(TapLeaf? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return LeafVersion == other.LeafVersion && Script.Equals(other.Script);
    }

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as TapLeaf);

    /// <inheritdoc/>
    public override int GetHashCode() => HashCode.Combine(LeafVersion, Script);
}
