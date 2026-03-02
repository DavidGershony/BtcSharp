namespace BtcSharp.Network;

/// <summary>
/// Parameters defining a Bitcoin-like network. Used to construct a <see cref="Network"/> instance.
/// </summary>
public sealed class NetworkParameters
{
    /// <summary>Unique name for this network (e.g., "main", "testnet", "regtest").</summary>
    public required string Name { get; init; }

    /// <summary>
    /// Base58Check version bytes for each <see cref="Base58Type"/>.
    /// Key = Base58Type, Value = version byte array (usually 1 byte, but can be more).
    /// </summary>
    public required Dictionary<Base58Type, byte[]> Base58Prefixes { get; init; }

    /// <summary>
    /// Bech32/Bech32m human-readable part for each <see cref="Bech32Type"/>.
    /// </summary>
    public required Dictionary<Bech32Type, string> Bech32Prefixes { get; init; }

    /// <summary>Optional display name (e.g., "Bitcoin Mainnet").</summary>
    public string? DisplayName { get; init; }

    /// <summary>Default network port.</summary>
    public int DefaultPort { get; init; }

    /// <summary>
    /// Optional custom Base58Check checksum function. If null, standard double-SHA256 is used.
    /// Signature: (payload) => 4-byte checksum.
    /// </summary>
    public Func<ReadOnlyMemory<byte>, byte[]>? Base58ChecksumFunction { get; init; }
}
