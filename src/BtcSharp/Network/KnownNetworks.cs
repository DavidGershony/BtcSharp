namespace BtcSharp.Network;

/// <summary>
/// Well-known Bitcoin network definitions.
/// Each network is registered via <see cref="NetworkRegistration"/> at static initialization time.
/// </summary>
public static class KnownNetworks
{
    /// <summary>Bitcoin Mainnet.</summary>
    public static Network Main { get; } = NetworkRegistration.Register(new NetworkParameters
    {
        Name = "main",
        DisplayName = "Bitcoin Mainnet",
        DefaultPort = 8333,
        Base58Prefixes = new Dictionary<Base58Type, byte[]>
        {
            [Base58Type.PubKeyHash] = [0x00],                       // 1...
            [Base58Type.ScriptHash] = [0x05],                       // 3...
            [Base58Type.SecretKey] = [0x80],                        // 5... (uncompressed) or K.../L... (compressed)
            [Base58Type.ExtPublicKey] = [0x04, 0x88, 0xB2, 0x1E],  // xpub
            [Base58Type.ExtSecretKey] = [0x04, 0x88, 0xAD, 0xE4],  // xprv
        },
        Bech32Prefixes = new Dictionary<Bech32Type, string>
        {
            [Bech32Type.WitnessAddress] = "bc",
        },
    });

    /// <summary>Bitcoin Testnet (testnet3).</summary>
    public static Network TestNet { get; } = NetworkRegistration.Register(new NetworkParameters
    {
        Name = "testnet",
        DisplayName = "Bitcoin Testnet",
        DefaultPort = 18333,
        Base58Prefixes = new Dictionary<Base58Type, byte[]>
        {
            [Base58Type.PubKeyHash] = [0x6F],                       // m... or n...
            [Base58Type.ScriptHash] = [0xC4],                       // 2...
            [Base58Type.SecretKey] = [0xEF],                        // 9... or c...
            [Base58Type.ExtPublicKey] = [0x04, 0x35, 0x87, 0xCF],  // tpub
            [Base58Type.ExtSecretKey] = [0x04, 0x35, 0x83, 0x94],  // tprv
        },
        Bech32Prefixes = new Dictionary<Bech32Type, string>
        {
            [Bech32Type.WitnessAddress] = "tb",
        },
    });

    /// <summary>Bitcoin Regtest.</summary>
    public static Network RegTest { get; } = NetworkRegistration.Register(new NetworkParameters
    {
        Name = "regtest",
        DisplayName = "Bitcoin Regtest",
        DefaultPort = 18444,
        Base58Prefixes = new Dictionary<Base58Type, byte[]>
        {
            [Base58Type.PubKeyHash] = [0x6F],
            [Base58Type.ScriptHash] = [0xC4],
            [Base58Type.SecretKey] = [0xEF],
            [Base58Type.ExtPublicKey] = [0x04, 0x35, 0x87, 0xCF],
            [Base58Type.ExtSecretKey] = [0x04, 0x35, 0x83, 0x94],
        },
        Bech32Prefixes = new Dictionary<Bech32Type, string>
        {
            [Bech32Type.WitnessAddress] = "bcrt",
        },
    });

    /// <summary>Bitcoin Signet.</summary>
    public static Network Signet { get; } = NetworkRegistration.Register(new NetworkParameters
    {
        Name = "signet",
        DisplayName = "Bitcoin Signet",
        DefaultPort = 38333,
        Base58Prefixes = new Dictionary<Base58Type, byte[]>
        {
            [Base58Type.PubKeyHash] = [0x6F],
            [Base58Type.ScriptHash] = [0xC4],
            [Base58Type.SecretKey] = [0xEF],
            [Base58Type.ExtPublicKey] = [0x04, 0x35, 0x87, 0xCF],
            [Base58Type.ExtSecretKey] = [0x04, 0x35, 0x83, 0x94],
        },
        Bech32Prefixes = new Dictionary<Bech32Type, string>
        {
            [Bech32Type.WitnessAddress] = "tb",
        },
    });

    /// <summary>
    /// Gets all registered networks, including any custom networks registered at runtime.
    /// </summary>
    /// <returns>A read-only list of all registered <see cref="Network"/> instances.</returns>
    public static IReadOnlyList<Network> GetAll() => NetworkRegistration.GetAll();
}
