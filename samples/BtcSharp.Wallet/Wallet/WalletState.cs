using System.Text.Json;
using System.Text.Json.Serialization;

namespace BtcSharp.Wallet.Wallet;

/// <summary>
/// JSON-serialized wallet state, stored at ~/.btcsharp-wallet/wallet.json.
/// </summary>
public sealed class WalletState
{
    private static readonly string WalletDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        ".btcsharp-wallet");

    private static readonly string WalletFile = Path.Combine(WalletDir, "wallet.json");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>The BIP39 mnemonic sentence.</summary>
    public string Mnemonic { get; set; } = "";

    /// <summary>The network name (e.g., "testnet4").</summary>
    public string NetworkName { get; set; } = "testnet4";

    /// <summary>Next unused BIP84 receive address index.</summary>
    public int ReceiveIndex { get; set; }

    /// <summary>Next unused BIP84 change address index.</summary>
    public int ChangeIndex { get; set; }

    /// <summary>Set of known transaction IDs for history tracking.</summary>
    public List<string> KnownTransactions { get; set; } = [];

    /// <summary>
    /// Load the wallet state from disk.
    /// Returns null if no wallet file exists.
    /// </summary>
    public static WalletState? Load()
    {
        if (!File.Exists(WalletFile))
            return null;

        var json = File.ReadAllText(WalletFile);
        return JsonSerializer.Deserialize<WalletState>(json, JsonOptions);
    }

    /// <summary>
    /// Save the wallet state to disk.
    /// Creates the directory if it doesn't exist.
    /// </summary>
    public void Save()
    {
        Directory.CreateDirectory(WalletDir);
        var json = JsonSerializer.Serialize(this, JsonOptions);
        File.WriteAllText(WalletFile, json);
    }

    /// <summary>
    /// Check if a wallet file exists.
    /// </summary>
    public static bool Exists() => File.Exists(WalletFile);

    /// <summary>
    /// Get the wallet file path.
    /// </summary>
    public static string GetFilePath() => WalletFile;

    /// <summary>
    /// Get the mempool.space base URL for this wallet's network.
    /// </summary>
    public string GetMempoolBaseUrl() => GetMempoolBaseUrl(NetworkName);

    /// <summary>
    /// Get the mempool.space base URL for a given network name.
    /// </summary>
    public static string GetMempoolBaseUrl(string networkName) => networkName switch
    {
        "testnet3" => "https://mempool.space/testnet/",
        "testnet4" => "https://mempool.space/testnet4/",
        _ => throw new ArgumentException($"Unsupported network: {networkName}")
    };

    /// <summary>
    /// Validate that a network name is supported.
    /// </summary>
    public static bool IsValidNetwork(string networkName) =>
        networkName is "testnet3" or "testnet4";
}
