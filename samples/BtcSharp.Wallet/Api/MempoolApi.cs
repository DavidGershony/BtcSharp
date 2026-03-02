using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BtcSharp.Wallet.Api;

/// <summary>
/// HTTP client for the mempool.space REST API (testnet3 or testnet4).
/// All methods are async. Rate-limited to ~1 request per second.
/// </summary>
public sealed class MempoolApi : IDisposable
{
    private readonly HttpClient _http;
    private readonly SemaphoreSlim _rateLimiter = new(1, 1);
    private DateTime _lastRequest = DateTime.MinValue;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        PropertyNameCaseInsensitive = true,
    };

    public MempoolApi(string baseUrl = "https://mempool.space/testnet4/")
    {
        _http = new HttpClient { BaseAddress = new Uri(baseUrl) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("BtcSharp.Wallet/1.0");
    }

    private async Task RateLimitAsync()
    {
        await _rateLimiter.WaitAsync();
        try
        {
            var elapsed = DateTime.UtcNow - _lastRequest;
            if (elapsed < TimeSpan.FromSeconds(1))
                await Task.Delay(TimeSpan.FromSeconds(1) - elapsed);
            _lastRequest = DateTime.UtcNow;
        }
        finally
        {
            _rateLimiter.Release();
        }
    }

    /// <summary>
    /// Get address balance and statistics.
    /// </summary>
    public async Task<AddressInfo> GetAddressAsync(string address)
    {
        await RateLimitAsync();
        var response = await _http.GetAsync($"api/address/{address}");
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<AddressInfo>(JsonOptions))!;
    }

    /// <summary>
    /// Get the list of UTXOs for an address.
    /// </summary>
    public async Task<List<Utxo>> GetUtxosAsync(string address)
    {
        await RateLimitAsync();
        var response = await _http.GetAsync($"api/address/{address}/utxo");
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<List<Utxo>>(JsonOptions))!;
    }

    /// <summary>
    /// Broadcast a raw transaction (hex-encoded).
    /// Returns the txid on success.
    /// </summary>
    public async Task<string> BroadcastTransactionAsync(string txHex)
    {
        await RateLimitAsync();
        var content = new StringContent(txHex, Encoding.UTF8, "text/plain");
        var response = await _http.PostAsync("api/tx", content);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadAsStringAsync()).Trim();
    }

    /// <summary>
    /// Get transaction details by txid.
    /// </summary>
    public async Task<TransactionInfo> GetTransactionAsync(string txid)
    {
        await RateLimitAsync();
        var response = await _http.GetAsync($"api/tx/{txid}");
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<TransactionInfo>(JsonOptions))!;
    }

    /// <summary>
    /// Get the raw transaction hex by txid.
    /// </summary>
    public async Task<string> GetTransactionHexAsync(string txid)
    {
        await RateLimitAsync();
        var response = await _http.GetAsync($"api/tx/{txid}/hex");
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadAsStringAsync()).Trim();
    }

    /// <summary>
    /// Get recommended fee estimates (sat/vB).
    /// </summary>
    public async Task<FeeEstimates> GetFeeEstimatesAsync()
    {
        await RateLimitAsync();
        var response = await _http.GetAsync("api/v1/fees/recommended");
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<FeeEstimates>(JsonOptions))!;
    }

    /// <summary>
    /// Get the block hash at a given height.
    /// </summary>
    public async Task<string> GetBlockHashAsync(int height)
    {
        await RateLimitAsync();
        var response = await _http.GetAsync($"api/block-height/{height}");
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadAsStringAsync()).Trim();
    }

    /// <summary>
    /// Get block info by block hash.
    /// </summary>
    public async Task<BlockInfo> GetBlockAsync(string blockHash)
    {
        await RateLimitAsync();
        var response = await _http.GetAsync($"api/block/{blockHash}");
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<BlockInfo>(JsonOptions))!;
    }

    /// <summary>
    /// Get the raw block hex by block hash.
    /// </summary>
    public async Task<string> GetBlockHexAsync(string blockHash)
    {
        await RateLimitAsync();
        var response = await _http.GetAsync($"api/block/{blockHash}/raw");
        response.EnsureSuccessStatusCode();
        var bytes = await response.Content.ReadAsByteArrayAsync();
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    public void Dispose()
    {
        _http.Dispose();
        _rateLimiter.Dispose();
    }
}

// ── DTO Records ─────────────────────────────────────────────────────

public record AddressInfo
{
    public string Address { get; init; } = "";
    [JsonPropertyName("chain_stats")]
    public AddressStats ChainStats { get; init; } = new();
    [JsonPropertyName("mempool_stats")]
    public AddressStats MempoolStats { get; init; } = new();

    public long ConfirmedBalance => ChainStats.FundedTxoSum - ChainStats.SpentTxoSum;
    public long UnconfirmedBalance => MempoolStats.FundedTxoSum - MempoolStats.SpentTxoSum;
    public long TotalBalance => ConfirmedBalance + UnconfirmedBalance;
}

public record AddressStats
{
    [JsonPropertyName("funded_txo_count")]
    public int FundedTxoCount { get; init; }
    [JsonPropertyName("funded_txo_sum")]
    public long FundedTxoSum { get; init; }
    [JsonPropertyName("spent_txo_count")]
    public int SpentTxoCount { get; init; }
    [JsonPropertyName("spent_txo_sum")]
    public long SpentTxoSum { get; init; }
    [JsonPropertyName("tx_count")]
    public int TxCount { get; init; }
}

public record Utxo
{
    public string Txid { get; init; } = "";
    public int Vout { get; init; }
    public long Value { get; init; }
    public UtxoStatus Status { get; init; } = new();
}

public record UtxoStatus
{
    public bool Confirmed { get; init; }
    [JsonPropertyName("block_height")]
    public int? BlockHeight { get; init; }
    [JsonPropertyName("block_hash")]
    public string? BlockHash { get; init; }
    [JsonPropertyName("block_time")]
    public long? BlockTime { get; init; }
}

public record TransactionInfo
{
    public string Txid { get; init; } = "";
    public int Version { get; init; }
    public uint Locktime { get; init; }
    public List<VinInfo> Vin { get; init; } = [];
    public List<VoutInfo> Vout { get; init; } = [];
    public int Size { get; init; }
    public int Weight { get; init; }
    public long Fee { get; init; }
    public TransactionStatus Status { get; init; } = new();
}

public record VinInfo
{
    public string Txid { get; init; } = "";
    public int Vout { get; init; }
    public VinPrevout? Prevout { get; init; }
    public string Scriptsig { get; init; } = "";
    public List<string> Witness { get; init; } = [];
    public uint Sequence { get; init; }
}

public record VinPrevout
{
    public string Scriptpubkey { get; init; } = "";
    [JsonPropertyName("scriptpubkey_address")]
    public string? ScriptpubkeyAddress { get; init; }
    [JsonPropertyName("scriptpubkey_type")]
    public string ScriptpubkeyType { get; init; } = "";
    public long Value { get; init; }
}

public record VoutInfo
{
    public string Scriptpubkey { get; init; } = "";
    [JsonPropertyName("scriptpubkey_address")]
    public string? ScriptpubkeyAddress { get; init; }
    [JsonPropertyName("scriptpubkey_type")]
    public string ScriptpubkeyType { get; init; } = "";
    public long Value { get; init; }
}

public record TransactionStatus
{
    public bool Confirmed { get; init; }
    [JsonPropertyName("block_height")]
    public int? BlockHeight { get; init; }
    [JsonPropertyName("block_hash")]
    public string? BlockHash { get; init; }
    [JsonPropertyName("block_time")]
    public long? BlockTime { get; init; }
}

public record FeeEstimates
{
    public int FastestFee { get; init; }
    public int HalfHourFee { get; init; }
    public int HourFee { get; init; }
    public int EconomyFee { get; init; }
    public int MinimumFee { get; init; }
}

public record BlockInfo
{
    public string Id { get; init; } = "";
    public int Height { get; init; }
    public int Version { get; init; }
    public long Timestamp { get; init; }
    [JsonPropertyName("tx_count")]
    public int TxCount { get; init; }
    public int Size { get; init; }
    public int Weight { get; init; }
    [JsonPropertyName("merkle_root")]
    public string MerkleRoot { get; init; } = "";
    public string Previousblockhash { get; init; } = "";
    public long Nonce { get; init; }
    public long Bits { get; init; }
    public double Difficulty { get; init; }
}
