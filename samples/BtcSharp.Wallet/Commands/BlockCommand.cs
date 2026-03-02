using System.CommandLine;
using BtcSharp.Wallet.Api;
using BtcSharp.Wallet.Wallet;

namespace BtcSharp.Wallet.Commands;

public static class BlockCommand
{
    public static Command Create()
    {
        var blockArg = new Argument<string>("block", "Block hash or height");

        var cmd = new Command("block", "Fetch and display block info")
        {
            blockArg
        };

        cmd.SetHandler(ExecuteAsync, blockArg);
        return cmd;
    }

    private static async Task ExecuteAsync(string block)
    {
        var state = WalletState.Load();
        var baseUrl = state != null ? state.GetMempoolBaseUrl() : WalletState.GetMempoolBaseUrl("testnet4");
        using var api = new MempoolApi(baseUrl);

        try
        {
            // If it's a number, treat as height and get the hash first
            string blockHash;
            if (int.TryParse(block, out int height))
            {
                blockHash = await api.GetBlockHashAsync(height);
                Console.WriteLine($"Block at height {height}:");
            }
            else
            {
                blockHash = block;
            }

            var info = await api.GetBlockAsync(blockHash);

            var time = DateTimeOffset.FromUnixTimeSeconds(info.Timestamp);

            Console.WriteLine($"Block: {info.Id}");
            Console.WriteLine($"  Height:           {info.Height}");
            Console.WriteLine($"  Version:          0x{info.Version:x8}");
            Console.WriteLine($"  Time:             {time:yyyy-MM-dd HH:mm:ss UTC}");
            Console.WriteLine($"  Tx count:         {info.TxCount}");
            Console.WriteLine($"  Size:             {info.Size:N0} bytes");
            Console.WriteLine($"  Weight:           {info.Weight:N0} WU");
            Console.WriteLine($"  Merkle root:      {info.MerkleRoot}");
            Console.WriteLine($"  Previous block:   {info.Previousblockhash}");
            Console.WriteLine($"  Difficulty:       {info.Difficulty:F2}");
        }
        catch (HttpRequestException ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
        }
    }
}
