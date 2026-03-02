using System.CommandLine;
using BtcSharp.Wallet.Api;
using BtcSharp.Wallet.Wallet;

namespace BtcSharp.Wallet.Commands;

public static class FeesCommand
{
    public static Command Create()
    {
        var cmd = new Command("fees", "Show current fee estimates");
        cmd.SetHandler(ExecuteAsync);
        return cmd;
    }

    private static async Task ExecuteAsync()
    {
        var state = WalletState.Load();
        var baseUrl = state != null ? state.GetMempoolBaseUrl() : WalletState.GetMempoolBaseUrl("testnet4");
        var networkName = state?.NetworkName ?? "testnet4";
        using var api = new MempoolApi(baseUrl);

        Console.WriteLine($"Fetching fee estimates from mempool.space {networkName}...");
        Console.WriteLine();

        try
        {
            var fees = await api.GetFeeEstimatesAsync();

            Console.WriteLine("Fee Estimates (sat/vB):");
            Console.WriteLine($"  Fastest (next block): {fees.FastestFee} sat/vB");
            Console.WriteLine($"  Half hour:            {fees.HalfHourFee} sat/vB");
            Console.WriteLine($"  Hour:                 {fees.HourFee} sat/vB");
            Console.WriteLine($"  Economy:              {fees.EconomyFee} sat/vB");
            Console.WriteLine($"  Minimum:              {fees.MinimumFee} sat/vB");
        }
        catch (HttpRequestException ex)
        {
            Console.Error.WriteLine($"Error fetching fees: {ex.Message}");
        }
    }
}
