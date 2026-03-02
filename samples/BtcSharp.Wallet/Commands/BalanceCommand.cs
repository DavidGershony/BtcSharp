using System.CommandLine;
using BtcSharp.Keys;
using BtcSharp.Network;
using BtcSharp.Wallet.Api;
using BtcSharp.Wallet.Wallet;

namespace BtcSharp.Wallet.Commands;

public static class BalanceCommand
{
    public static Command Create()
    {
        var cmd = new Command("balance", "Fetch wallet balance from mempool.space");
        cmd.SetHandler(ExecuteAsync);
        return cmd;
    }

    private static async Task ExecuteAsync()
    {
        var state = WalletState.Load();
        if (state == null)
        {
            Console.Error.WriteLine("Error: No wallet found. Run 'init' or 'recover' first.");
            return;
        }

        var mnemonic = Mnemonic.Parse(state.Mnemonic);
        using var keyManager = new KeyManager(mnemonic, KnownNetworks.TestNet);
        using var api = new MempoolApi(state.GetMempoolBaseUrl());

        long totalConfirmed = 0;
        long totalUnconfirmed = 0;

        // Scan a few addresses beyond the current index to catch any we might have missed
        int scanTo = Math.Max(state.ReceiveIndex + 5, 20);

        Console.WriteLine("Scanning addresses...");

        for (int i = 0; i < scanTo; i++)
        {
            var addr = keyManager.GetReceiveAddress(i).ToString();
            try
            {
                var info = await api.GetAddressAsync(addr);
                if (info.ConfirmedBalance != 0 || info.UnconfirmedBalance != 0)
                {
                    Console.WriteLine($"  [{i}] {addr}: {FormatBtc(info.ConfirmedBalance)} confirmed, {FormatBtc(info.UnconfirmedBalance)} unconfirmed");
                    totalConfirmed += info.ConfirmedBalance;
                    totalUnconfirmed += info.UnconfirmedBalance;
                }
            }
            catch (HttpRequestException)
            {
                // Address may not exist on the API yet, skip
            }
        }

        // Also scan change addresses
        int changeScanTo = Math.Max(state.ChangeIndex + 5, 10);
        for (int i = 0; i < changeScanTo; i++)
        {
            var addr = keyManager.GetChangeAddress(i).ToString();
            try
            {
                var info = await api.GetAddressAsync(addr);
                if (info.ConfirmedBalance != 0 || info.UnconfirmedBalance != 0)
                {
                    Console.WriteLine($"  [change/{i}] {addr}: {FormatBtc(info.ConfirmedBalance)} confirmed");
                    totalConfirmed += info.ConfirmedBalance;
                    totalUnconfirmed += info.UnconfirmedBalance;
                }
            }
            catch (HttpRequestException)
            {
                // Skip
            }
        }

        Console.WriteLine();
        Console.WriteLine($"Total confirmed:   {FormatBtc(totalConfirmed)} ({totalConfirmed} sat)");
        Console.WriteLine($"Total unconfirmed: {FormatBtc(totalUnconfirmed)} ({totalUnconfirmed} sat)");
        Console.WriteLine($"Total:             {FormatBtc(totalConfirmed + totalUnconfirmed)}");
    }

    internal static string FormatBtc(long satoshis)
    {
        decimal btc = satoshis / 100_000_000m;
        return $"{btc:F8} tBTC";
    }
}
