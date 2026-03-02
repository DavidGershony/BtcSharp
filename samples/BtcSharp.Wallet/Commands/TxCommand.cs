using System.CommandLine;
using BtcSharp.Wallet.Api;
using BtcSharp.Wallet.Wallet;

namespace BtcSharp.Wallet.Commands;

public static class TxCommand
{
    public static Command Create()
    {
        var txidArg = new Argument<string>("txid", "The transaction ID to look up");

        var rawOption = new Option<bool>(
            "--raw",
            "Show raw transaction hex");

        var cmd = new Command("tx", "Fetch and display a transaction")
        {
            txidArg,
            rawOption
        };

        cmd.SetHandler(ExecuteAsync, txidArg, rawOption);
        return cmd;
    }

    private static async Task ExecuteAsync(string txid, bool raw)
    {
        var state = WalletState.Load();
        var baseUrl = state != null ? state.GetMempoolBaseUrl() : WalletState.GetMempoolBaseUrl("testnet4");
        using var api = new MempoolApi(baseUrl);

        try
        {
            if (raw)
            {
                var hex = await api.GetTransactionHexAsync(txid);
                Console.WriteLine(hex);
                return;
            }

            var tx = await api.GetTransactionAsync(txid);

            Console.WriteLine($"Transaction: {tx.Txid}");
            Console.WriteLine($"  Version:  {tx.Version}");
            Console.WriteLine($"  Locktime: {tx.Locktime}");
            Console.WriteLine($"  Size:     {tx.Size} bytes");
            Console.WriteLine($"  Weight:   {tx.Weight} WU");
            Console.WriteLine($"  Fee:      {tx.Fee} sat");
            Console.WriteLine($"  Status:   {(tx.Status.Confirmed ? $"confirmed (block {tx.Status.BlockHeight})" : "unconfirmed")}");
            Console.WriteLine();

            Console.WriteLine($"  Inputs ({tx.Vin.Count}):");
            for (int i = 0; i < tx.Vin.Count; i++)
            {
                var vin = tx.Vin[i];
                Console.WriteLine($"    [{i}] {vin.Txid}:{vin.Vout}");
                if (vin.Prevout != null)
                {
                    Console.WriteLine($"         Value:   {BalanceCommand.FormatBtc(vin.Prevout.Value)}");
                    Console.WriteLine($"         Address: {vin.Prevout.ScriptpubkeyAddress ?? "(unknown)"}");
                    Console.WriteLine($"         Type:    {vin.Prevout.ScriptpubkeyType}");
                }
            }

            Console.WriteLine();
            Console.WriteLine($"  Outputs ({tx.Vout.Count}):");
            for (int i = 0; i < tx.Vout.Count; i++)
            {
                var vout = tx.Vout[i];
                Console.WriteLine($"    [{i}] {BalanceCommand.FormatBtc(vout.Value)}");
                Console.WriteLine($"         Address: {vout.ScriptpubkeyAddress ?? "(unknown)"}");
                Console.WriteLine($"         Type:    {vout.ScriptpubkeyType}");
            }
        }
        catch (HttpRequestException ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
        }
    }
}
