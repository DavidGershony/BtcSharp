using System.CommandLine;
using BtcSharp.Keys;
using BtcSharp.Network;
using BtcSharp.Wallet.Api;
using BtcSharp.Wallet.Wallet;

namespace BtcSharp.Wallet.Commands;

public static class UtxosCommand
{
    public static Command Create()
    {
        var cmd = new Command("utxos", "List unspent transaction outputs");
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

        int scanTo = Math.Max(state.ReceiveIndex + 5, 20);
        var allUtxos = new List<(string Address, Utxo Utxo)>();

        Console.WriteLine("Scanning for UTXOs...");

        // Scan receive addresses
        for (int i = 0; i < scanTo; i++)
        {
            var addr = keyManager.GetReceiveAddress(i).ToString();
            try
            {
                var utxos = await api.GetUtxosAsync(addr);
                foreach (var utxo in utxos)
                    allUtxos.Add((addr, utxo));
            }
            catch (HttpRequestException) { }
        }

        // Scan change addresses
        int changeScanTo = Math.Max(state.ChangeIndex + 5, 10);
        for (int i = 0; i < changeScanTo; i++)
        {
            var addr = keyManager.GetChangeAddress(i).ToString();
            try
            {
                var utxos = await api.GetUtxosAsync(addr);
                foreach (var utxo in utxos)
                    allUtxos.Add((addr, utxo));
            }
            catch (HttpRequestException) { }
        }

        if (allUtxos.Count == 0)
        {
            Console.WriteLine("No UTXOs found.");
            return;
        }

        Console.WriteLine();
        Console.WriteLine($"Found {allUtxos.Count} UTXO(s):");
        Console.WriteLine();

        long total = 0;
        foreach (var (addr, utxo) in allUtxos)
        {
            string status = utxo.Status.Confirmed ? "confirmed" : "unconfirmed";
            Console.WriteLine($"  {utxo.Txid}:{utxo.Vout}");
            Console.WriteLine($"    Amount:  {BalanceCommand.FormatBtc(utxo.Value)} ({utxo.Value} sat)");
            Console.WriteLine($"    Address: {addr}");
            Console.WriteLine($"    Status:  {status}");
            Console.WriteLine();
            total += utxo.Value;
        }

        Console.WriteLine($"Total: {BalanceCommand.FormatBtc(total)} ({total} sat)");
    }
}
