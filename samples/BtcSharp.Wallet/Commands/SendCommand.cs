using System.CommandLine;
using BtcSharp.Encodings;
using BtcSharp.Keys;
using BtcSharp.Network;
using BtcSharp.Wallet.Api;
using BtcSharp.Wallet.Wallet;

namespace BtcSharp.Wallet.Commands;

public static class SendCommand
{
    public static Command Create()
    {
        var destArg = new Argument<string>("destination", "Destination address");
        var amountArg = new Argument<long>("amount", "Amount in satoshis");

        var feeRateOption = new Option<int>(
            "--fee-rate",
            () => 0,
            "Fee rate in sat/vB (0 = auto)");

        var dryRunOption = new Option<bool>(
            "--dry-run",
            "Build and display the transaction without broadcasting");

        var cmd = new Command("send", "Build, sign, and broadcast a transaction")
        {
            destArg,
            amountArg,
            feeRateOption,
            dryRunOption
        };

        cmd.SetHandler(ExecuteAsync, destArg, amountArg, feeRateOption, dryRunOption);
        return cmd;
    }

    private static async Task ExecuteAsync(string destination, long amount, int feeRate, bool dryRun)
    {
        if (amount <= 0)
        {
            Console.Error.WriteLine("Error: Amount must be positive.");
            return;
        }

        // Validate destination address
        if (!BtcSharp.Addresses.BitcoinAddress.TryParse(destination, out _))
        {
            Console.Error.WriteLine($"Error: Invalid destination address: {destination}");
            return;
        }

        var state = WalletState.Load();
        if (state == null)
        {
            Console.Error.WriteLine("Error: No wallet found. Run 'init' or 'recover' first.");
            return;
        }

        var mnemonic = Mnemonic.Parse(state.Mnemonic);
        using var keyManager = new KeyManager(mnemonic, KnownNetworks.TestNet);
        using var api = new MempoolApi(state.GetMempoolBaseUrl());

        // Auto fee rate
        if (feeRate <= 0)
        {
            try
            {
                var fees = await api.GetFeeEstimatesAsync();
                feeRate = fees.HalfHourFee;
                Console.WriteLine($"Using auto fee rate: {feeRate} sat/vB");
            }
            catch
            {
                feeRate = 2;
                Console.WriteLine($"Could not fetch fee estimates, using default: {feeRate} sat/vB");
            }
        }

        // Collect UTXOs
        Console.WriteLine("Scanning for UTXOs...");
        var availableCoins = new List<CoinSelector.SelectedCoin>();

        int scanTo = Math.Max(state.ReceiveIndex + 5, 20);
        for (int i = 0; i < scanTo; i++)
        {
            var addr = keyManager.GetReceiveAddress(i).ToString();
            try
            {
                var utxos = await api.GetUtxosAsync(addr);
                foreach (var utxo in utxos)
                    availableCoins.Add(new CoinSelector.SelectedCoin(utxo.Txid, utxo.Vout, utxo.Value, addr));
            }
            catch (HttpRequestException) { }
        }

        int changeScanTo = Math.Max(state.ChangeIndex + 5, 10);
        for (int i = 0; i < changeScanTo; i++)
        {
            var addr = keyManager.GetChangeAddress(i).ToString();
            try
            {
                var utxos = await api.GetUtxosAsync(addr);
                foreach (var utxo in utxos)
                    availableCoins.Add(new CoinSelector.SelectedCoin(utxo.Txid, utxo.Vout, utxo.Value, addr));
            }
            catch (HttpRequestException) { }
        }

        if (availableCoins.Count == 0)
        {
            Console.Error.WriteLine("Error: No UTXOs available.");
            return;
        }

        Console.WriteLine($"Found {availableCoins.Count} UTXO(s)");

        // Select coins
        var selection = CoinSelector.Select(availableCoins, amount, feeRate, out bool hasChange);
        if (selection == null)
        {
            long totalAvailable = availableCoins.Sum(c => c.Value);
            Console.Error.WriteLine($"Error: Insufficient funds. Available: {totalAvailable} sat, needed: {amount} sat + fee");
            return;
        }

        // Change address
        string? changeAddr = null;
        if (hasChange)
        {
            changeAddr = keyManager.GetChangeAddress(state.ChangeIndex).ToString();
        }

        Console.WriteLine($"Selected {selection.SelectedCoins.Count} coin(s), total input: {selection.TotalInput} sat");
        Console.WriteLine($"Amount: {amount} sat, Fee: {selection.Fee} sat, Change: {selection.Change} sat");

        // Build and sign transaction
        Console.WriteLine("Building and signing transaction...");

        var signedTx = TransactionFactory.BuildAndSign(
            selection.SelectedCoins,
            destination,
            amount,
            changeAddr,
            selection.Change,
            address => keyManager.FindKeyForAddress(address, scanTo, changeScanTo));

        var txHex = HexEncoding.Encode(signedTx.ToBytes());
        var txid = signedTx.GetTxId();
        int vsize = signedTx.GetVirtualSize();

        Console.WriteLine();
        Console.WriteLine($"Transaction built:");
        Console.WriteLine($"  TxID:    {txid}");
        Console.WriteLine($"  Size:    {signedTx.GetSerializedSize()} bytes");
        Console.WriteLine($"  VSize:   {vsize} vB");
        Console.WriteLine($"  Weight:  {signedTx.GetWeight()} WU");

        if (dryRun)
        {
            Console.WriteLine();
            Console.WriteLine("Dry run - not broadcasting.");
            Console.WriteLine();
            Console.WriteLine("Raw tx hex:");
            Console.WriteLine(txHex);
            return;
        }

        // Broadcast
        Console.WriteLine("Broadcasting...");
        try
        {
            var broadcastTxid = await api.BroadcastTransactionAsync(txHex);
            Console.WriteLine($"Transaction broadcast successfully!");
            Console.WriteLine($"  TxID: {broadcastTxid}");

            // Update state
            state.KnownTransactions.Add(broadcastTxid);
            if (hasChange)
                state.ChangeIndex++;
            state.Save();
        }
        catch (HttpRequestException ex)
        {
            Console.Error.WriteLine($"Error broadcasting: {ex.Message}");
            Console.Error.WriteLine("Raw tx hex (for manual broadcast):");
            Console.Error.WriteLine(txHex);
        }
    }
}
