using System.CommandLine;
using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Keys;
using BtcSharp.Network;
using BtcSharp.Script;
using BtcSharp.Transactions;
using BtcSharp.Wallet.Api;
using BtcSharp.Wallet.Wallet;
using BitcoinScript = BtcSharp.Script.Script;

namespace BtcSharp.Wallet.Commands;

public static class PsbtCommand
{
    public static Command Create()
    {
        var createCmd = CreateCreateSubcommand();
        var signCmd = CreateSignSubcommand();
        var finalizeCmd = CreateFinalizeSubcommand();

        var cmd = new Command("psbt", "Create, sign, or finalize a PSBT")
        {
            createCmd,
            signCmd,
            finalizeCmd
        };

        return cmd;
    }

    private static Command CreateCreateSubcommand()
    {
        var destArg = new Argument<string>("destination", "Destination address");
        var amountArg = new Argument<long>("amount", "Amount in satoshis");

        var cmd = new Command("create", "Create a new PSBT")
        {
            destArg,
            amountArg
        };

        cmd.SetHandler(ExecuteCreateAsync, destArg, amountArg);
        return cmd;
    }

    private static Command CreateSignSubcommand()
    {
        var psbtArg = new Argument<string>("psbt", "Base64-encoded PSBT");

        var cmd = new Command("sign", "Sign a PSBT with wallet keys")
        {
            psbtArg
        };

        cmd.SetHandler(ExecuteSign, psbtArg);
        return cmd;
    }

    private static Command CreateFinalizeSubcommand()
    {
        var psbtArg = new Argument<string>("psbt", "Base64-encoded PSBT");

        var broadcastOption = new Option<bool>(
            "--broadcast",
            "Broadcast the finalized transaction");

        var cmd = new Command("finalize", "Finalize a PSBT and extract the transaction")
        {
            psbtArg,
            broadcastOption
        };

        cmd.SetHandler(ExecuteFinalizeAsync, psbtArg, broadcastOption);
        return cmd;
    }

    private static async Task ExecuteCreateAsync(string destination, long amount)
    {
        if (amount <= 0)
        {
            Console.Error.WriteLine("Error: Amount must be positive.");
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

        // Collect UTXOs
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

        // Select coins with default fee rate
        int feeRate;
        try
        {
            var fees = await api.GetFeeEstimatesAsync();
            feeRate = fees.HalfHourFee;
        }
        catch
        {
            feeRate = 2;
        }

        var selection = CoinSelector.Select(availableCoins, amount, feeRate, out bool hasChange);
        if (selection == null)
        {
            Console.Error.WriteLine("Error: Insufficient funds.");
            return;
        }

        // Build unsigned transaction
        var inputs = new TxInput[selection.SelectedCoins.Count];
        var coins = new Coin[selection.SelectedCoins.Count];

        for (int i = 0; i < selection.SelectedCoins.Count; i++)
        {
            var sc = selection.SelectedCoins[i];
            var txidBytes = HexEncoding.Decode(sc.Txid);
            Array.Reverse(txidBytes);
            var txid = new UInt256(txidBytes);
            var outpoint = new OutPoint(txid, (uint)sc.Vout);
            inputs[i] = new TxInput(outpoint, BitcoinScript.Empty, 0xFFFFFFFD);

            var addr = BtcSharp.Addresses.BitcoinAddress.Parse(sc.Address);
            BitcoinScript scriptPubKey;
            if (addr is BtcSharp.Addresses.P2WpkhAddress p2wpkh)
                scriptPubKey = ScriptBuilder.P2Wpkh(p2wpkh.Hash.AsSpan());
            else
                throw new InvalidOperationException("Unsupported address type for PSBT.");

            coins[i] = new Coin(outpoint, sc.Value, scriptPubKey);
        }

        var outputs = new List<TxOutput>();

        // Destination
        var destAddr = BtcSharp.Addresses.BitcoinAddress.Parse(destination);
        outputs.Add(new TxOutput(amount, CreateScriptPubKey(destAddr)));

        // Change
        if (hasChange && selection.Change > 0)
        {
            var changeAddr = keyManager.GetChangeAddress(state.ChangeIndex);
            outputs.Add(new TxOutput(selection.Change, ScriptBuilder.P2Wpkh(changeAddr.Hash.AsSpan())));
        }

        var unsignedTx = new Transaction(2, inputs, outputs.ToArray(), 0);

        // Create PSBT
        var psbt = Psbt.Create(unsignedTx);
        psbt.AddCoins(coins);

        var base64 = psbt.ToBase64();
        Console.WriteLine("PSBT created:");
        Console.WriteLine(base64);
    }

    private static void ExecuteSign(string psbtBase64)
    {
        var state = WalletState.Load();
        if (state == null)
        {
            Console.Error.WriteLine("Error: No wallet found. Run 'init' or 'recover' first.");
            return;
        }

        var mnemonic = Mnemonic.Parse(state.Mnemonic);
        using var keyManager = new KeyManager(mnemonic, KnownNetworks.TestNet);

        Psbt psbt;
        try
        {
            psbt = Psbt.Parse(psbtBase64);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error parsing PSBT: {ex.Message}");
            return;
        }

        // Sign with all known keys
        int scanTo = Math.Max(state.ReceiveIndex + 5, 20);
        int changeScanTo = Math.Max(state.ChangeIndex + 5, 10);

        for (int i = 0; i < scanTo; i++)
        {
            using var key = keyManager.GetReceivePrivateKey(i);
            psbt.SignWithKey(key);
        }
        for (int i = 0; i < changeScanTo; i++)
        {
            using var key = keyManager.GetChangePrivateKey(i);
            psbt.SignWithKey(key);
        }

        Console.WriteLine("PSBT signed:");
        Console.WriteLine(psbt.ToBase64());
    }

    private static async Task ExecuteFinalizeAsync(string psbtBase64, bool broadcast)
    {
        Psbt psbt;
        try
        {
            psbt = Psbt.Parse(psbtBase64);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error parsing PSBT: {ex.Message}");
            return;
        }

        try
        {
            psbt.Finalize();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error finalizing PSBT: {ex.Message}");
            return;
        }

        var tx = psbt.ExtractTransaction();
        var txHex = HexEncoding.Encode(tx.ToBytes());
        var txid = tx.GetTxId();

        Console.WriteLine($"Transaction finalized:");
        Console.WriteLine($"  TxID: {txid}");
        Console.WriteLine($"  Hex:  {txHex}");

        if (broadcast)
        {
            var state = WalletState.Load();
            var baseUrl = state != null ? state.GetMempoolBaseUrl() : WalletState.GetMempoolBaseUrl("testnet4");
            using var api = new MempoolApi(baseUrl);
            try
            {
                var broadcastTxid = await api.BroadcastTransactionAsync(txHex);
                Console.WriteLine($"Broadcast successful! TxID: {broadcastTxid}");
            }
            catch (HttpRequestException ex)
            {
                Console.Error.WriteLine($"Error broadcasting: {ex.Message}");
            }
        }
    }

    private static BitcoinScript CreateScriptPubKey(BtcSharp.Addresses.BitcoinAddress addr)
    {
        return addr switch
        {
            BtcSharp.Addresses.P2WpkhAddress p2wpkh => ScriptBuilder.P2Wpkh(p2wpkh.Hash.AsSpan()),
            BtcSharp.Addresses.P2TrAddress p2tr => ScriptBuilder.P2Tr(p2tr.OutputKey.AsSpan()),
            BtcSharp.Addresses.P2PkhAddress p2pkh => ScriptBuilder.P2Pkh(p2pkh.Hash.AsSpan()),
            BtcSharp.Addresses.P2ShAddress p2sh => ScriptBuilder.P2Sh(p2sh.Hash.AsSpan()),
            _ => throw new InvalidOperationException($"Unsupported address type: {addr.GetType().Name}")
        };
    }
}
