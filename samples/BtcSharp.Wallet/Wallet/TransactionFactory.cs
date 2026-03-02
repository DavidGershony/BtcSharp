using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Keys;
using BtcSharp.Script;
using BtcSharp.Transactions;
using BitcoinScript = BtcSharp.Script.Script;

namespace BtcSharp.Wallet.Wallet;

/// <summary>
/// Builds and signs P2WPKH transactions using BtcSharp's PSBT workflow.
/// </summary>
public static class TransactionFactory
{
    /// <summary>
    /// Build and sign a P2WPKH transaction using the PSBT workflow.
    /// </summary>
    /// <param name="selectedCoins">The selected coins with their addresses.</param>
    /// <param name="destinationAddress">The destination address string.</param>
    /// <param name="amount">Amount to send in satoshis.</param>
    /// <param name="changeAddress">The change address string (if applicable).</param>
    /// <param name="changeAmount">The change amount in satoshis (0 if no change).</param>
    /// <param name="keyLookup">Function that returns the PrivateKey for a given address. Caller should dispose returned keys.</param>
    /// <returns>The signed transaction.</returns>
    public static Transaction BuildAndSign(
        List<CoinSelector.SelectedCoin> selectedCoins,
        string destinationAddress,
        long amount,
        string? changeAddress,
        long changeAmount,
        Func<string, PrivateKey?> keyLookup)
    {
        // Build inputs
        var inputs = new TxInput[selectedCoins.Count];
        var coins = new Coin[selectedCoins.Count];

        for (int i = 0; i < selectedCoins.Count; i++)
        {
            var sc = selectedCoins[i];
            var txidBytes = HexEncoding.Decode(sc.Txid);

            // txid is in display order (big-endian); OutPoint stores internal (little-endian)
            Array.Reverse(txidBytes);
            var txid = new UInt256(txidBytes);
            var outpoint = new OutPoint(txid, (uint)sc.Vout);

            // Enable RBF signaling with sequence 0xFFFFFFFD
            inputs[i] = new TxInput(outpoint, BitcoinScript.Empty, 0xFFFFFFFD);

            // Build coin for signing
            var addr = BtcSharp.Addresses.BitcoinAddress.Parse(selectedCoins[i].Address);
            BitcoinScript scriptPubKey = CreateScriptPubKey(addr);
            coins[i] = new Coin(outpoint, sc.Value, scriptPubKey);
        }

        // Build outputs
        var outputs = new List<TxOutput>();

        // Destination output
        var destAddr = BtcSharp.Addresses.BitcoinAddress.Parse(destinationAddress);
        outputs.Add(new TxOutput(amount, CreateScriptPubKey(destAddr)));

        // Change output (if needed)
        if (changeAmount > 0 && changeAddress != null)
        {
            var chgAddr = BtcSharp.Addresses.BitcoinAddress.Parse(changeAddress);
            outputs.Add(new TxOutput(changeAmount, CreateScriptPubKey(chgAddr)));
        }

        // Create unsigned transaction
        var unsignedTx = new Transaction(2, inputs, outputs.ToArray(), 0);

        // Use PSBT workflow: Create -> AddCoins -> SignWithKey -> Finalize -> Extract
        var psbt = Psbt.Create(unsignedTx);
        psbt.AddCoins(coins);

        // Collect unique keys and sign
        var signedAddresses = new HashSet<string>();
        for (int i = 0; i < selectedCoins.Count; i++)
        {
            var addr = selectedCoins[i].Address;
            if (signedAddresses.Add(addr))
            {
                var key = keyLookup(addr);
                if (key == null)
                    throw new InvalidOperationException($"No private key found for address {addr}");
                try
                {
                    psbt.SignWithKey(key);
                }
                finally
                {
                    key.Dispose();
                }
            }
        }

        psbt.Finalize();
        return psbt.ExtractTransaction();
    }

    internal static BitcoinScript CreateScriptPubKey(BtcSharp.Addresses.BitcoinAddress addr)
    {
        return addr switch
        {
            BtcSharp.Addresses.P2WpkhAddress p2wpkh => ScriptBuilder.P2Wpkh(p2wpkh.Hash.AsSpan()),
            BtcSharp.Addresses.P2TrAddress p2tr => ScriptBuilder.P2Tr(p2tr.OutputKey.AsSpan()),
            BtcSharp.Addresses.P2PkhAddress p2pkh => ScriptBuilder.P2Pkh(p2pkh.Hash.AsSpan()),
            BtcSharp.Addresses.P2ShAddress p2sh => ScriptBuilder.P2Sh(p2sh.Hash.AsSpan()),
            _ => throw new InvalidOperationException($"Unsupported destination address type: {addr.GetType().Name}")
        };
    }
}
