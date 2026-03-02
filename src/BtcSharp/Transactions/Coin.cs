using BtcSharp.Cryptography;
using BitcoinScript = global::BtcSharp.Script.Script;

namespace BtcSharp.Transactions;

/// <summary>
/// Represents a spendable unspent transaction output (UTXO).
/// A coin holds all the information needed to spend an output:
/// the outpoint, the value, and the locking script.
/// </summary>
public sealed class Coin
{
    /// <summary>The outpoint (txid + output index) identifying this UTXO.</summary>
    public OutPoint OutPoint { get; }

    /// <summary>The value in satoshis.</summary>
    public long Amount { get; }

    /// <summary>The locking script (scriptPubKey) of the output.</summary>
    public BitcoinScript ScriptPubKey { get; }

    /// <summary>
    /// Creates a new <see cref="Coin"/> from an outpoint, amount, and script.
    /// </summary>
    /// <param name="outPoint">The outpoint identifying this UTXO.</param>
    /// <param name="amount">The value in satoshis.</param>
    /// <param name="scriptPubKey">The locking script (scriptPubKey) of the output.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="scriptPubKey"/> is <c>null</c>.</exception>
    public Coin(OutPoint outPoint, long amount, BitcoinScript scriptPubKey)
    {
        ArgumentNullException.ThrowIfNull(scriptPubKey);
        OutPoint = outPoint;
        Amount = amount;
        ScriptPubKey = scriptPubKey;
    }

    /// <summary>
    /// Creates a new <see cref="Coin"/> from a transaction ID, output index, and transaction output.
    /// </summary>
    /// <param name="txId">The transaction ID (hash) of the transaction containing this output.</param>
    /// <param name="outputIndex">The zero-based index of the output within the transaction.</param>
    /// <param name="output">The transaction output to wrap as a coin.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="output"/> is <c>null</c>.</exception>
    public Coin(UInt256 txId, uint outputIndex, TxOutput output)
    {
        ArgumentNullException.ThrowIfNull(output);
        OutPoint = new OutPoint(txId, outputIndex);
        Amount = output.Value;
        ScriptPubKey = output.ScriptPubKey;
    }

    /// <summary>
    /// Determines the script type of this coin for signing purposes.
    /// </summary>
    /// <returns>The <see cref="ScriptType"/> of this coin's locking script.</returns>
    public ScriptType GetScriptType()
    {
        if (ScriptPubKey.IsP2Pkh) return ScriptType.P2Pkh;
        if (ScriptPubKey.IsP2Sh) return ScriptType.P2Sh;
        if (ScriptPubKey.IsP2Wpkh) return ScriptType.P2Wpkh;
        if (ScriptPubKey.IsP2Wsh) return ScriptType.P2Wsh;
        if (ScriptPubKey.IsP2Tr) return ScriptType.P2Tr;
        return ScriptType.Unknown;
    }
}

