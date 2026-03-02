using BtcSharp.Cryptography;
using BtcSharp.Keys;
using BitcoinScript = global::BtcSharp.Script.Script;

namespace BtcSharp.Transactions;

/// <summary>
/// A fluent builder for constructing and signing Bitcoin transactions.
/// Supports P2PKH, P2WPKH, and P2TR input types with automatic key matching.
/// </summary>
public sealed class TransactionBuilder
{
    /// <summary>
    /// The dust threshold in satoshis. Change outputs below this value are not created.
    /// </summary>
    public const long DustThreshold = 546;

    private int _version = 2;
    private uint _lockTime;
    private readonly List<CoinEntry> _coins = new();
    private readonly List<TxOutput> _outputs = new();
    private readonly List<PrivateKey> _keys = new();
    private BitcoinScript? _changeScript;
    private long _feeRate;

    /// <summary>
    /// Creates a new <see cref="TransactionBuilder"/> with default settings (version 2, locktime 0).
    /// </summary>
    public TransactionBuilder()
    {
    }

    /// <summary>
    /// Sets the transaction version. Default is 2.
    /// </summary>
    /// <param name="version">The transaction version number.</param>
    /// <returns>This builder instance for chaining.</returns>
    public TransactionBuilder SetVersion(int version)
    {
        _version = version;
        return this;
    }

    /// <summary>
    /// Sets the locktime. Default is 0.
    /// </summary>
    /// <param name="lockTime">The locktime value.</param>
    /// <returns>This builder instance for chaining.</returns>
    public TransactionBuilder SetLockTime(uint lockTime)
    {
        _lockTime = lockTime;
        return this;
    }

    /// <summary>
    /// Adds an input to spend the given coin.
    /// </summary>
    /// <param name="coin">The coin (UTXO) to spend.</param>
    /// <param name="sequence">The sequence number for this input.</param>
    /// <returns>This builder instance for chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="coin"/> is <c>null</c>.</exception>
    public TransactionBuilder AddInput(Coin coin, uint sequence = TxInput.DefaultSequence)
    {
        ArgumentNullException.ThrowIfNull(coin);
        _coins.Add(new CoinEntry(coin, sequence));
        return this;
    }

    /// <summary>
    /// Adds an output sending value to the given script.
    /// </summary>
    /// <param name="value">The value in satoshis to send.</param>
    /// <param name="scriptPubKey">The locking script for the output.</param>
    /// <returns>This builder instance for chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="scriptPubKey"/> is <c>null</c>.</exception>
    public TransactionBuilder AddOutput(long value, BitcoinScript scriptPubKey)
    {
        ArgumentNullException.ThrowIfNull(scriptPubKey);
        _outputs.Add(new TxOutput(value, scriptPubKey));
        return this;
    }

    /// <summary>
    /// Sets the fee rate in satoshis per virtual byte.
    /// The builder will calculate the required fee and adjust the change output.
    /// </summary>
    /// <param name="satoshisPerVByte">The fee rate in satoshis per virtual byte.</param>
    /// <returns>This builder instance for chaining.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="satoshisPerVByte"/> is negative.</exception>
    public TransactionBuilder SetFeeRate(long satoshisPerVByte)
    {
        if (satoshisPerVByte < 0)
            throw new ArgumentOutOfRangeException(nameof(satoshisPerVByte), "Fee rate must be non-negative.");
        _feeRate = satoshisPerVByte;
        return this;
    }

    /// <summary>
    /// Sets the change script (where excess funds go).
    /// </summary>
    /// <param name="changeScript">The script for the change output.</param>
    /// <returns>This builder instance for chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="changeScript"/> is <c>null</c>.</exception>
    public TransactionBuilder SetChangeScript(BitcoinScript changeScript)
    {
        ArgumentNullException.ThrowIfNull(changeScript);
        _changeScript = changeScript;
        return this;
    }

    /// <summary>
    /// Adds a signing key. The builder will match keys to inputs by public key hash.
    /// </summary>
    /// <param name="key">The private key to use for signing.</param>
    /// <returns>This builder instance for chaining.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <c>null</c>.</exception>
    public TransactionBuilder AddKey(PrivateKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        _keys.Add(key);
        return this;
    }

    /// <summary>
    /// Builds an unsigned transaction (without signing).
    /// Calculates change if a change script and fee rate are set.
    /// </summary>
    /// <returns>The unsigned <see cref="Transaction"/>.</returns>
    /// <exception cref="InvalidOperationException">Thrown when there are no inputs, no outputs,
    /// or insufficient funds to cover outputs and fees.</exception>
    public Transaction BuildUnsigned()
    {
        if (_coins.Count == 0)
            throw new InvalidOperationException("At least one input is required.");
        if (_outputs.Count == 0)
            throw new InvalidOperationException("At least one output is required.");

        long totalInput = 0;
        for (int i = 0; i < _coins.Count; i++)
            totalInput += _coins[i].Coin.Amount;

        long totalOutput = 0;
        for (int i = 0; i < _outputs.Count; i++)
            totalOutput += _outputs[i].Value;

        // Build the list of outputs, possibly with a change output.
        var outputs = new List<TxOutput>(_outputs);

        if (_changeScript != null && _feeRate > 0)
        {
            // Estimate the virtual size of the transaction.
            int estimatedVSize = EstimateVirtualSize(_coins.Count, outputs.Count + 1);
            long fee = estimatedVSize * _feeRate;
            long change = totalInput - totalOutput - fee;

            if (change < 0)
                throw new InvalidOperationException(
                    $"Insufficient funds. Total input: {totalInput} sats, total output: {totalOutput} sats, estimated fee: {fee} sats.");

            if (change > DustThreshold)
            {
                outputs.Add(new TxOutput(change, _changeScript));
            }
            // If change <= dust threshold, it goes to miners as additional fee.
        }
        else
        {
            // Without fee rate / change script, just check inputs cover outputs.
            if (totalInput < totalOutput)
                throw new InvalidOperationException(
                    $"Insufficient funds. Total input: {totalInput} sats, total output: {totalOutput} sats.");
        }

        // Create the inputs.
        var inputs = new TxInput[_coins.Count];
        for (int i = 0; i < _coins.Count; i++)
        {
            inputs[i] = new TxInput(
                _coins[i].Coin.OutPoint,
                BitcoinScript.Empty,
                _coins[i].Sequence);
        }

        return new Transaction(_version, inputs, outputs.ToArray(), _lockTime);
    }

    /// <summary>
    /// Builds and signs the transaction.
    /// Matches signing keys to inputs by public key hash, signs each input
    /// with the appropriate algorithm based on script type, and returns the
    /// fully signed transaction.
    /// </summary>
    /// <returns>The signed <see cref="Transaction"/>.</returns>
    /// <exception cref="InvalidOperationException">Thrown when there are insufficient funds,
    /// missing keys, unsupported script types, or signing failures.</exception>
    public Transaction BuildAndSign()
    {
        var unsignedTx = BuildUnsigned();

        // Prepare the coin array for Taproot signing (needs all coins).
        var allCoins = new Coin[_coins.Count];
        for (int i = 0; i < _coins.Count; i++)
            allCoins[i] = _coins[i].Coin;

        // Sign each input and collect the results.
        var signedInputs = new TxInput[_coins.Count];

        for (int i = 0; i < _coins.Count; i++)
        {
            var coin = _coins[i].Coin;
            var scriptType = coin.GetScriptType();
            var key = FindKeyForCoin(coin, scriptType);

            if (key == null)
                throw new InvalidOperationException(
                    $"No matching key found for input {i} (script type: {scriptType}).");

            switch (scriptType)
            {
                case ScriptType.P2Pkh:
                {
                    var scriptSig = TransactionSigner.SignP2Pkh(unsignedTx, i, coin, key);
                    signedInputs[i] = new TxInput(
                        unsignedTx.Inputs[i].PreviousOutput,
                        scriptSig,
                        unsignedTx.Inputs[i].Sequence);
                    break;
                }

                case ScriptType.P2Wpkh:
                {
                    var witness = TransactionSigner.SignP2Wpkh(unsignedTx, i, coin, key);
                    signedInputs[i] = new TxInput(
                        unsignedTx.Inputs[i].PreviousOutput,
                        BitcoinScript.Empty,
                        unsignedTx.Inputs[i].Sequence);
                    signedInputs[i].Witness = witness;
                    break;
                }

                case ScriptType.P2Tr:
                {
                    var witness = TransactionSigner.SignP2Tr(unsignedTx, i, allCoins, key);
                    signedInputs[i] = new TxInput(
                        unsignedTx.Inputs[i].PreviousOutput,
                        BitcoinScript.Empty,
                        unsignedTx.Inputs[i].Sequence);
                    signedInputs[i].Witness = witness;
                    break;
                }

                default:
                    throw new InvalidOperationException(
                        $"Unsupported script type for input {i}: {scriptType}.");
            }
        }

        return new Transaction(_version, signedInputs, unsignedTx.Outputs.ToArray(), _lockTime);
    }

    /// <summary>
    /// Finds the matching private key for a given coin based on its script type.
    /// </summary>
    private PrivateKey? FindKeyForCoin(Coin coin, ScriptType scriptType)
    {
        var scriptBytes = coin.ScriptPubKey.AsSpan();

        foreach (var key in _keys)
        {
            switch (scriptType)
            {
                case ScriptType.P2Pkh:
                {
                    // P2PKH script: OP_DUP OP_HASH160 <20-byte-hash> OP_EQUALVERIFY OP_CHECKSIG
                    // The pubkey hash is at bytes 3..23.
                    var scriptHash = scriptBytes.Slice(3, 20);
                    var pubKey = key.GetPublicKey();
                    Span<byte> pubKeyHashBytes = stackalloc byte[20];
                    pubKey.Hash.WriteTo(pubKeyHashBytes);
                    if (scriptHash.SequenceEqual(pubKeyHashBytes))
                        return key;
                    break;
                }

                case ScriptType.P2Wpkh:
                {
                    // P2WPKH script: OP_0 <20-byte-hash>
                    // The pubkey hash is at bytes 2..22.
                    var scriptHash = scriptBytes.Slice(2, 20);
                    var pubKey = key.GetPublicKey();
                    Span<byte> pubKeyHashBytes = stackalloc byte[20];
                    pubKey.Hash.WriteTo(pubKeyHashBytes);
                    if (scriptHash.SequenceEqual(pubKeyHashBytes))
                        return key;
                    break;
                }

                case ScriptType.P2Tr:
                {
                    // P2TR script: OP_1 <32-byte-xonly-pubkey>
                    // The x-only pubkey is at bytes 2..34.
                    var scriptXOnlyKey = scriptBytes.Slice(2, 32);
                    var xOnlyPubKey = key.ECKey.CreateXOnlyPublicKey();
                    Span<byte> xOnlyBytes = stackalloc byte[32];
                    xOnlyPubKey.WriteToSpan(xOnlyBytes);
                    if (scriptXOnlyKey.SequenceEqual(xOnlyBytes))
                        return key;
                    break;
                }
            }
        }

        return null;
    }

    /// <summary>
    /// Estimates the virtual size (vsize) of a transaction based on the number and types of inputs.
    /// Uses approximate weights for each script type.
    /// </summary>
    private int EstimateVirtualSize(int inputCount, int outputCount)
    {
        // Transaction overhead: version(4) + locktime(4) + input count(1) + output count(1) = 10 bytes base
        // With witness: +2 bytes (marker+flag) but witness bytes get 1/4 weight
        int baseWeight = 10 * 4; // 40 weight units for overhead

        bool hasWitness = false;

        for (int i = 0; i < inputCount; i++)
        {
            var scriptType = _coins[i].Coin.GetScriptType();
            switch (scriptType)
            {
                case ScriptType.P2Pkh:
                    // ~148 bytes per P2PKH input (non-witness)
                    baseWeight += 148 * 4;
                    break;

                case ScriptType.P2Wpkh:
                    // ~41 bytes base (outpoint + empty scriptSig + sequence) * 4 = 164
                    // ~107 bytes witness * 1 = 107
                    // Total weight ~271, vsize ~68
                    baseWeight += 41 * 4 + 107;
                    hasWitness = true;
                    break;

                case ScriptType.P2Tr:
                    // ~41 bytes base * 4 = 164
                    // ~66 bytes witness (1 + 1 + 64) * 1 = 66
                    // Total weight ~230, vsize ~58
                    baseWeight += 41 * 4 + 66;
                    hasWitness = true;
                    break;

                default:
                    // Conservative estimate for unknown types.
                    baseWeight += 148 * 4;
                    break;
            }
        }

        // Each output: ~34 bytes * 4 weight units.
        baseWeight += outputCount * 34 * 4;

        // Witness flag overhead: 2 bytes in base serialization.
        if (hasWitness)
            baseWeight += 2;

        // vsize = ceil(weight / 4)
        return (baseWeight + 3) / 4;
    }

    /// <summary>
    /// Internal record for tracking coins and their sequence numbers.
    /// </summary>
    private sealed record CoinEntry(Coin Coin, uint Sequence);
}
