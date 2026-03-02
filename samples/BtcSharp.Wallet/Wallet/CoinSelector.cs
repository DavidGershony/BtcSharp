namespace BtcSharp.Wallet.Wallet;

/// <summary>
/// Simple largest-first UTXO coin selection.
/// </summary>
public static class CoinSelector
{
    /// <summary>
    /// Result of coin selection.
    /// </summary>
    public record SelectionResult(
        List<SelectedCoin> SelectedCoins,
        long TotalInput,
        long TargetAmount,
        long Fee,
        long Change);

    /// <summary>
    /// A selected coin with its address for key lookup.
    /// </summary>
    public record SelectedCoin(string Txid, int Vout, long Value, string Address);

    /// <summary>
    /// Select coins to fund a transaction.
    /// Uses largest-first strategy for simplicity.
    /// </summary>
    /// <param name="availableCoins">All available UTXOs with their addresses.</param>
    /// <param name="targetAmount">Amount to send in satoshis.</param>
    /// <param name="feeRateSatPerVb">Fee rate in sat/vB.</param>
    /// <param name="hasChange">Output: whether a change output is needed.</param>
    /// <returns>The selection result, or null if insufficient funds.</returns>
    public static SelectionResult? Select(
        List<SelectedCoin> availableCoins,
        long targetAmount,
        int feeRateSatPerVb,
        out bool hasChange)
    {
        hasChange = false;

        // Sort by value descending (largest first)
        var sorted = availableCoins.OrderByDescending(c => c.Value).ToList();

        // Estimate tx size for P2WPKH:
        // - header: 10.5 vbytes (10 base + 0.5 witness overhead)
        // - per input: ~68 vbytes (41 base + 27 witness)
        // - per output: ~31 vbytes
        // Start with 1 output (destination), may add change output later
        const int overheadVb = 11;
        const int inputVb = 68;
        const int outputVb = 31;

        // Dust threshold (546 satoshis for P2WPKH)
        const long dustThreshold = 546;

        var selected = new List<SelectedCoin>();
        long totalInput = 0;

        foreach (var coin in sorted)
        {
            selected.Add(coin);
            totalInput += coin.Value;

            // Estimate fee with current selection
            int estimatedVsize = overheadVb + selected.Count * inputVb + outputVb; // 1 output
            long feeNoChange = (long)estimatedVsize * feeRateSatPerVb;

            if (totalInput >= targetAmount + feeNoChange)
            {
                // Check if we need change
                int vsizeWithChange = overheadVb + selected.Count * inputVb + 2 * outputVb; // 2 outputs
                long feeWithChange = (long)vsizeWithChange * feeRateSatPerVb;
                long changeAmount = totalInput - targetAmount - feeWithChange;

                if (changeAmount > dustThreshold)
                {
                    hasChange = true;
                    return new SelectionResult(selected, totalInput, targetAmount, feeWithChange, changeAmount);
                }
                else
                {
                    // No change - donate to fee
                    long actualFee = totalInput - targetAmount;
                    return new SelectionResult(selected, totalInput, targetAmount, actualFee, 0);
                }
            }
        }

        return null; // Insufficient funds
    }
}
