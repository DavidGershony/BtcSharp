namespace BtcSharp.Network;

/// <summary>
/// Types of Bech32/Bech32m-encoded Bitcoin data.
/// </summary>
public enum Bech32Type
{
    /// <summary>SegWit witness address (bc1q... / bc1p...).</summary>
    WitnessAddress = 0,
}
