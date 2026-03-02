namespace BtcSharp.Transactions;

/// <summary>
/// The script type of a coin, determining which sighash algorithm to use.
/// </summary>
public enum ScriptType
{
    /// <summary>Pay-to-Public-Key-Hash.</summary>
    P2Pkh,

    /// <summary>Pay-to-Script-Hash.</summary>
    P2Sh,

    /// <summary>Pay-to-Witness-Public-Key-Hash.</summary>
    P2Wpkh,

    /// <summary>Pay-to-Witness-Script-Hash.</summary>
    P2Wsh,

    /// <summary>Pay-to-Taproot.</summary>
    P2Tr,

    /// <summary>Unknown or unsupported script type.</summary>
    Unknown
}

