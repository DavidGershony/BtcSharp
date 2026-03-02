namespace BtcSharp.Network;

/// <summary>
/// Types of Base58Check-encoded Bitcoin data, each with its own version byte.
/// </summary>
public enum Base58Type
{
    /// <summary>Pay-to-public-key-hash address (e.g., 1...).</summary>
    PubKeyHash = 0,

    /// <summary>Pay-to-script-hash address (e.g., 3...).</summary>
    ScriptHash = 1,

    /// <summary>Private key in WIF format (e.g., 5... or K.../L...).</summary>
    SecretKey = 2,

    /// <summary>Extended public key (xpub).</summary>
    ExtPublicKey = 3,

    /// <summary>Extended private key (xprv).</summary>
    ExtSecretKey = 4,
}
