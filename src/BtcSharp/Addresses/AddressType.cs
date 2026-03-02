namespace BtcSharp.Addresses;

/// <summary>
/// The type of a Bitcoin address.
/// </summary>
public enum AddressType
{
    /// <summary>Pay-to-Public-Key-Hash (legacy, starts with 1 on mainnet).</summary>
    P2Pkh,

    /// <summary>Pay-to-Script-Hash (starts with 3 on mainnet).</summary>
    P2Sh,

    /// <summary>Pay-to-Witness-Public-Key-Hash (SegWit v0, starts with bc1q on mainnet).</summary>
    P2Wpkh,

    /// <summary>Pay-to-Witness-Script-Hash (SegWit v0, starts with bc1q on mainnet, 32-byte program).</summary>
    P2Wsh,

    /// <summary>Pay-to-Taproot (SegWit v1, starts with bc1p on mainnet).</summary>
    P2Tr,
}
