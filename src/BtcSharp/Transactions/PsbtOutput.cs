using BtcSharp.Keys;
using BitcoinScript = global::BtcSharp.Script.Script;

namespace BtcSharp.Transactions;

/// <summary>
/// Represents the per-output data in a Partially Signed Bitcoin Transaction (BIP174).
/// Each <see cref="PsbtOutput"/> corresponds to one output in the unsigned transaction
/// and holds optional metadata such as redeem scripts and BIP32 derivation information.
/// </summary>
public sealed class PsbtOutput
{
    /// <summary>
    /// Creates a new empty <see cref="PsbtOutput"/>.
    /// </summary>
    public PsbtOutput()
    {
        Bip32Derivations = new Dictionary<byte[], (uint Fingerprint, KeyDerivationPath Path)>(ByteArrayComparer.Instance);
        Unknown = new Dictionary<byte[], byte[]>(ByteArrayComparer.Instance);
    }

    /// <summary>
    /// The redeem script for P2SH outputs.
    /// BIP174 key type 0x00.
    /// </summary>
    public BitcoinScript? RedeemScript { get; set; }

    /// <summary>
    /// The witness script for P2WSH outputs.
    /// BIP174 key type 0x01.
    /// </summary>
    public BitcoinScript? WitnessScript { get; set; }

    /// <summary>
    /// BIP32 derivation paths keyed by compressed public key bytes.
    /// BIP174 key type 0x02. The value contains the master key fingerprint
    /// and the derivation path.
    /// </summary>
    public Dictionary<byte[], (uint Fingerprint, KeyDerivationPath Path)> Bip32Derivations { get; }

    /// <summary>
    /// The Taproot internal key (32-byte x-only public key).
    /// BIP174 key type 0x05.
    /// </summary>
    public byte[]? TapInternalKey { get; set; }

    /// <summary>
    /// Unknown key-value pairs for forward compatibility.
    /// Keys and values that are not recognized by this implementation are preserved here.
    /// </summary>
    public Dictionary<byte[], byte[]> Unknown { get; }
}
