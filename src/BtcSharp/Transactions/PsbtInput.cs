using BtcSharp.Keys;
using BitcoinScript = global::BtcSharp.Script.Script;

namespace BtcSharp.Transactions;

/// <summary>
/// Represents the per-input data in a Partially Signed Bitcoin Transaction (BIP174).
/// Each <see cref="PsbtInput"/> corresponds to one input in the unsigned transaction
/// and holds all the information needed to sign and finalize that input.
/// </summary>
public sealed class PsbtInput
{
    /// <summary>
    /// Creates a new empty <see cref="PsbtInput"/>.
    /// </summary>
    public PsbtInput()
    {
        PartialSigs = new Dictionary<byte[], byte[]>(ByteArrayComparer.Instance);
        Bip32Derivations = new Dictionary<byte[], (uint Fingerprint, KeyDerivationPath Path)>(ByteArrayComparer.Instance);
        Unknown = new Dictionary<byte[], byte[]>(ByteArrayComparer.Instance);
    }

    /// <summary>
    /// The full previous transaction (non-witness UTXO) for legacy inputs.
    /// BIP174 key type 0x00.
    /// </summary>
    public Transaction? NonWitnessUtxo { get; set; }

    /// <summary>
    /// The previous transaction output being spent (witness UTXO) for SegWit inputs.
    /// BIP174 key type 0x01.
    /// </summary>
    public TxOutput? WitnessUtxo { get; set; }

    /// <summary>
    /// Partial signatures keyed by compressed public key bytes.
    /// BIP174 key type 0x02. The key includes the 33-byte compressed pubkey;
    /// the value is the DER-encoded signature with sighash type byte appended.
    /// </summary>
    public Dictionary<byte[], byte[]> PartialSigs { get; }

    /// <summary>
    /// The sighash type to use when signing this input.
    /// BIP174 key type 0x03.
    /// </summary>
    public SigHashType? SigHashType { get; set; }

    /// <summary>
    /// The redeem script for P2SH inputs.
    /// BIP174 key type 0x04.
    /// </summary>
    public BitcoinScript? RedeemScript { get; set; }

    /// <summary>
    /// The witness script for P2WSH inputs.
    /// BIP174 key type 0x05.
    /// </summary>
    public BitcoinScript? WitnessScript { get; set; }

    /// <summary>
    /// BIP32 derivation paths keyed by compressed public key bytes.
    /// BIP174 key type 0x06. The value contains the master key fingerprint
    /// and the derivation path.
    /// </summary>
    public Dictionary<byte[], (uint Fingerprint, KeyDerivationPath Path)> Bip32Derivations { get; }

    /// <summary>
    /// The finalized scriptSig for this input.
    /// BIP174 key type 0x07. Set during finalization.
    /// </summary>
    public BitcoinScript? FinalScriptSig { get; set; }

    /// <summary>
    /// The finalized witness data for this input.
    /// BIP174 key type 0x08. Set during finalization.
    /// </summary>
    public WitnessData? FinalScriptWitness { get; set; }

    /// <summary>
    /// The Taproot key path signature (64 or 65 bytes).
    /// BIP174 key type 0x13.
    /// </summary>
    public byte[]? TapKeySig { get; set; }

    /// <summary>
    /// The Taproot internal key (32-byte x-only public key).
    /// BIP174 key type 0x17.
    /// </summary>
    public byte[]? TapInternalKey { get; set; }

    /// <summary>
    /// The Taproot merkle root (32 bytes).
    /// BIP174 key type 0x18.
    /// </summary>
    public byte[]? TapMerkleRoot { get; set; }

    /// <summary>
    /// Unknown key-value pairs for forward compatibility.
    /// Keys and values that are not recognized by this implementation are preserved here.
    /// </summary>
    public Dictionary<byte[], byte[]> Unknown { get; }
}
