using BtcSharp.Addresses;
using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Network;
using BtcSharp.Secp256k1;

namespace BtcSharp.Keys;

/// <summary>
/// A Bitcoin public key with network association.
/// </summary>
public sealed class PublicKey
{
    private readonly ECPublicKey _ecKey;
    private readonly Network.Network _network;
    private readonly bool _compressed;
    private readonly Lazy<UInt160> _hash;

    /// <summary>Create a PublicKey wrapping an EC public key.</summary>
    internal PublicKey(ECPublicKey ecKey, Network.Network network, bool compressed)
    {
        _ecKey = ecKey;
        _network = network;
        _compressed = compressed;
        _hash = new Lazy<UInt160>(() =>
        {
            Span<byte> serialized = stackalloc byte[_compressed ? 33 : 65];
            if (_compressed)
                _ecKey.WriteCompressed(serialized);
            else
                _ecKey.WriteUncompressed(serialized);
            return BitcoinHash.Hash160(serialized);
        });
    }

    /// <summary>The network this key belongs to.</summary>
    public Network.Network Network => _network;

    /// <summary>Whether this is a compressed public key.</summary>
    public bool IsCompressed => _compressed;

    /// <summary>The underlying EC public key.</summary>
    public ECPublicKey ECKey => _ecKey;

    /// <summary>
    /// The Hash160 (RIPEMD160(SHA256(pubkey))) of the serialized public key.
    /// Cached after first computation.
    /// </summary>
    public UInt160 Hash => _hash.Value;

    /// <summary>Parse from hex-encoded compressed (66 chars) or uncompressed (130 chars) public key.</summary>
    public static PublicKey Parse(string hex, Network.Network? network = null)
    {
        if (!TryParse(hex, network, out var result) || result == null)
            throw new FormatException("Invalid public key hex.");
        return result;
    }

    /// <summary>Try to parse from hex string.</summary>
    public static bool TryParse(string hex, Network.Network? network, out PublicKey? publicKey)
    {
        publicKey = null;
        network ??= BtcSharp.Network.Network.Main;

        byte[] bytes;
        try { bytes = HexEncoding.Decode(hex); }
        catch { return false; }

        if (!ECPublicKey.TryParse(bytes, out var ecKey) || ecKey == null)
            return false;

        bool compressed = bytes.Length == 33;
        publicKey = new PublicKey(ecKey, network, compressed);
        return true;
    }

    /// <summary>Serialize as hex string.</summary>
    public string ToHex()
    {
        Span<byte> bytes = stackalloc byte[_compressed ? 33 : 65];
        if (_compressed)
            _ecKey.WriteCompressed(bytes);
        else
            _ecKey.WriteUncompressed(bytes);
        return HexEncoding.Encode(bytes);
    }

    /// <summary>Get the P2PKH address for this public key.</summary>
    public P2PkhAddress GetP2PkhAddress() => P2PkhAddress.FromPublicKey(this);

    /// <summary>Get the P2WPKH address for this public key (requires compressed key).</summary>
    public P2WpkhAddress GetP2WpkhAddress()
    {
        if (!_compressed)
            throw new InvalidOperationException("P2WPKH requires a compressed public key.");
        return P2WpkhAddress.FromPublicKey(this);
    }

    /// <summary>Get the P2TR (Taproot) address for this public key.</summary>
    public P2TrAddress GetP2TrAddress()
    {
        if (!_compressed)
            throw new InvalidOperationException("P2TR requires a compressed public key.");
        return P2TrAddress.FromPublicKey(this);
    }

    /// <summary>Returns the hex-encoded representation of this public key.</summary>
    public override string ToString() => ToHex();

    /// <summary>Determines whether this public key is equal to another object.</summary>
    public override bool Equals(object? obj) => obj is PublicKey other && _ecKey.Equals(other._ecKey);

    /// <summary>Returns a hash code for this public key.</summary>
    public override int GetHashCode() => _ecKey.GetHashCode();
}
