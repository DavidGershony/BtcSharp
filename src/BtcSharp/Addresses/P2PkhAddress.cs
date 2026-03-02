using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Keys;
using BtcSharp.Network;

namespace BtcSharp.Addresses;

/// <summary>
/// Pay-to-Public-Key-Hash address (legacy). Starts with '1' on mainnet.
/// </summary>
public sealed class P2PkhAddress : BitcoinAddress
{
    private readonly UInt160 _hash;

    /// <summary>The 20-byte public key hash (RIPEMD160(SHA256(pubkey))).</summary>
    public UInt160 Hash => _hash;

    /// <inheritdoc/>
    public override AddressType Type => AddressType.P2Pkh;

    /// <summary>Creates a P2PKH address from a public key hash and network.</summary>
    /// <param name="hash">The 20-byte public key hash.</param>
    /// <param name="network">The network this address belongs to.</param>
    internal P2PkhAddress(UInt160 hash, Network.Network network) : base(network)
    {
        _hash = hash;
    }

    /// <summary>Create a P2PKH address from a public key.</summary>
    /// <param name="publicKey">The public key to derive the address from.</param>
    /// <returns>A new <see cref="P2PkhAddress"/> for the given public key.</returns>
    public static P2PkhAddress FromPublicKey(PublicKey publicKey)
    {
        return new P2PkhAddress(publicKey.Hash, publicKey.Network);
    }

    /// <summary>Create a P2PKH address from a 20-byte hash and network.</summary>
    /// <param name="hash">The 20-byte public key hash.</param>
    /// <param name="network">The network this address belongs to.</param>
    /// <returns>A new <see cref="P2PkhAddress"/>.</returns>
    public static P2PkhAddress FromHash(UInt160 hash, Network.Network network)
    {
        return new P2PkhAddress(hash, network);
    }

    /// <inheritdoc/>
    protected override string ComputeAddressString()
    {
        var prefix = Network.GetBase58Prefix(Base58Type.PubKeyHash);
        Span<byte> payload = stackalloc byte[prefix.Length + 20];
        prefix.CopyTo(payload);
        _hash.WriteTo(payload.Slice(prefix.Length));
        return Base58Check.Encode(payload);
    }
}
