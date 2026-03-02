using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Keys;
using BtcSharp.Network;

namespace BtcSharp.Addresses;

/// <summary>
/// Pay-to-Witness-Public-Key-Hash address (SegWit v0). Starts with 'bc1q' on mainnet.
/// </summary>
public sealed class P2WpkhAddress : BitcoinAddress
{
    private readonly UInt160 _hash;

    /// <summary>The 20-byte witness public key hash (RIPEMD160(SHA256(compressed_pubkey))).</summary>
    public UInt160 Hash => _hash;

    /// <inheritdoc/>
    public override AddressType Type => AddressType.P2Wpkh;

    /// <summary>Creates a P2WPKH address from a witness public key hash and network.</summary>
    /// <param name="hash">The 20-byte witness public key hash.</param>
    /// <param name="network">The network this address belongs to.</param>
    internal P2WpkhAddress(UInt160 hash, Network.Network network) : base(network)
    {
        _hash = hash;
    }

    /// <summary>Create a P2WPKH address from a compressed public key.</summary>
    /// <param name="publicKey">The compressed public key to derive the address from.</param>
    /// <returns>A new <see cref="P2WpkhAddress"/>.</returns>
    /// <exception cref="ArgumentException">Thrown when the public key is not compressed.</exception>
    public static P2WpkhAddress FromPublicKey(PublicKey publicKey)
    {
        if (!publicKey.IsCompressed)
            throw new ArgumentException("P2WPKH requires a compressed public key.", nameof(publicKey));
        return new P2WpkhAddress(publicKey.Hash, publicKey.Network);
    }

    /// <summary>Create a P2WPKH address from a 20-byte hash and network.</summary>
    /// <param name="hash">The 20-byte witness public key hash.</param>
    /// <param name="network">The network this address belongs to.</param>
    /// <returns>A new <see cref="P2WpkhAddress"/>.</returns>
    public static P2WpkhAddress FromHash(UInt160 hash, Network.Network network)
    {
        return new P2WpkhAddress(hash, network);
    }

    /// <inheritdoc/>
    protected override string ComputeAddressString()
    {
        string hrp = Network.GetBech32Prefix(Bech32Type.WitnessAddress);
        Span<byte> program = stackalloc byte[20];
        _hash.WriteTo(program);
        return Bech32.EncodeSegWit(hrp, 0, program);
    }
}
