using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Network;

namespace BtcSharp.Addresses;

/// <summary>
/// Pay-to-Script-Hash address. Starts with '3' on mainnet.
/// </summary>
public sealed class P2ShAddress : BitcoinAddress
{
    private readonly UInt160 _hash;

    /// <summary>The 20-byte script hash (RIPEMD160(SHA256(script))).</summary>
    public UInt160 Hash => _hash;

    /// <inheritdoc/>
    public override AddressType Type => AddressType.P2Sh;

    /// <summary>Creates a P2SH address from a script hash and network.</summary>
    /// <param name="hash">The 20-byte script hash.</param>
    /// <param name="network">The network this address belongs to.</param>
    internal P2ShAddress(UInt160 hash, Network.Network network) : base(network)
    {
        _hash = hash;
    }

    /// <summary>Create a P2SH address from a 20-byte script hash and network.</summary>
    /// <param name="hash">The 20-byte script hash.</param>
    /// <param name="network">The network this address belongs to.</param>
    /// <returns>A new <see cref="P2ShAddress"/>.</returns>
    public static P2ShAddress FromHash(UInt160 hash, Network.Network network)
    {
        return new P2ShAddress(hash, network);
    }

    /// <inheritdoc/>
    protected override string ComputeAddressString()
    {
        var prefix = Network.GetBase58Prefix(Base58Type.ScriptHash);
        Span<byte> payload = stackalloc byte[prefix.Length + 20];
        prefix.CopyTo(payload);
        _hash.WriteTo(payload.Slice(prefix.Length));
        return Base58Check.Encode(payload);
    }
}
