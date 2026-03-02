using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Network;

namespace BtcSharp.Addresses;

/// <summary>
/// Pay-to-Witness-Script-Hash address (SegWit v0). Starts with 'bc1q' on mainnet, 32-byte program.
/// </summary>
public sealed class P2WshAddress : BitcoinAddress
{
    private readonly UInt256 _hash;

    /// <summary>The 32-byte witness script hash (SHA256 of the witness script).</summary>
    public UInt256 Hash => _hash;

    /// <inheritdoc/>
    public override AddressType Type => AddressType.P2Wsh;

    /// <summary>Creates a P2WSH address from a witness script hash and network.</summary>
    /// <param name="hash">The 32-byte witness script hash.</param>
    /// <param name="network">The network this address belongs to.</param>
    internal P2WshAddress(UInt256 hash, Network.Network network) : base(network)
    {
        _hash = hash;
    }

    /// <summary>Create a P2WSH address from a 32-byte script hash and network.</summary>
    /// <param name="hash">The 32-byte witness script hash (SHA256 of the witness script).</param>
    /// <param name="network">The network this address belongs to.</param>
    /// <returns>A new <see cref="P2WshAddress"/>.</returns>
    public static P2WshAddress FromHash(UInt256 hash, Network.Network network)
    {
        return new P2WshAddress(hash, network);
    }

    /// <inheritdoc/>
    protected override string ComputeAddressString()
    {
        string hrp = Network.GetBech32Prefix(Bech32Type.WitnessAddress);
        Span<byte> program = stackalloc byte[32];
        _hash.WriteTo(program);
        return Bech32.EncodeSegWit(hrp, 0, program);
    }
}
