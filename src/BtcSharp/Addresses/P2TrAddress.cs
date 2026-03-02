using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Keys;
using BtcSharp.Network;
using BtcSharp.Secp256k1;

namespace BtcSharp.Addresses;

/// <summary>
/// Pay-to-Taproot address (SegWit v1). Starts with 'bc1p' on mainnet. Uses Bech32m encoding.
/// </summary>
public sealed class P2TrAddress : BitcoinAddress
{
    private readonly UInt256 _outputKey;

    /// <summary>The 32-byte x-only output public key.</summary>
    public UInt256 OutputKey => _outputKey;

    /// <inheritdoc/>
    public override AddressType Type => AddressType.P2Tr;

    /// <summary>Creates a P2TR address from an x-only output key and network.</summary>
    /// <param name="outputKey">The 32-byte x-only tweaked output key.</param>
    /// <param name="network">The network this address belongs to.</param>
    internal P2TrAddress(UInt256 outputKey, Network.Network network) : base(network)
    {
        _outputKey = outputKey;
    }

    /// <summary>
    /// Create a P2TR address from a public key using key-path spending (no script tree).
    /// Applies the BIP-341 tweak: the internal key is tweaked with an empty script tree
    /// root, producing the output key <c>Q = P + TaggedHash("TapTweak", P_x) * G</c>,
    /// where P is the internal key lifted to even y.
    /// </summary>
    /// <param name="publicKey">The public key to derive the Taproot address from.</param>
    /// <returns>A new <see cref="P2TrAddress"/> with the tweaked output key.</returns>
    /// <exception cref="InvalidOperationException">Thrown when the tweak produces an invalid scalar.</exception>
    public static P2TrAddress FromPublicKey(PublicKey publicKey)
    {
        // Get the x-only public key and parity info.
        var xonly = publicKey.ECKey.ToXOnlyPublicKey(out bool yWasOdd);
        var xBytes = xonly.ToBytes();

        // BIP-341: For key-path only (no script tree), the tweak is:
        // t = TaggedHash("TapTweak", internal_key_x)
        // where internal_key_x is the 32-byte x-coordinate of the internal key.
        Span<byte> tweakHash = stackalloc byte[32];
        BitcoinHash.TaggedHash("TapTweak", xBytes, tweakHash);

        // Parse the tweak as a scalar modulo the group order.
        var tweakScalar = Scalar.Create(tweakHash, out int overflow);
        if (overflow != 0 && tweakScalar.IsZero)
            throw new InvalidOperationException("Invalid tweak value: hash reduced to zero after overflow.");
        if (tweakScalar.IsZero)
            throw new InvalidOperationException("Invalid tweak value: tweak hash is zero.");

        // Compute the tweak point: t * G
        var tweakPoint = Secp256k1Context.Instance.GeneratorMultiply(in tweakScalar);

        // Lift the x-only internal key to a full point with even y.
        var internalPoint = xonly.ToGroupElement();

        // BIP-341: If the internal key has odd y, we negate it so that
        // the internal key always has even y before tweaking.
        // The x-only key already lifts to even y via ToGroupElement(),
        // so internalPoint always has even y. No negation needed.

        // Compute the output point: Q = P + t*G
        var outputPointJ = internalPoint.ToJacobian().AddVariable(tweakPoint, out _);
        var outputPoint = outputPointJ.ToAffine();

        // The output key is the x-coordinate of Q (even y convention for Taproot).
        var outputXOnly = ECXOnlyPublicKey.Create(in outputPoint, out _);
        var outputBytes = outputXOnly.ToBytes();

        return new P2TrAddress(new UInt256(outputBytes), publicKey.Network);
    }

    /// <summary>Create a P2TR address from a 32-byte x-only output key (already tweaked).</summary>
    /// <param name="outputKey">The 32-byte x-only tweaked output key.</param>
    /// <param name="network">The network this address belongs to.</param>
    /// <returns>A new <see cref="P2TrAddress"/>.</returns>
    public static P2TrAddress FromOutputKey(UInt256 outputKey, Network.Network network)
    {
        return new P2TrAddress(outputKey, network);
    }

    /// <inheritdoc/>
    protected override string ComputeAddressString()
    {
        string hrp = Network.GetBech32Prefix(Bech32Type.WitnessAddress);
        Span<byte> program = stackalloc byte[32];
        _outputKey.WriteTo(program);
        return Bech32m.EncodeSegWit(hrp, 1, program);
    }
}
