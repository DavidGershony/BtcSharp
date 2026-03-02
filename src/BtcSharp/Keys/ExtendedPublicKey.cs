using System.Buffers.Binary;
using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Network;
using BtcSharp.Secp256k1;

namespace BtcSharp.Keys;

/// <summary>
/// A BIP32 extended public key, supporting normal (non-hardened) child key derivation.
/// </summary>
public sealed class ExtendedPublicKey
{
    /// <summary>The underlying EC public key.</summary>
    public ECPublicKey PublicKey { get; }

    /// <summary>The 32-byte chain code.</summary>
    public byte[] ChainCode { get; }

    /// <summary>The depth in the derivation tree.</summary>
    public byte Depth { get; }

    /// <summary>The parent key fingerprint.</summary>
    public uint ParentFingerprint { get; }

    /// <summary>The child index that produced this key.</summary>
    public uint ChildIndex { get; }

    /// <summary>The network this key belongs to.</summary>
    public Network.Network Network { get; }

    /// <summary>
    /// Creates a new extended public key with the given parameters.
    /// </summary>
    internal ExtendedPublicKey(
        ECPublicKey publicKey,
        byte[] chainCode,
        byte depth,
        uint parentFingerprint,
        uint childIndex,
        Network.Network network)
    {
        PublicKey = publicKey;
        ChainCode = chainCode;
        Depth = depth;
        ParentFingerprint = parentFingerprint;
        ChildIndex = childIndex;
        Network = network;
    }

    /// <summary>
    /// Derive a child extended public key at the given index.
    /// Only normal (non-hardened) derivation is supported for public keys.
    /// </summary>
    /// <param name="index">The child index. Must be less than 0x80000000.</param>
    /// <returns>The child extended public key.</returns>
    /// <exception cref="InvalidOperationException">Thrown for hardened index or invalid derived key.</exception>
    public ExtendedPublicKey DeriveChild(uint index)
    {
        if (index >= KeyDerivationPath.HardenedOffset)
            throw new InvalidOperationException("Cannot derive hardened child key from an extended public key.");

        // data = serP(pubkey) || ser32(index)   (33 + 4 = 37 bytes)
        Span<byte> data = stackalloc byte[37];
        PublicKey.WriteCompressed(data.Slice(0, 33));
        BinaryPrimitives.WriteUInt32BigEndian(data.Slice(33, 4), index);

        Span<byte> hmac = stackalloc byte[64];
        BitcoinHash.HmacSha512(ChainCode, data, hmac);

        var il = hmac.Slice(0, 32);
        var ir = hmac.Slice(32, 32);

        // parse256(IL)
        var ilScalar = Scalar.Create(il, out int overflow);
        if (overflow != 0)
            throw new InvalidOperationException($"Child key derivation failed at index {index}: IL >= N.");

        // child_point = point(parse256(IL)) + parent_point
        // point(parse256(IL)) = G * ilScalar
        var ilPoint = Secp256k1Context.Instance.GeneratorMultiply(in ilScalar);

        // Add parent point
        var parentPoint = PublicKey.Point;
        var childJac = ilPoint.ToJacobian().AddVariable(in parentPoint, out _);
        var childPoint = childJac.ToAffine();

        if (childPoint.IsInfinity)
            throw new InvalidOperationException($"Child key derivation failed at index {index}: resulting point is at infinity.");

        var childPubKey = ECPublicKey.Create(in childPoint);
        var childChainCode = ir.ToArray();
        var fingerprint = GetFingerprint();

        return new ExtendedPublicKey(
            childPubKey,
            childChainCode,
            (byte)(Depth + 1),
            fingerprint,
            index,
            Network);
    }

    /// <summary>
    /// Derive along a path (must not contain hardened components).
    /// </summary>
    /// <param name="path">The derivation path. Must contain only non-hardened indices.</param>
    /// <returns>The extended public key at the end of the path.</returns>
    /// <exception cref="InvalidOperationException">Thrown if the path contains hardened components.</exception>
    public ExtendedPublicKey DerivePath(KeyDerivationPath path)
    {
        ArgumentNullException.ThrowIfNull(path);

        var current = this;
        foreach (var index in path.Indices)
        {
            current = current.DeriveChild(index);
        }
        return current;
    }

    /// <summary>
    /// Get the fingerprint (first 4 bytes of Hash160 of the compressed public key),
    /// read as a big-endian uint32.
    /// </summary>
    /// <returns>The 4-byte fingerprint as a uint32.</returns>
    public uint GetFingerprint()
    {
        Span<byte> pubKeyBytes = stackalloc byte[33];
        PublicKey.WriteCompressed(pubKeyBytes);

        Span<byte> hash = stackalloc byte[20];
        BitcoinHash.Hash160(pubKeyBytes, hash);

        return BinaryPrimitives.ReadUInt32BigEndian(hash.Slice(0, 4));
    }

    /// <summary>
    /// Serialize to Base58Check (xpub format).
    /// Format: [4-byte version][1-byte depth][4-byte parent fingerprint][4-byte child index][32-byte chain code][33-byte compressed public key]
    /// Total: 78 bytes before Base58Check encoding.
    /// </summary>
    /// <returns>The Base58Check-encoded xpub string.</returns>
    public string ToBase58()
    {
        Span<byte> payload = stackalloc byte[78];

        // Version bytes
        var prefix = Network.GetBase58Prefix(Base58Type.ExtPublicKey);
        prefix.CopyTo(payload);

        // Depth
        payload[4] = Depth;

        // Parent fingerprint (big-endian)
        BinaryPrimitives.WriteUInt32BigEndian(payload.Slice(5, 4), ParentFingerprint);

        // Child index (big-endian)
        BinaryPrimitives.WriteUInt32BigEndian(payload.Slice(9, 4), ChildIndex);

        // Chain code
        ChainCode.CopyTo(payload.Slice(13, 32));

        // Compressed public key (33 bytes)
        PublicKey.WriteCompressed(payload.Slice(45, 33));

        return Base58Check.Encode(payload);
    }

    /// <summary>
    /// Parse from Base58Check xpub/tpub string.
    /// </summary>
    /// <param name="base58">The Base58Check-encoded extended public key string.</param>
    /// <returns>The parsed extended public key.</returns>
    /// <exception cref="FormatException">Thrown when the string is not a valid extended public key.</exception>
    public static ExtendedPublicKey Parse(string base58)
    {
        if (!TryParse(base58, out var result) || result == null)
            throw new FormatException("Invalid extended public key.");
        return result;
    }

    /// <summary>
    /// Parse from Base58Check xpub/tpub string, using a specific network instead of auto-detecting.
    /// This is useful when multiple registered networks share the same version bytes (e.g. testnet, regtest, signet).
    /// </summary>
    /// <param name="base58">The Base58Check-encoded extended public key string.</param>
    /// <param name="network">The network to associate with the parsed key.</param>
    /// <returns>The parsed extended public key.</returns>
    /// <exception cref="FormatException">Thrown when the string is not a valid extended public key.</exception>
    public static ExtendedPublicKey Parse(string base58, Network.Network network)
    {
        if (!TryParse(base58, network, out var result) || result == null)
            throw new FormatException("Invalid extended public key.");
        return result;
    }

    /// <summary>
    /// Try to parse from Base58Check xpub/tpub string.
    /// </summary>
    /// <param name="base58">The Base58Check-encoded extended public key string.</param>
    /// <param name="result">When this method returns true, contains the parsed key; otherwise null.</param>
    /// <returns>True if parsing succeeded; otherwise false.</returns>
    public static bool TryParse(string base58, out ExtendedPublicKey? result)
    {
        result = null;

        if (!Base58Check.TryDecode(base58, out var decoded) || decoded == null)
            return false;

        if (decoded.Length != 78)
            return false;

        // Find network by version bytes
        var network = NetworkRegistration.FindByBase58Prefix(decoded, Base58Type.ExtPublicKey);
        if (network == null)
            return false;

        return TryParseCore(decoded, network, out result);
    }

    /// <summary>
    /// Try to parse from Base58Check xpub/tpub string, using a specific network.
    /// </summary>
    /// <param name="base58">The Base58Check-encoded extended public key string.</param>
    /// <param name="network">The network to associate with the parsed key.</param>
    /// <param name="result">When this method returns true, contains the parsed key; otherwise null.</param>
    /// <returns>True if parsing succeeded; otherwise false.</returns>
    public static bool TryParse(string base58, Network.Network network, out ExtendedPublicKey? result)
    {
        result = null;

        if (!Base58Check.TryDecode(base58, out var decoded) || decoded == null)
            return false;

        if (decoded.Length != 78)
            return false;

        return TryParseCore(decoded, network, out result);
    }

    private static bool TryParseCore(byte[] decoded, Network.Network network, out ExtendedPublicKey? result)
    {
        result = null;

        // Verify version bytes match
        if (!network.TryGetBase58Prefix(Base58Type.ExtPublicKey, out var prefix) || prefix == null)
            return false;

        if (!decoded.AsSpan(0, prefix.Length).SequenceEqual(prefix))
            return false;

        byte depth = decoded[4];
        uint parentFingerprint = BinaryPrimitives.ReadUInt32BigEndian(decoded.AsSpan(5, 4));
        uint childIndex = BinaryPrimitives.ReadUInt32BigEndian(decoded.AsSpan(9, 4));

        var chainCode = decoded.AsSpan(13, 32).ToArray();

        // Parse compressed public key (33 bytes)
        var pubKeyData = decoded.AsSpan(45, 33);
        if (!ECPublicKey.TryParse(pubKeyData, out var ecPub) || ecPub == null)
            return false;

        result = new ExtendedPublicKey(ecPub, chainCode, depth, parentFingerprint, childIndex, network);
        return true;
    }

    /// <summary>
    /// Get a <see cref="Keys.PublicKey"/> (BtcSharp layer) for direct use.
    /// The returned key is compressed and associated with this key's network.
    /// </summary>
    /// <returns>A new <see cref="Keys.PublicKey"/> wrapping the same EC public key.</returns>
    public PublicKey GetPublicKey()
    {
        return new PublicKey(PublicKey, Network, compressed: true);
    }

    /// <summary>Returns the xpub Base58Check string representation.</summary>
    public override string ToString() => ToBase58();
}
