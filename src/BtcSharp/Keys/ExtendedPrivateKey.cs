using System.Buffers.Binary;
using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Network;
using BtcSharp.Secp256k1;

namespace BtcSharp.Keys;

/// <summary>
/// A BIP32 extended private key, supporting hierarchical deterministic key derivation.
/// Implements <see cref="IDisposable"/> to zeroize key material.
/// </summary>
public sealed class ExtendedPrivateKey : IDisposable
{
    private static readonly byte[] BitcoinSeedKey = "Bitcoin seed"u8.ToArray();

    private bool _disposed;

    /// <summary>The underlying EC private key.</summary>
    public ECPrivateKey PrivateKey { get; }

    /// <summary>The 32-byte chain code used for child key derivation.</summary>
    public byte[] ChainCode { get; }

    /// <summary>The depth in the derivation tree (0 for master).</summary>
    public byte Depth { get; }

    /// <summary>The parent key fingerprint (first 4 bytes of Hash160 of parent's public key).</summary>
    public uint ParentFingerprint { get; }

    /// <summary>The child index that produced this key.</summary>
    public uint ChildIndex { get; }

    /// <summary>The network this key belongs to.</summary>
    public Network.Network Network { get; }

    private ExtendedPrivateKey(
        ECPrivateKey privateKey,
        byte[] chainCode,
        byte depth,
        uint parentFingerprint,
        uint childIndex,
        Network.Network network)
    {
        PrivateKey = privateKey;
        ChainCode = chainCode;
        Depth = depth;
        ParentFingerprint = parentFingerprint;
        ChildIndex = childIndex;
        Network = network;
    }

    /// <summary>
    /// Create the master key from a seed (BIP32 master key generation).
    /// HMAC-SHA512 with key "Bitcoin seed" and data = seed.
    /// Left 32 bytes = private key, Right 32 bytes = chain code.
    /// </summary>
    /// <param name="seed">The seed bytes (typically 16-64 bytes from a mnemonic).</param>
    /// <param name="network">The network. Defaults to mainnet if null.</param>
    /// <returns>The master extended private key.</returns>
    /// <exception cref="InvalidOperationException">Thrown if the seed produces an invalid key.</exception>
    public static ExtendedPrivateKey FromSeed(ReadOnlySpan<byte> seed, Network.Network? network = null)
    {
        network ??= KnownNetworks.Main;

        Span<byte> hmac = stackalloc byte[64];
        BitcoinHash.HmacSha512(BitcoinSeedKey, seed, hmac);

        var il = hmac.Slice(0, 32);
        var ir = hmac.Slice(32, 32);

        if (!ECPrivateKey.TryCreate(il, out var ecKey) || ecKey == null)
            throw new InvalidOperationException("Seed produced an invalid master key (zero or >= N).");

        var chainCode = ir.ToArray();

        return new ExtendedPrivateKey(ecKey, chainCode, 0, 0, 0, network);
    }

    /// <summary>
    /// Derive a child extended private key at the given index.
    /// If index &gt;= 0x80000000, this is a hardened derivation.
    /// </summary>
    /// <param name="index">The child index. Use values &gt;= 0x80000000 for hardened derivation.</param>
    /// <returns>The child extended private key.</returns>
    /// <exception cref="InvalidOperationException">Thrown if the derived key is invalid.</exception>
    public ExtendedPrivateKey DeriveChild(uint index)
    {
        ThrowIfDisposed();

        Span<byte> data = stackalloc byte[37]; // 1 + 32 + 4 or 33 + 4

        if (index >= KeyDerivationPath.HardenedOffset)
        {
            // Hardened: 0x00 || ser256(key) || ser32(index)
            data[0] = 0x00;
            PrivateKey.WriteToSpan(data.Slice(1, 32));
        }
        else
        {
            // Normal: serP(point(key)) || ser32(index)
            var ecPub = PrivateKey.CreatePublicKey();
            ecPub.WriteCompressed(data.Slice(0, 33));
        }

        BinaryPrimitives.WriteUInt32BigEndian(data.Slice(33, 4), index);

        Span<byte> hmac = stackalloc byte[64];
        BitcoinHash.HmacSha512(ChainCode, data, hmac);

        var il = hmac.Slice(0, 32);
        var ir = hmac.Slice(32, 32);

        // parse256(IL) as a scalar
        var ilScalar = Scalar.Create(il, out int overflow);
        if (overflow != 0)
            throw new InvalidOperationException($"Child key derivation failed at index {index}: IL >= N.");

        // child_key = parse256(IL) + parent_key (mod N)
        var parentScalar = PrivateKey.ToScalar();
        var childScalar = ilScalar.Add(in parentScalar, out _);

        if (childScalar.IsZero)
            throw new InvalidOperationException($"Child key derivation failed at index {index}: resulting key is zero.");

        var childKey = ECPrivateKey.Create(in childScalar);
        var childChainCode = ir.ToArray();
        var fingerprint = GetFingerprint();

        return new ExtendedPrivateKey(
            childKey,
            childChainCode,
            (byte)(Depth + 1),
            fingerprint,
            index,
            Network);
    }

    /// <summary>
    /// Derive along a full derivation path.
    /// </summary>
    /// <param name="path">The derivation path to follow.</param>
    /// <returns>The extended private key at the end of the path.</returns>
    public ExtendedPrivateKey DerivePath(KeyDerivationPath path)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(path);

        var current = this;
        foreach (var index in path.Indices)
        {
            var child = current.DeriveChild(index);
            if (!ReferenceEquals(current, this))
                current.Dispose();
            current = child;
        }
        return current;
    }

    /// <summary>
    /// Derive the corresponding extended public key.
    /// </summary>
    /// <returns>The extended public key matching this extended private key.</returns>
    public ExtendedPublicKey GetExtendedPublicKey()
    {
        ThrowIfDisposed();
        var ecPub = PrivateKey.CreatePublicKey();
        return new ExtendedPublicKey(
            ecPub,
            (byte[])ChainCode.Clone(),
            Depth,
            ParentFingerprint,
            ChildIndex,
            Network);
    }

    /// <summary>
    /// Get the fingerprint (first 4 bytes of Hash160 of the compressed public key),
    /// read as a big-endian uint32.
    /// </summary>
    /// <returns>The 4-byte fingerprint as a uint32.</returns>
    public uint GetFingerprint()
    {
        ThrowIfDisposed();
        Span<byte> pubKeyBytes = stackalloc byte[33];
        var ecPub = PrivateKey.CreatePublicKey();
        ecPub.WriteCompressed(pubKeyBytes);

        Span<byte> hash = stackalloc byte[20];
        BitcoinHash.Hash160(pubKeyBytes, hash);

        return BinaryPrimitives.ReadUInt32BigEndian(hash.Slice(0, 4));
    }

    /// <summary>
    /// Serialize to Base58Check (xprv format).
    /// Format: [4-byte version][1-byte depth][4-byte parent fingerprint][4-byte child index][32-byte chain code][0x00][32-byte private key]
    /// Total: 78 bytes before Base58Check encoding.
    /// </summary>
    /// <returns>The Base58Check-encoded xprv string.</returns>
    public string ToBase58()
    {
        ThrowIfDisposed();

        Span<byte> payload = stackalloc byte[78];

        // Version bytes
        var prefix = Network.GetBase58Prefix(Base58Type.ExtSecretKey);
        prefix.CopyTo(payload);

        // Depth
        payload[4] = Depth;

        // Parent fingerprint (big-endian)
        BinaryPrimitives.WriteUInt32BigEndian(payload.Slice(5, 4), ParentFingerprint);

        // Child index (big-endian)
        BinaryPrimitives.WriteUInt32BigEndian(payload.Slice(9, 4), ChildIndex);

        // Chain code
        ChainCode.CopyTo(payload.Slice(13, 32));

        // Key data: 0x00 || 32-byte private key
        payload[45] = 0x00;
        PrivateKey.WriteToSpan(payload.Slice(46, 32));

        var result = Base58Check.Encode(payload);
        payload.Clear();
        return result;
    }

    /// <summary>
    /// Parse from Base58Check xprv/tprv string.
    /// </summary>
    /// <param name="base58">The Base58Check-encoded extended private key string.</param>
    /// <returns>The parsed extended private key.</returns>
    /// <exception cref="FormatException">Thrown when the string is not a valid extended private key.</exception>
    public static ExtendedPrivateKey Parse(string base58)
    {
        if (!TryParse(base58, out var result) || result == null)
            throw new FormatException("Invalid extended private key.");
        return result;
    }

    /// <summary>
    /// Parse from Base58Check xprv/tprv string, using a specific network instead of auto-detecting.
    /// This is useful when multiple registered networks share the same version bytes (e.g. testnet, regtest, signet).
    /// </summary>
    /// <param name="base58">The Base58Check-encoded extended private key string.</param>
    /// <param name="network">The network to associate with the parsed key.</param>
    /// <returns>The parsed extended private key.</returns>
    /// <exception cref="FormatException">Thrown when the string is not a valid extended private key.</exception>
    public static ExtendedPrivateKey Parse(string base58, Network.Network network)
    {
        if (!TryParse(base58, network, out var result) || result == null)
            throw new FormatException("Invalid extended private key.");
        return result;
    }

    /// <summary>
    /// Try to parse from Base58Check xprv/tprv string.
    /// </summary>
    /// <param name="base58">The Base58Check-encoded extended private key string.</param>
    /// <param name="result">When this method returns true, contains the parsed key; otherwise null.</param>
    /// <returns>True if parsing succeeded; otherwise false.</returns>
    public static bool TryParse(string base58, out ExtendedPrivateKey? result)
    {
        result = null;

        if (!Base58Check.TryDecode(base58, out var decoded) || decoded == null)
            return false;

        if (decoded.Length != 78)
            return false;

        // Find network by version bytes
        var network = NetworkRegistration.FindByBase58Prefix(decoded, Base58Type.ExtSecretKey);
        if (network == null)
            return false;

        return TryParseCore(decoded, network, out result);
    }

    /// <summary>
    /// Try to parse from Base58Check xprv/tprv string, using a specific network.
    /// </summary>
    /// <param name="base58">The Base58Check-encoded extended private key string.</param>
    /// <param name="network">The network to associate with the parsed key.</param>
    /// <param name="result">When this method returns true, contains the parsed key; otherwise null.</param>
    /// <returns>True if parsing succeeded; otherwise false.</returns>
    public static bool TryParse(string base58, Network.Network network, out ExtendedPrivateKey? result)
    {
        result = null;

        if (!Base58Check.TryDecode(base58, out var decoded) || decoded == null)
            return false;

        if (decoded.Length != 78)
            return false;

        return TryParseCore(decoded, network, out result);
    }

    private static bool TryParseCore(byte[] decoded, Network.Network network, out ExtendedPrivateKey? result)
    {
        result = null;

        // Verify version bytes match
        if (!network.TryGetBase58Prefix(Base58Type.ExtSecretKey, out var prefix) || prefix == null)
            return false;

        if (!decoded.AsSpan(0, prefix.Length).SequenceEqual(prefix))
            return false;

        byte depth = decoded[4];
        uint parentFingerprint = BinaryPrimitives.ReadUInt32BigEndian(decoded.AsSpan(5, 4));
        uint childIndex = BinaryPrimitives.ReadUInt32BigEndian(decoded.AsSpan(9, 4));

        var chainCode = decoded.AsSpan(13, 32).ToArray();

        // Key data: must start with 0x00
        if (decoded[45] != 0x00)
            return false;

        var keyData = decoded.AsSpan(46, 32);
        if (!ECPrivateKey.TryCreate(keyData, out var ecKey) || ecKey == null)
            return false;

        result = new ExtendedPrivateKey(ecKey, chainCode, depth, parentFingerprint, childIndex, network);
        return true;
    }

    /// <summary>
    /// Get a <see cref="Keys.PrivateKey"/> (BtcSharp layer) for direct use.
    /// The returned key is compressed and associated with this key's network.
    /// </summary>
    /// <returns>A new <see cref="Keys.PrivateKey"/> wrapping the same EC key material.</returns>
    public PrivateKey GetPrivateKey()
    {
        ThrowIfDisposed();
        var keyBytes = PrivateKey.ToBytes();
        try
        {
            if (!Keys.PrivateKey.TryCreate(keyBytes, Network, true, out var privKey) || privKey == null)
                throw new InvalidOperationException("Failed to create PrivateKey from extended key data.");
            return privKey;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    /// <summary>
    /// Releases resources and zeroizes key material.
    /// </summary>
    public void Dispose()
    {
        if (!_disposed)
        {
            PrivateKey.Dispose();
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(ChainCode);
            _disposed = true;
        }
    }

    /// <summary>Returns the xprv Base58Check string representation.</summary>
    public override string ToString() => ToBase58();

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}
