using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Network;
using BtcSharp.Secp256k1;

namespace BtcSharp.Keys;

/// <summary>
/// A Bitcoin private key with network association and WIF (Wallet Import Format) encoding.
/// Implements IDisposable to zeroize key material.
/// </summary>
public sealed class PrivateKey : IDisposable
{
    private readonly ECPrivateKey _ecKey;
    private readonly Network.Network _network;
    private readonly bool _compressed;
    private bool _disposed;

    private PrivateKey(ECPrivateKey ecKey, Network.Network network, bool compressed)
    {
        _ecKey = ecKey;
        _network = network;
        _compressed = compressed;
    }

    /// <summary>The network this key belongs to.</summary>
    public Network.Network Network => _network;

    /// <summary>Whether this key uses compressed public key format.</summary>
    public bool IsCompressed => _compressed;

    /// <summary>The underlying EC private key.</summary>
    public ECPrivateKey ECKey
    {
        get
        {
            ThrowIfDisposed();
            return _ecKey;
        }
    }

    /// <summary>Create a new random private key.</summary>
    public static PrivateKey Create(Network.Network? network = null, bool compressed = true)
    {
        network ??= BtcSharp.Network.Network.Main;
        Span<byte> key = stackalloc byte[32];

        // Generate random bytes until we get a valid key
        while (true)
        {
            System.Security.Cryptography.RandomNumberGenerator.Fill(key);
            if (ECPrivateKey.TryCreate(key, out var ecKey) && ecKey != null)
            {
                key.Clear();
                return new PrivateKey(ecKey, network, compressed);
            }
        }
    }

    /// <summary>Create from raw 32-byte private key.</summary>
    public static bool TryCreate(ReadOnlySpan<byte> key32, Network.Network network, bool compressed, out PrivateKey? privateKey)
    {
        privateKey = null;
        if (!ECPrivateKey.TryCreate(key32, out var ecKey) || ecKey == null)
            return false;

        privateKey = new PrivateKey(ecKey, network, compressed);
        return true;
    }

    /// <summary>
    /// Parse from WIF (Wallet Import Format) string.
    /// WIF is Base58Check encoded: [version][32-byte key][optional 0x01 compressed flag]
    /// </summary>
    public static PrivateKey Parse(string wif)
    {
        if (!TryParse(wif, out var result) || result == null)
            throw new FormatException("Invalid WIF private key.");
        return result;
    }

    /// <summary>Try to parse from WIF string.</summary>
    public static bool TryParse(string wif, out PrivateKey? privateKey)
    {
        return TryParse(wif, null, out privateKey);
    }

    /// <summary>Try to parse from WIF string with explicit network.</summary>
    public static bool TryParse(string wif, Network.Network? expectedNetwork, out PrivateKey? privateKey)
    {
        privateKey = null;

        if (!Base58Check.TryDecode(wif, out var decoded) || decoded == null)
            return false;

        // Find network by version byte
        var network = NetworkRegistration.FindByBase58Prefix(decoded, Base58Type.SecretKey);
        if (network == null) return false;

        if (expectedNetwork != null && !ReferenceEquals(network, expectedNetwork))
            return false;

        // Get prefix length
        if (!network.TryGetBase58Prefix(Base58Type.SecretKey, out var prefix) || prefix == null)
            return false;

        var keyData = decoded.AsSpan(prefix.Length);

        bool compressed;
        if (keyData.Length == 33 && keyData[32] == 0x01)
        {
            compressed = true;
            keyData = keyData.Slice(0, 32);
        }
        else if (keyData.Length == 32)
        {
            compressed = false;
        }
        else
        {
            return false;
        }

        if (!ECPrivateKey.TryCreate(keyData, out var ecKey) || ecKey == null)
            return false;

        privateKey = new PrivateKey(ecKey, network, compressed);
        return true;
    }

    /// <summary>Export as WIF string.</summary>
    public string ToWif()
    {
        ThrowIfDisposed();

        var prefix = _network.GetBase58Prefix(Base58Type.SecretKey);
        int len = prefix.Length + 32 + (_compressed ? 1 : 0);
        Span<byte> payload = stackalloc byte[len];

        prefix.CopyTo(payload);
        _ecKey.WriteToSpan(payload.Slice(prefix.Length));
        if (_compressed)
            payload[prefix.Length + 32] = 0x01;

        var result = Base58Check.Encode(payload);
        payload.Clear();
        return result;
    }

    /// <summary>Derive the corresponding public key.</summary>
    public PublicKey GetPublicKey()
    {
        ThrowIfDisposed();
        var ecPub = _ecKey.CreatePublicKey();
        return new PublicKey(ecPub, _network, _compressed);
    }

    /// <summary>Releases resources and zeroizes key material.</summary>
    public void Dispose()
    {
        if (!_disposed)
        {
            _ecKey.Dispose();
            _disposed = true;
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }

    /// <summary>Returns the WIF-encoded representation of this private key.</summary>
    public override string ToString() => ToWif();
}
