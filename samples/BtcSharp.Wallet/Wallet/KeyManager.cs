using BtcSharp.Addresses;
using BtcSharp.Keys;
using BtcSharp.Network;
using BitcoinNetwork = BtcSharp.Network.Network;

namespace BtcSharp.Wallet.Wallet;

/// <summary>
/// Manages BIP32/84/86 key derivation from a mnemonic.
/// Derives keys on-the-fly (no caching).
/// </summary>
public sealed class KeyManager : IDisposable
{
    private readonly Mnemonic _mnemonic;
    private readonly ExtendedPrivateKey _masterKey;
    private readonly BitcoinNetwork _network;
    private bool _disposed;

    // BIP84 account key: m/84'/1'/0' (testnet coinType=1)
    private readonly ExtendedPrivateKey _bip84AccountKey;

    // BIP86 account key: m/86'/1'/0' (testnet coinType=1)
    private readonly ExtendedPrivateKey _bip86AccountKey;

    public KeyManager(Mnemonic mnemonic, BitcoinNetwork network)
    {
        _mnemonic = mnemonic;
        _network = network;

        var seed = mnemonic.DeriveSeed();
        _masterKey = ExtendedPrivateKey.FromSeed(seed, network);
        Array.Clear(seed);

        // Derive account keys
        // coinType = 1 for testnet (all testnet variants)
        uint coinType = ReferenceEquals(network, KnownNetworks.Main) ? 0u : 1u;

        _bip84AccountKey = _masterKey.DerivePath(
            KeyDerivationPath.Parse($"m/84'/{coinType}'/0'"));

        _bip86AccountKey = _masterKey.DerivePath(
            KeyDerivationPath.Parse($"m/86'/{coinType}'/0'"));
    }

    /// <summary>Get the master key fingerprint (4 bytes as hex).</summary>
    public string GetFingerprint()
    {
        ThrowIfDisposed();
        uint fp = _masterKey.GetFingerprint();
        return fp.ToString("x8");
    }

    /// <summary>Get the BIP84 account xpub.</summary>
    public string GetBip84Xpub()
    {
        ThrowIfDisposed();
        return _bip84AccountKey.GetExtendedPublicKey().ToBase58();
    }

    /// <summary>Get the BIP86 account xpub.</summary>
    public string GetBip86Xpub()
    {
        ThrowIfDisposed();
        return _bip86AccountKey.GetExtendedPublicKey().ToBase58();
    }

    /// <summary>
    /// Derive a BIP84 (P2WPKH) receive address at the given index.
    /// Path: m/84'/coinType'/0'/0/index
    /// </summary>
    public P2WpkhAddress GetReceiveAddress(int index)
    {
        ThrowIfDisposed();
        using var chainKey = _bip84AccountKey.DeriveChild(0); // external chain
        using var childKey = chainKey.DeriveChild((uint)index);
        var privKey = childKey.GetPrivateKey();
        try
        {
            return privKey.GetPublicKey().GetP2WpkhAddress();
        }
        finally
        {
            privKey.Dispose();
        }
    }

    /// <summary>
    /// Derive a BIP84 (P2WPKH) change address at the given index.
    /// Path: m/84'/coinType'/0'/1/index
    /// </summary>
    public P2WpkhAddress GetChangeAddress(int index)
    {
        ThrowIfDisposed();
        using var chainKey = _bip84AccountKey.DeriveChild(1); // internal/change chain
        using var childKey = chainKey.DeriveChild((uint)index);
        var privKey = childKey.GetPrivateKey();
        try
        {
            return privKey.GetPublicKey().GetP2WpkhAddress();
        }
        finally
        {
            privKey.Dispose();
        }
    }

    /// <summary>
    /// Derive a BIP86 (P2TR) receive address at the given index.
    /// Path: m/86'/coinType'/0'/0/index
    /// </summary>
    public P2TrAddress GetTaprootReceiveAddress(int index)
    {
        ThrowIfDisposed();
        using var chainKey = _bip86AccountKey.DeriveChild(0);
        using var childKey = chainKey.DeriveChild((uint)index);
        var privKey = childKey.GetPrivateKey();
        try
        {
            return privKey.GetPublicKey().GetP2TrAddress();
        }
        finally
        {
            privKey.Dispose();
        }
    }

    /// <summary>
    /// Get the private key for a BIP84 receive address at the given index.
    /// Caller is responsible for disposing the returned key.
    /// </summary>
    public PrivateKey GetReceivePrivateKey(int index)
    {
        ThrowIfDisposed();
        using var chainKey = _bip84AccountKey.DeriveChild(0);
        using var childKey = chainKey.DeriveChild((uint)index);
        return childKey.GetPrivateKey();
    }

    /// <summary>
    /// Get the private key for a BIP84 change address at the given index.
    /// Caller is responsible for disposing the returned key.
    /// </summary>
    public PrivateKey GetChangePrivateKey(int index)
    {
        ThrowIfDisposed();
        using var chainKey = _bip84AccountKey.DeriveChild(1);
        using var childKey = chainKey.DeriveChild((uint)index);
        return childKey.GetPrivateKey();
    }

    /// <summary>
    /// Get the private key for a BIP86 Taproot receive address at the given index.
    /// Caller is responsible for disposing the returned key.
    /// </summary>
    public PrivateKey GetTaprootReceivePrivateKey(int index)
    {
        ThrowIfDisposed();
        using var chainKey = _bip86AccountKey.DeriveChild(0);
        using var childKey = chainKey.DeriveChild((uint)index);
        return childKey.GetPrivateKey();
    }

    /// <summary>
    /// Find the private key for a given address by scanning known derivation paths.
    /// Returns null if the address doesn't belong to this wallet.
    /// </summary>
    public PrivateKey? FindKeyForAddress(string address, int maxReceiveIndex, int maxChangeIndex)
    {
        ThrowIfDisposed();

        // Check BIP84 receive addresses
        for (int i = 0; i <= maxReceiveIndex; i++)
        {
            var addr = GetReceiveAddress(i);
            if (addr.ToString() == address)
                return GetReceivePrivateKey(i);
        }

        // Check BIP84 change addresses
        for (int i = 0; i <= maxChangeIndex; i++)
        {
            var addr = GetChangeAddress(i);
            if (addr.ToString() == address)
                return GetChangePrivateKey(i);
        }

        return null;
    }

    /// <summary>
    /// Generate a list of all receive addresses up to the given index.
    /// </summary>
    public List<string> GetAllReceiveAddresses(int count)
    {
        ThrowIfDisposed();
        var addresses = new List<string>(count);
        for (int i = 0; i < count; i++)
            addresses.Add(GetReceiveAddress(i).ToString());
        return addresses;
    }

    /// <summary>
    /// Generate a list of all change addresses up to the given index.
    /// </summary>
    public List<string> GetAllChangeAddresses(int count)
    {
        ThrowIfDisposed();
        var addresses = new List<string>(count);
        for (int i = 0; i < count; i++)
            addresses.Add(GetChangeAddress(i).ToString());
        return addresses;
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _bip84AccountKey.Dispose();
            _bip86AccountKey.Dispose();
            _masterKey.Dispose();
            _disposed = true;
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}
