namespace BtcSharp.Keys;

/// <summary>
/// A matched pair of Bitcoin private and public keys.
/// </summary>
public sealed class KeyPair : IDisposable
{
    /// <summary>The private key.</summary>
    public PrivateKey PrivateKey { get; }

    /// <summary>The public key.</summary>
    public PublicKey PublicKey { get; }

    /// <summary>The network these keys belong to.</summary>
    public Network.Network Network => PrivateKey.Network;

    /// <summary>Create a key pair from a private key.</summary>
    public KeyPair(PrivateKey privateKey)
    {
        PrivateKey = privateKey;
        PublicKey = privateKey.GetPublicKey();
    }

    /// <summary>Generate a new random key pair.</summary>
    public static KeyPair Create(Network.Network? network = null, bool compressed = true)
    {
        var privKey = PrivateKey.Create(network, compressed);
        return new KeyPair(privKey);
    }

    /// <summary>Parse from WIF private key string.</summary>
    public static KeyPair FromWif(string wif)
    {
        return new KeyPair(PrivateKey.Parse(wif));
    }

    /// <summary>Releases resources held by the private key.</summary>
    public void Dispose()
    {
        PrivateKey.Dispose();
    }
}
