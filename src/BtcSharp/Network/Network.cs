using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace BtcSharp.Network;

/// <summary>
/// Represents an immutable Bitcoin-like network definition.
/// Provides version bytes and HRP strings for address encoding/decoding.
/// Use <see cref="KnownNetworks"/> for standard Bitcoin networks.
/// </summary>
public sealed class Network
{
    private readonly NetworkParameters _parameters;

    /// <summary>
    /// Creates a new <see cref="Network"/> from the given parameters.
    /// Prefer using <see cref="NetworkRegistration.Register"/> to create and register in one step.
    /// </summary>
    /// <param name="parameters">The network parameters.</param>
    internal Network(NetworkParameters parameters)
    {
        _parameters = parameters;
    }

    /// <summary>The unique name of this network.</summary>
    public string Name => _parameters.Name;

    /// <summary>Optional display name, falls back to <see cref="Name"/> if not set.</summary>
    public string DisplayName => _parameters.DisplayName ?? _parameters.Name;

    /// <summary>Default network port.</summary>
    public int DefaultPort => _parameters.DefaultPort;

    /// <summary>
    /// Gets the Base58Check version bytes for a given type.
    /// </summary>
    /// <param name="type">The Base58 data type to look up.</param>
    /// <returns>A read-only span containing the version bytes.</returns>
    /// <exception cref="NotSupportedException">Thrown when the specified type is not defined for this network.</exception>
    public ReadOnlySpan<byte> GetBase58Prefix(Base58Type type)
    {
        if (_parameters.Base58Prefixes.TryGetValue(type, out var prefix))
            return prefix;
        throw new NotSupportedException($"Base58Type.{type} is not defined for network '{Name}'.");
    }

    /// <summary>
    /// Tries to get the Base58Check version bytes for a given type.
    /// </summary>
    /// <param name="type">The Base58 data type to look up.</param>
    /// <param name="prefix">When this method returns <c>true</c>, contains the version bytes; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> if the type is defined for this network; otherwise <c>false</c>.</returns>
    public bool TryGetBase58Prefix(Base58Type type, out byte[]? prefix)
    {
        return _parameters.Base58Prefixes.TryGetValue(type, out prefix);
    }

    /// <summary>
    /// Gets the Bech32 human-readable part (HRP) string for a given type.
    /// </summary>
    /// <param name="type">The Bech32 data type to look up.</param>
    /// <returns>The HRP string.</returns>
    /// <exception cref="NotSupportedException">Thrown when the specified type is not defined for this network.</exception>
    public string GetBech32Prefix(Bech32Type type)
    {
        if (_parameters.Bech32Prefixes.TryGetValue(type, out var prefix))
            return prefix;
        throw new NotSupportedException($"Bech32Type.{type} is not defined for network '{Name}'.");
    }

    /// <summary>
    /// Tries to get the Bech32 HRP string for a given type.
    /// </summary>
    /// <param name="type">The Bech32 data type to look up.</param>
    /// <param name="prefix">When this method returns <c>true</c>, contains the HRP string; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> if the type is defined for this network; otherwise <c>false</c>.</returns>
    public bool TryGetBech32Prefix(Bech32Type type, out string? prefix)
    {
        return _parameters.Bech32Prefixes.TryGetValue(type, out prefix);
    }

    /// <summary>Whether this network has a custom Base58Check checksum function.</summary>
    public bool HasCustomBase58Checksum => _parameters.Base58ChecksumFunction != null;

    /// <summary>
    /// Computes the Base58Check checksum (4 bytes) for the given payload.
    /// Uses the custom checksum function if one was provided; otherwise uses standard double-SHA256.
    /// </summary>
    /// <param name="payload">The payload bytes to compute the checksum for.</param>
    /// <returns>A 4-byte array containing the checksum.</returns>
    public byte[] ComputeBase58Checksum(ReadOnlyMemory<byte> payload)
    {
        if (_parameters.Base58ChecksumFunction != null)
            return _parameters.Base58ChecksumFunction(payload);

        // Standard: first 4 bytes of SHA256(SHA256(payload))
        Span<byte> hash1 = stackalloc byte[32];
        Span<byte> hash2 = stackalloc byte[32];
        SHA256.HashData(payload.Span, hash1);
        SHA256.HashData(hash1, hash2);
        return hash2.Slice(0, 4).ToArray();
    }

    /// <summary>Bitcoin Mainnet.</summary>
    public static Network Main => KnownNetworks.Main;

    /// <summary>Bitcoin Testnet (testnet3/testnet4).</summary>
    public static Network TestNet => KnownNetworks.TestNet;

    /// <summary>Bitcoin Regtest.</summary>
    public static Network RegTest => KnownNetworks.RegTest;

    /// <summary>Bitcoin Signet.</summary>
    public static Network Signet => KnownNetworks.Signet;

    /// <inheritdoc/>
    public override string ToString() => Name;

    /// <summary>
    /// Determines whether the specified object is the same <see cref="Network"/> instance.
    /// Network equality is reference equality.
    /// </summary>
    /// <param name="obj">The object to compare.</param>
    /// <returns><c>true</c> if <paramref name="obj"/> is the same instance; otherwise <c>false</c>.</returns>
    public override bool Equals(object? obj) => ReferenceEquals(this, obj);

    /// <summary>
    /// Returns a hash code based on object identity.
    /// </summary>
    /// <returns>The hash code for this instance.</returns>
    public override int GetHashCode() => RuntimeHelpers.GetHashCode(this);
}
