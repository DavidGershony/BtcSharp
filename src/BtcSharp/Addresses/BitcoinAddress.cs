using BtcSharp.Encodings;
using BtcSharp.Network;

namespace BtcSharp.Addresses;

/// <summary>
/// Abstract base class for all Bitcoin addresses.
/// Use <see cref="Parse(string)"/> or <see cref="TryParse(string, out BitcoinAddress?)"/> to create instances from address strings.
/// </summary>
public abstract class BitcoinAddress : IEquatable<BitcoinAddress>
{
    /// <summary>The network this address belongs to.</summary>
    public Network.Network Network { get; }

    /// <summary>The type of this address.</summary>
    public abstract AddressType Type { get; }

    /// <summary>Computes the address string representation for this address.</summary>
    /// <returns>The encoded address string.</returns>
    protected abstract string ComputeAddressString();

    private string? _addressString;

    /// <summary>Create a BitcoinAddress for the given network.</summary>
    /// <param name="network">The network this address belongs to.</param>
    protected BitcoinAddress(Network.Network network)
    {
        Network = network;
    }

    /// <summary>
    /// Parse a Bitcoin address string, auto-detecting the network and address type.
    /// </summary>
    /// <param name="address">The address string to parse.</param>
    /// <returns>The parsed <see cref="BitcoinAddress"/>.</returns>
    /// <exception cref="FormatException">Thrown when the address is not a valid Bitcoin address.</exception>
    public static BitcoinAddress Parse(string address)
    {
        if (!TryParse(address, out var result) || result == null)
            throw new FormatException($"Invalid Bitcoin address: {address}");
        return result;
    }

    /// <summary>
    /// Parse a Bitcoin address string with an expected network.
    /// </summary>
    /// <param name="address">The address string to parse.</param>
    /// <param name="network">The expected network the address should belong to.</param>
    /// <returns>The parsed <see cref="BitcoinAddress"/>.</returns>
    /// <exception cref="FormatException">Thrown when the address is not valid for the given network.</exception>
    public static BitcoinAddress Parse(string address, Network.Network network)
    {
        if (!TryParse(address, network, out var result) || result == null)
            throw new FormatException($"Invalid Bitcoin address for network '{network.Name}': {address}");
        return result;
    }

    /// <summary>Try to parse a Bitcoin address from a string, auto-detecting the network.</summary>
    /// <param name="address">The address string to parse.</param>
    /// <param name="result">When this method returns <c>true</c>, contains the parsed address; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> if parsing succeeded; otherwise <c>false</c>.</returns>
    public static bool TryParse(string address, out BitcoinAddress? result)
    {
        return TryParse(address, null, out result);
    }

    /// <summary>Try to parse a Bitcoin address with optional expected network.</summary>
    /// <param name="address">The address string to parse.</param>
    /// <param name="expectedNetwork">The expected network, or <c>null</c> to auto-detect.</param>
    /// <param name="result">When this method returns <c>true</c>, contains the parsed address; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> if parsing succeeded; otherwise <c>false</c>.</returns>
    public static bool TryParse(string address, Network.Network? expectedNetwork, out BitcoinAddress? result)
    {
        result = null;
        if (string.IsNullOrWhiteSpace(address)) return false;

        // Try Bech32/Bech32m first (bc1...)
        if (TryParseBech32(address, expectedNetwork, out result))
            return true;

        // Try Base58Check
        if (TryParseBase58(address, expectedNetwork, out result))
            return true;

        return false;
    }

    /// <summary>
    /// Attempts to parse a Bech32 or Bech32m encoded SegWit address.
    /// </summary>
    /// <param name="address">The encoded address string.</param>
    /// <param name="expectedNetwork">The expected network, or <c>null</c> to auto-detect.</param>
    /// <param name="result">When this method returns <c>true</c>, contains the parsed address.</param>
    /// <returns><c>true</c> if parsing succeeded; otherwise <c>false</c>.</returns>
    private static bool TryParseBech32(string address, Network.Network? expectedNetwork, out BitcoinAddress? result)
    {
        result = null;

        // Try Bech32 (SegWit v0)
        if (Bech32.TryDecodeSegWit(address, out string? hrp, out int witnessVersion, out byte[]? witnessProgram))
        {
            if (witnessVersion == 0 && witnessProgram != null)
            {
                var network = NetworkRegistration.FindByBech32Prefix(hrp!, Bech32Type.WitnessAddress);
                if (network == null) return false;
                if (expectedNetwork != null && !ReferenceEquals(network, expectedNetwork)) return false;

                if (witnessProgram.Length == 20)
                {
                    result = new P2WpkhAddress(new Cryptography.UInt160(witnessProgram), network);
                    return true;
                }
                if (witnessProgram.Length == 32)
                {
                    result = new P2WshAddress(new Cryptography.UInt256(witnessProgram), network);
                    return true;
                }
            }
        }

        // Try Bech32m (SegWit v1+)
        if (Bech32m.TryDecodeSegWit(address, out hrp, out witnessVersion, out witnessProgram))
        {
            if (witnessVersion == 1 && witnessProgram != null && witnessProgram.Length == 32)
            {
                var network = NetworkRegistration.FindByBech32Prefix(hrp!, Bech32Type.WitnessAddress);
                if (network == null) return false;
                if (expectedNetwork != null && !ReferenceEquals(network, expectedNetwork)) return false;

                result = new P2TrAddress(new Cryptography.UInt256(witnessProgram), network);
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Attempts to parse a Base58Check encoded address (P2PKH or P2SH).
    /// </summary>
    /// <param name="address">The encoded address string.</param>
    /// <param name="expectedNetwork">The expected network, or <c>null</c> to auto-detect.</param>
    /// <param name="result">When this method returns <c>true</c>, contains the parsed address.</param>
    /// <returns><c>true</c> if parsing succeeded; otherwise <c>false</c>.</returns>
    private static bool TryParseBase58(string address, Network.Network? expectedNetwork, out BitcoinAddress? result)
    {
        result = null;

        if (!Base58Check.TryDecode(address, out var decoded) || decoded == null)
            return false;

        // Try P2PKH
        var network = NetworkRegistration.FindByBase58Prefix(decoded, Base58Type.PubKeyHash);
        if (network != null)
        {
            if (expectedNetwork != null && !ReferenceEquals(network, expectedNetwork))
            {
                // Continue trying other types; the same prefix bytes might match a different type.
            }
            else
            {
                network.TryGetBase58Prefix(Base58Type.PubKeyHash, out var prefix);
                var hash = decoded.AsSpan(prefix!.Length);
                if (hash.Length == 20)
                {
                    result = new P2PkhAddress(new Cryptography.UInt160(hash), network);
                    return true;
                }
            }
        }

        // Try P2SH
        network = NetworkRegistration.FindByBase58Prefix(decoded, Base58Type.ScriptHash);
        if (network != null)
        {
            if (expectedNetwork != null && !ReferenceEquals(network, expectedNetwork))
                return false;

            network.TryGetBase58Prefix(Base58Type.ScriptHash, out var prefix);
            var hash = decoded.AsSpan(prefix!.Length);
            if (hash.Length == 20)
            {
                result = new P2ShAddress(new Cryptography.UInt160(hash), network);
                return true;
            }
        }

        return false;
    }

    /// <summary>Get the address string representation.</summary>
    /// <returns>The encoded address string.</returns>
    public override string ToString()
    {
        _addressString ??= ComputeAddressString();
        return _addressString;
    }

    /// <summary>Determines whether this address equals another <see cref="BitcoinAddress"/>.</summary>
    /// <param name="other">The other address to compare.</param>
    /// <returns><c>true</c> if the addresses are equal; otherwise <c>false</c>.</returns>
    public bool Equals(BitcoinAddress? other)
    {
        if (other is null) return false;
        return Type == other.Type && Network == other.Network && ToString() == other.ToString();
    }

    /// <summary>Determines whether this address equals another object.</summary>
    /// <param name="obj">The object to compare.</param>
    /// <returns><c>true</c> if <paramref name="obj"/> is a <see cref="BitcoinAddress"/> and is equal to this instance.</returns>
    public override bool Equals(object? obj) => obj is BitcoinAddress other && Equals(other);

    /// <summary>Returns a hash code for this address.</summary>
    /// <returns>The hash code.</returns>
    public override int GetHashCode() => ToString().GetHashCode(StringComparison.Ordinal);

    /// <summary>Determines whether two addresses are equal.</summary>
    /// <param name="left">The left address.</param>
    /// <param name="right">The right address.</param>
    /// <returns><c>true</c> if the addresses are equal; otherwise <c>false</c>.</returns>
    public static bool operator ==(BitcoinAddress? left, BitcoinAddress? right) => left is null ? right is null : left.Equals(right);

    /// <summary>Determines whether two addresses are not equal.</summary>
    /// <param name="left">The left address.</param>
    /// <param name="right">The right address.</param>
    /// <returns><c>true</c> if the addresses are not equal; otherwise <c>false</c>.</returns>
    public static bool operator !=(BitcoinAddress? left, BitcoinAddress? right) => !(left == right);
}
