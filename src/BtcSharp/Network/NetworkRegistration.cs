using System.Collections.Concurrent;

namespace BtcSharp.Network;

/// <summary>
/// Thread-safe global registry of known networks.
/// Altcoins or custom networks can be registered at application startup.
/// </summary>
public static class NetworkRegistration
{
    private static readonly ConcurrentDictionary<string, Network> s_networks =
        new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Registers a new network from the given parameters.
    /// </summary>
    /// <param name="parameters">The network parameters defining the new network.</param>
    /// <returns>The newly created and registered <see cref="Network"/> instance.</returns>
    /// <exception cref="InvalidOperationException">Thrown when a network with the same name is already registered.</exception>
    public static Network Register(NetworkParameters parameters)
    {
        var network = new Network(parameters);
        if (!s_networks.TryAdd(parameters.Name, network))
            throw new InvalidOperationException($"Network '{parameters.Name}' is already registered.");
        return network;
    }

    /// <summary>
    /// Looks up a registered network by name (case-insensitive).
    /// </summary>
    /// <param name="name">The name of the network to find.</param>
    /// <returns>The matching <see cref="Network"/>, or <c>null</c> if not found.</returns>
    public static Network? GetNetwork(string name)
    {
        s_networks.TryGetValue(name, out var network);
        return network;
    }

    /// <summary>
    /// Gets all registered networks.
    /// </summary>
    /// <returns>A read-only list of all registered <see cref="Network"/> instances.</returns>
    public static IReadOnlyList<Network> GetAll() => s_networks.Values.ToList().AsReadOnly();

    /// <summary>
    /// Finds which network a Base58Check-encoded value belongs to by matching version bytes.
    /// </summary>
    /// <param name="versionBytes">The version bytes decoded from the Base58Check payload.</param>
    /// <param name="type">The <see cref="Base58Type"/> to match against.</param>
    /// <returns>The matching <see cref="Network"/>, or <c>null</c> if no network matches.</returns>
    public static Network? FindByBase58Prefix(ReadOnlySpan<byte> versionBytes, Base58Type type)
    {
        foreach (var network in s_networks.Values)
        {
            if (network.TryGetBase58Prefix(type, out var prefix) && prefix != null)
            {
                if (versionBytes.Length >= prefix.Length &&
                    versionBytes.Slice(0, prefix.Length).SequenceEqual(prefix))
                    return network;
            }
        }

        return null;
    }

    /// <summary>
    /// Finds which network a Bech32/Bech32m-encoded value belongs to by matching the human-readable part.
    /// </summary>
    /// <param name="hrp">The human-readable part decoded from the Bech32 string.</param>
    /// <param name="type">The <see cref="Bech32Type"/> to match against.</param>
    /// <returns>The matching <see cref="Network"/>, or <c>null</c> if no network matches.</returns>
    public static Network? FindByBech32Prefix(string hrp, Bech32Type type)
    {
        foreach (var network in s_networks.Values)
        {
            if (network.TryGetBech32Prefix(type, out var prefix) &&
                string.Equals(prefix, hrp, StringComparison.OrdinalIgnoreCase))
                return network;
        }

        return null;
    }
}
