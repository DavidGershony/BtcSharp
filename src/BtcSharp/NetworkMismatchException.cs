namespace BtcSharp;

/// <summary>
/// Thrown when a network mismatch is detected (e.g., using a mainnet address on testnet).
/// </summary>
public class NetworkMismatchException : BtcSharpException
{
    /// <summary>Create a new NetworkMismatchException.</summary>
    public NetworkMismatchException() { }

    /// <summary>Create a new NetworkMismatchException with a message.</summary>
    public NetworkMismatchException(string message) : base(message) { }

    /// <summary>Create a new NetworkMismatchException with a message and inner exception.</summary>
    public NetworkMismatchException(string message, Exception innerException) : base(message, innerException) { }
}

