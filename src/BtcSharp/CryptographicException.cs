namespace BtcSharp;

/// <summary>
/// Thrown when a cryptographic operation fails (invalid key, signature verification, etc.).
/// </summary>
public class CryptographicException : BtcSharpException
{
    /// <summary>Create a new CryptographicException.</summary>
    public CryptographicException() { }

    /// <summary>Create a new CryptographicException with a message.</summary>
    public CryptographicException(string message) : base(message) { }

    /// <summary>Create a new CryptographicException with a message and inner exception.</summary>
    public CryptographicException(string message, Exception innerException) : base(message, innerException) { }
}

