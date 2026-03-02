namespace BtcSharp;

/// <summary>
/// Thrown when an encoding operation fails (Base58, Bech32, hex, etc.).
/// </summary>
public class EncodingFormatException : BtcSharpException
{
    /// <summary>Create a new EncodingFormatException.</summary>
    public EncodingFormatException() { }

    /// <summary>Create a new EncodingFormatException with a message.</summary>
    public EncodingFormatException(string message) : base(message) { }

    /// <summary>Create a new EncodingFormatException with a message and inner exception.</summary>
    public EncodingFormatException(string message, Exception innerException) : base(message, innerException) { }
}

