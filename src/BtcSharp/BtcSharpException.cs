namespace BtcSharp;

/// <summary>
/// Base exception for all BtcSharp library errors.
/// </summary>
public class BtcSharpException : Exception
{
    /// <summary>Create a new BtcSharpException.</summary>
    public BtcSharpException() { }

    /// <summary>Create a new BtcSharpException with a message.</summary>
    public BtcSharpException(string message) : base(message) { }

    /// <summary>Create a new BtcSharpException with a message and inner exception.</summary>
    public BtcSharpException(string message, Exception innerException) : base(message, innerException) { }
}

