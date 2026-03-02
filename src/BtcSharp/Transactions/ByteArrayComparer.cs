namespace BtcSharp.Transactions;

/// <summary>
/// A byte array equality comparer that compares contents rather than references.
/// Used as the comparer for <see cref="Dictionary{TKey,TValue}"/> instances
/// that use <c>byte[]</c> keys in PSBT data structures.
/// </summary>
internal sealed class ByteArrayComparer : IEqualityComparer<byte[]>
{
    /// <summary>The singleton instance.</summary>
    public static readonly ByteArrayComparer Instance = new();

    private ByteArrayComparer() { }

    /// <inheritdoc />
    public bool Equals(byte[]? x, byte[]? y)
    {
        if (ReferenceEquals(x, y)) return true;
        if (x is null || y is null) return false;
        return x.AsSpan().SequenceEqual(y);
    }

    /// <inheritdoc />
    public int GetHashCode(byte[] obj)
    {
        ArgumentNullException.ThrowIfNull(obj);
        var hash = new HashCode();
        foreach (byte b in obj)
            hash.Add(b);
        return hash.ToHashCode();
    }
}

