using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace BtcSharp.Cryptography;

/// <summary>
/// Represents a 256-bit (32-byte) hash value. Immutable value type.
/// Used for SHA-256 hashes, transaction IDs, block hashes, etc.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
public readonly struct UInt256 : IEquatable<UInt256>, IComparable<UInt256>, ISpanFormattable, ISpanParsable<UInt256>
{
    /// <summary>The size in bytes.</summary>
    public const int Size = 32;

    /// <summary>A zero hash.</summary>
    public static readonly UInt256 Zero = default;

    // Store as 4 ulongs for efficient comparison.
    private readonly ulong _v0, _v1, _v2, _v3;

    /// <summary>
    /// Creates a new <see cref="UInt256"/> from exactly 32 bytes.
    /// </summary>
    /// <param name="bytes">A span containing exactly 32 bytes.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="bytes"/> is not exactly 32 bytes.</exception>
    public UInt256(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size)
            throw new ArgumentException($"Expected {Size} bytes, got {bytes.Length}.", nameof(bytes));

        var ulongs = MemoryMarshal.Cast<byte, ulong>(bytes);
        _v0 = ulongs[0];
        _v1 = ulongs[1];
        _v2 = ulongs[2];
        _v3 = ulongs[3];
    }

    private UInt256(ulong v0, ulong v1, ulong v2, ulong v3)
    {
        _v0 = v0;
        _v1 = v1;
        _v2 = v2;
        _v3 = v3;
    }

    /// <summary>
    /// Writes the 32 bytes to <paramref name="destination"/>.
    /// </summary>
    /// <param name="destination">A span of at least 32 bytes.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="destination"/> is smaller than 32 bytes.</exception>
    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < Size)
            throw new ArgumentException($"Destination must be at least {Size} bytes.", nameof(destination));

        var ulongs = MemoryMarshal.Cast<byte, ulong>(destination);
        ulongs[0] = _v0;
        ulongs[1] = _v1;
        ulongs[2] = _v2;
        ulongs[3] = _v3;
    }

    /// <summary>
    /// Returns the hash value as a new 32-byte array.
    /// </summary>
    /// <returns>A 32-byte array containing the hash value.</returns>
    public byte[] ToBytes()
    {
        var result = new byte[Size];
        WriteTo(result);
        return result;
    }

    /// <summary>
    /// Returns a read-only span over the bytes of this hash value.
    /// </summary>
    /// <returns>A <see cref="ReadOnlySpan{T}"/> of 32 bytes.</returns>
    public ReadOnlySpan<byte> AsSpan() => MemoryMarshal.AsBytes(MemoryMarshal.CreateReadOnlySpan(ref Unsafe.AsRef(in _v0), 4));

    /// <summary>
    /// Gets a value indicating whether this hash is all zeros.
    /// </summary>
    public bool IsZero => _v0 == 0 && _v1 == 0 && _v2 == 0 && _v3 == 0;

    /// <summary>
    /// Parses a 64-character hexadecimal string into a <see cref="UInt256"/>.
    /// </summary>
    /// <param name="s">A 64-character hex string.</param>
    /// <returns>The parsed <see cref="UInt256"/>.</returns>
    /// <exception cref="FormatException">Thrown when <paramref name="s"/> is not a valid 64-character hex string.</exception>
    public static UInt256 Parse(string s) => Parse(s.AsSpan(), null);

    /// <summary>
    /// Parses a 64-character hexadecimal string into a <see cref="UInt256"/>.
    /// </summary>
    /// <param name="s">A 64-character hex string.</param>
    /// <param name="provider">An optional format provider (unused).</param>
    /// <returns>The parsed <see cref="UInt256"/>.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="s"/> is <c>null</c>.</exception>
    /// <exception cref="FormatException">Thrown when <paramref name="s"/> is not a valid 64-character hex string.</exception>
    public static UInt256 Parse(string s, IFormatProvider? provider)
    {
        ArgumentNullException.ThrowIfNull(s);
        return Parse(s.AsSpan(), provider);
    }

    /// <summary>
    /// Parses a 64-character hexadecimal string into a <see cref="UInt256"/>.
    /// </summary>
    /// <param name="s">A span of characters containing a 64-character hex string.</param>
    /// <param name="provider">An optional format provider (unused).</param>
    /// <returns>The parsed <see cref="UInt256"/>.</returns>
    /// <exception cref="FormatException">Thrown when <paramref name="s"/> is not a valid 64-character hex string.</exception>
    public static UInt256 Parse(ReadOnlySpan<char> s, IFormatProvider? provider)
    {
        if (!TryParse(s, provider, out var result))
            throw new FormatException($"Invalid UInt256 hex string.");
        return result;
    }

    /// <summary>
    /// Tries to parse a 64-character hexadecimal span into a <see cref="UInt256"/>.
    /// </summary>
    /// <param name="s">A span of characters containing a 64-character hex string.</param>
    /// <param name="provider">An optional format provider (unused).</param>
    /// <param name="result">When this method returns <c>true</c>, contains the parsed value.</param>
    /// <returns><c>true</c> if parsing succeeded; otherwise <c>false</c>.</returns>
    public static bool TryParse(ReadOnlySpan<char> s, IFormatProvider? provider, out UInt256 result)
    {
        result = default;
        s = s.Trim();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            s = s.Slice(2);

        if (s.Length != Size * 2) return false;

        Span<byte> bytes = stackalloc byte[Size];
        for (int i = 0; i < Size; i++)
        {
            if (!TryParseHexByte(s.Slice(i * 2, 2), out bytes[i]))
                return false;
        }

        result = new UInt256(bytes);
        return true;
    }

    /// <summary>
    /// Tries to parse a 64-character hexadecimal string into a <see cref="UInt256"/>.
    /// </summary>
    /// <param name="s">A 64-character hex string, or <c>null</c>.</param>
    /// <param name="provider">An optional format provider (unused).</param>
    /// <param name="result">When this method returns <c>true</c>, contains the parsed value.</param>
    /// <returns><c>true</c> if parsing succeeded; otherwise <c>false</c>.</returns>
    public static bool TryParse([NotNullWhen(true)] string? s, IFormatProvider? provider, out UInt256 result)
    {
        result = default;
        if (s is null) return false;
        return TryParse(s.AsSpan(), provider, out result);
    }

    /// <summary>
    /// Returns the hash value as a 64-character lowercase hexadecimal string.
    /// </summary>
    /// <returns>A 64-character lowercase hex string.</returns>
    public override string ToString() => ToString(null, null);

    /// <summary>
    /// Returns the hash value as a 64-character lowercase hexadecimal string.
    /// </summary>
    /// <param name="format">An optional format string (unused).</param>
    /// <param name="formatProvider">An optional format provider (unused).</param>
    /// <returns>A 64-character lowercase hex string.</returns>
    public string ToString(string? format, IFormatProvider? formatProvider)
    {
        Span<char> chars = stackalloc char[Size * 2];
        TryFormat(chars, out _, default, formatProvider);
        return new string(chars);
    }

    /// <summary>
    /// Tries to format the hash value as a 64-character lowercase hexadecimal string into <paramref name="destination"/>.
    /// </summary>
    /// <param name="destination">The span to write the formatted characters to.</param>
    /// <param name="charsWritten">When this method returns, contains the number of characters written.</param>
    /// <param name="format">An optional format span (unused).</param>
    /// <param name="provider">An optional format provider (unused).</param>
    /// <returns><c>true</c> if the formatting succeeded; otherwise <c>false</c>.</returns>
    public bool TryFormat(Span<char> destination, out int charsWritten, ReadOnlySpan<char> format, IFormatProvider? provider)
    {
        charsWritten = 0;
        if (destination.Length < Size * 2) return false;

        Span<byte> bytes = stackalloc byte[Size];
        WriteTo(bytes);

        for (int i = 0; i < Size; i++)
        {
            destination[i * 2] = HexChar(bytes[i] >> 4);
            destination[i * 2 + 1] = HexChar(bytes[i] & 0xF);
        }

        charsWritten = Size * 2;
        return true;
    }

    /// <inheritdoc/>
    public bool Equals(UInt256 other) =>
        _v0 == other._v0 && _v1 == other._v1 && _v2 == other._v2 && _v3 == other._v3;

    /// <inheritdoc/>
    public override bool Equals([NotNullWhen(true)] object? obj) => obj is UInt256 other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode() => HashCode.Combine(_v0, _v1, _v2, _v3);

    /// <summary>Determines whether two <see cref="UInt256"/> values are equal.</summary>
    public static bool operator ==(UInt256 left, UInt256 right) => left.Equals(right);

    /// <summary>Determines whether two <see cref="UInt256"/> values are not equal.</summary>
    public static bool operator !=(UInt256 left, UInt256 right) => !left.Equals(right);

    /// <summary>
    /// Compares this hash value with another by byte order from the start.
    /// </summary>
    /// <param name="other">The other <see cref="UInt256"/> to compare to.</param>
    /// <returns>A negative value if this instance precedes <paramref name="other"/>,
    /// zero if they are equal, or a positive value if this instance follows <paramref name="other"/>.</returns>
    public int CompareTo(UInt256 other)
    {
        // Compare byte-by-byte from byte 0 using endian-swapped ulongs
        // to avoid span allocation. On little-endian, byte 0 is the LSB of _v0;
        // reversing endianness puts byte 0 at the MSB so ulong comparison works.
        int cmp;
        cmp = BinaryPrimitives.ReverseEndianness(_v0).CompareTo(BinaryPrimitives.ReverseEndianness(other._v0));
        if (cmp != 0) return cmp;
        cmp = BinaryPrimitives.ReverseEndianness(_v1).CompareTo(BinaryPrimitives.ReverseEndianness(other._v1));
        if (cmp != 0) return cmp;
        cmp = BinaryPrimitives.ReverseEndianness(_v2).CompareTo(BinaryPrimitives.ReverseEndianness(other._v2));
        if (cmp != 0) return cmp;
        return BinaryPrimitives.ReverseEndianness(_v3).CompareTo(BinaryPrimitives.ReverseEndianness(other._v3));
    }

    private static char HexChar(int nibble) =>
        (char)(nibble < 10 ? '0' + nibble : 'a' + nibble - 10);

    private static bool TryParseHexByte(ReadOnlySpan<char> hex, out byte result)
    {
        result = 0;
        if (hex.Length != 2) return false;
        int hi = HexVal(hex[0]);
        int lo = HexVal(hex[1]);
        if (hi < 0 || lo < 0) return false;
        result = (byte)((hi << 4) | lo);
        return true;
    }

    private static int HexVal(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1
    };
}
