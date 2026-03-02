using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace BtcSharp.Cryptography;

/// <summary>
/// Represents a 160-bit (20-byte) hash value. Immutable value type.
/// Used for RIPEMD-160 hashes, Bitcoin address payloads (Hash160), etc.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
public readonly struct UInt160 : IEquatable<UInt160>, IComparable<UInt160>, ISpanFormattable, ISpanParsable<UInt160>
{
    /// <summary>The size in bytes.</summary>
    public const int Size = 20;

    /// <summary>A zero hash.</summary>
    public static readonly UInt160 Zero = default;

    // Store as 2 ulongs + 1 uint for exactly 20 bytes (8 + 8 + 4 = 20).
    private readonly ulong _v0, _v1;
    private readonly uint _v2;

    /// <summary>
    /// Creates a new <see cref="UInt160"/> from exactly 20 bytes.
    /// </summary>
    /// <param name="bytes">A span containing exactly 20 bytes.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="bytes"/> is not exactly 20 bytes.</exception>
    public UInt160(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Size)
            throw new ArgumentException($"Expected {Size} bytes, got {bytes.Length}.", nameof(bytes));

        var ulongs = MemoryMarshal.Cast<byte, ulong>(bytes);
        _v0 = ulongs[0];
        _v1 = ulongs[1];
        _v2 = MemoryMarshal.Cast<byte, uint>(bytes.Slice(16))[0];
    }

    private UInt160(ulong v0, ulong v1, uint v2)
    {
        _v0 = v0;
        _v1 = v1;
        _v2 = v2;
    }

    /// <summary>
    /// Writes the 20 bytes to <paramref name="destination"/>.
    /// </summary>
    /// <param name="destination">A span of at least 20 bytes.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="destination"/> is smaller than 20 bytes.</exception>
    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < Size)
            throw new ArgumentException($"Destination must be at least {Size} bytes.", nameof(destination));

        var ulongs = MemoryMarshal.Cast<byte, ulong>(destination);
        ulongs[0] = _v0;
        ulongs[1] = _v1;
        MemoryMarshal.Cast<byte, uint>(destination.Slice(16))[0] = _v2;
    }

    /// <summary>
    /// Returns the hash value as a new 20-byte array.
    /// </summary>
    /// <returns>A 20-byte array containing the hash value.</returns>
    public byte[] ToBytes()
    {
        var result = new byte[Size];
        WriteTo(result);
        return result;
    }

    /// <summary>
    /// Returns a read-only span over the bytes of this hash value.
    /// </summary>
    /// <returns>A <see cref="ReadOnlySpan{T}"/> of 20 bytes.</returns>
    public ReadOnlySpan<byte> AsSpan()
    {
        // The struct is laid out sequentially: ulong(8) + ulong(8) + uint(4) = 20 bytes.
        // Create a byte span starting from the first field covering all 20 bytes.
        return MemoryMarshal.CreateReadOnlySpan(
            ref Unsafe.As<ulong, byte>(ref Unsafe.AsRef(in _v0)), Size);
    }

    /// <summary>
    /// Gets a value indicating whether this hash is all zeros.
    /// </summary>
    public bool IsZero => _v0 == 0 && _v1 == 0 && _v2 == 0;

    /// <summary>
    /// Parses a 40-character hexadecimal string into a <see cref="UInt160"/>.
    /// </summary>
    /// <param name="s">A 40-character hex string.</param>
    /// <returns>The parsed <see cref="UInt160"/>.</returns>
    /// <exception cref="FormatException">Thrown when <paramref name="s"/> is not a valid 40-character hex string.</exception>
    public static UInt160 Parse(string s) => Parse(s.AsSpan(), null);

    /// <summary>
    /// Parses a 40-character hexadecimal string into a <see cref="UInt160"/>.
    /// </summary>
    /// <param name="s">A 40-character hex string.</param>
    /// <param name="provider">An optional format provider (unused).</param>
    /// <returns>The parsed <see cref="UInt160"/>.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="s"/> is <c>null</c>.</exception>
    /// <exception cref="FormatException">Thrown when <paramref name="s"/> is not a valid 40-character hex string.</exception>
    public static UInt160 Parse(string s, IFormatProvider? provider)
    {
        ArgumentNullException.ThrowIfNull(s);
        return Parse(s.AsSpan(), provider);
    }

    /// <summary>
    /// Parses a 40-character hexadecimal string into a <see cref="UInt160"/>.
    /// </summary>
    /// <param name="s">A span of characters containing a 40-character hex string.</param>
    /// <param name="provider">An optional format provider (unused).</param>
    /// <returns>The parsed <see cref="UInt160"/>.</returns>
    /// <exception cref="FormatException">Thrown when <paramref name="s"/> is not a valid 40-character hex string.</exception>
    public static UInt160 Parse(ReadOnlySpan<char> s, IFormatProvider? provider)
    {
        if (!TryParse(s, provider, out var result))
            throw new FormatException($"Invalid UInt160 hex string.");
        return result;
    }

    /// <summary>
    /// Tries to parse a 40-character hexadecimal span into a <see cref="UInt160"/>.
    /// </summary>
    /// <param name="s">A span of characters containing a 40-character hex string.</param>
    /// <param name="provider">An optional format provider (unused).</param>
    /// <param name="result">When this method returns <c>true</c>, contains the parsed value.</param>
    /// <returns><c>true</c> if parsing succeeded; otherwise <c>false</c>.</returns>
    public static bool TryParse(ReadOnlySpan<char> s, IFormatProvider? provider, out UInt160 result)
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

        result = new UInt160(bytes);
        return true;
    }

    /// <summary>
    /// Tries to parse a 40-character hexadecimal string into a <see cref="UInt160"/>.
    /// </summary>
    /// <param name="s">A 40-character hex string, or <c>null</c>.</param>
    /// <param name="provider">An optional format provider (unused).</param>
    /// <param name="result">When this method returns <c>true</c>, contains the parsed value.</param>
    /// <returns><c>true</c> if parsing succeeded; otherwise <c>false</c>.</returns>
    public static bool TryParse([NotNullWhen(true)] string? s, IFormatProvider? provider, out UInt160 result)
    {
        result = default;
        if (s is null) return false;
        return TryParse(s.AsSpan(), provider, out result);
    }

    /// <summary>
    /// Returns the hash value as a 40-character lowercase hexadecimal string.
    /// </summary>
    /// <returns>A 40-character lowercase hex string.</returns>
    public override string ToString() => ToString(null, null);

    /// <summary>
    /// Returns the hash value as a 40-character lowercase hexadecimal string.
    /// </summary>
    /// <param name="format">An optional format string (unused).</param>
    /// <param name="formatProvider">An optional format provider (unused).</param>
    /// <returns>A 40-character lowercase hex string.</returns>
    public string ToString(string? format, IFormatProvider? formatProvider)
    {
        Span<char> chars = stackalloc char[Size * 2];
        TryFormat(chars, out _, default, formatProvider);
        return new string(chars);
    }

    /// <summary>
    /// Tries to format the hash value as a 40-character lowercase hexadecimal string into <paramref name="destination"/>.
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
    public bool Equals(UInt160 other) =>
        _v0 == other._v0 && _v1 == other._v1 && _v2 == other._v2;

    /// <inheritdoc/>
    public override bool Equals([NotNullWhen(true)] object? obj) => obj is UInt160 other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode() => HashCode.Combine(_v0, _v1, _v2);

    /// <summary>Determines whether two <see cref="UInt160"/> values are equal.</summary>
    public static bool operator ==(UInt160 left, UInt160 right) => left.Equals(right);

    /// <summary>Determines whether two <see cref="UInt160"/> values are not equal.</summary>
    public static bool operator !=(UInt160 left, UInt160 right) => !left.Equals(right);

    /// <summary>
    /// Compares this hash value with another by byte order from the start.
    /// </summary>
    /// <param name="other">The other <see cref="UInt160"/> to compare to.</param>
    /// <returns>A negative value if this instance precedes <paramref name="other"/>,
    /// zero if they are equal, or a positive value if this instance follows <paramref name="other"/>.</returns>
    public int CompareTo(UInt160 other)
    {
        // Compare byte-by-byte from byte 0 using endian-swapped fields
        // to avoid span allocation. On little-endian, byte 0 is the LSB;
        // reversing endianness puts byte 0 at the MSB so numeric comparison works.
        int cmp;
        cmp = BinaryPrimitives.ReverseEndianness(_v0).CompareTo(BinaryPrimitives.ReverseEndianness(other._v0));
        if (cmp != 0) return cmp;
        cmp = BinaryPrimitives.ReverseEndianness(_v1).CompareTo(BinaryPrimitives.ReverseEndianness(other._v1));
        if (cmp != 0) return cmp;
        return BinaryPrimitives.ReverseEndianness(_v2).CompareTo(BinaryPrimitives.ReverseEndianness(other._v2));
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
