using System.Buffers.Binary;

namespace BtcSharp.Encodings;

/// <summary>
/// Bitcoin CompactSize (variable-length integer) encoding.
/// Used throughout the Bitcoin protocol to encode lengths and counts.
/// <para>
/// Format:
/// <list type="bullet">
///   <item>0x00-0xFC: 1 byte, value is the byte itself</item>
///   <item>0xFD: 3 bytes, next 2 bytes are the value (little-endian uint16)</item>
///   <item>0xFE: 5 bytes, next 4 bytes are the value (little-endian uint32)</item>
///   <item>0xFF: 9 bytes, next 8 bytes are the value (little-endian uint64)</item>
/// </list>
/// </para>
/// </summary>
public static class CompactSize
{
    /// <summary>
    /// Read a CompactSize value from a span, advancing the offset.
    /// </summary>
    /// <param name="data">The source data.</param>
    /// <param name="offset">
    /// The current read position. Advanced past the bytes consumed by this read.
    /// </param>
    /// <returns>The decoded value.</returns>
    /// <exception cref="FormatException">Thrown when there are not enough bytes remaining.</exception>
    public static ulong Read(ReadOnlySpan<byte> data, ref int offset)
    {
        if (offset >= data.Length)
            throw new FormatException("Unexpected end of data.");

        byte first = data[offset++];

        if (first < 0xFD)
            return first;

        if (first == 0xFD)
        {
            if (offset + 2 > data.Length) throw new FormatException("Unexpected end of data.");
            ushort val = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset));
            offset += 2;
            return val;
        }

        if (first == 0xFE)
        {
            if (offset + 4 > data.Length) throw new FormatException("Unexpected end of data.");
            uint val = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset));
            offset += 4;
            return val;
        }

        // 0xFF
        if (offset + 8 > data.Length) throw new FormatException("Unexpected end of data.");
        ulong val64 = BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(offset));
        offset += 8;
        return val64;
    }

    /// <summary>
    /// Write a CompactSize value to a span, returning the number of bytes written.
    /// </summary>
    /// <param name="output">The destination span (must be large enough; use <see cref="GetEncodedSize"/> to check).</param>
    /// <param name="value">The value to encode.</param>
    /// <returns>The number of bytes written (1, 3, 5, or 9).</returns>
    public static int Write(Span<byte> output, ulong value)
    {
        if (value < 0xFD)
        {
            output[0] = (byte)value;
            return 1;
        }

        if (value <= 0xFFFF)
        {
            output[0] = 0xFD;
            BinaryPrimitives.WriteUInt16LittleEndian(output.Slice(1), (ushort)value);
            return 3;
        }

        if (value <= 0xFFFFFFFF)
        {
            output[0] = 0xFE;
            BinaryPrimitives.WriteUInt32LittleEndian(output.Slice(1), (uint)value);
            return 5;
        }

        output[0] = 0xFF;
        BinaryPrimitives.WriteUInt64LittleEndian(output.Slice(1), value);
        return 9;
    }

    /// <summary>
    /// Get the number of bytes required to encode a value in CompactSize format.
    /// </summary>
    /// <param name="value">The value to encode.</param>
    /// <returns>The encoded size in bytes (1, 3, 5, or 9).</returns>
    public static int GetEncodedSize(ulong value) =>
        value < 0xFD ? 1 :
        value <= 0xFFFF ? 3 :
        value <= 0xFFFFFFFF ? 5 : 9;

    /// <summary>
    /// Try to read a CompactSize value from a span, advancing the offset.
    /// </summary>
    /// <param name="data">The source data.</param>
    /// <param name="offset">The current read position. Advanced past the bytes consumed on success.</param>
    /// <param name="value">When this method returns true, contains the decoded value.</param>
    /// <returns><c>true</c> if a valid CompactSize value was read; <c>false</c> if there are not enough bytes.</returns>
    public static bool TryRead(ReadOnlySpan<byte> data, ref int offset, out ulong value)
    {
        value = 0;
        if (offset >= data.Length)
            return false;

        byte first = data[offset];

        if (first < 0xFD)
        {
            value = first;
            offset++;
            return true;
        }

        if (first == 0xFD)
        {
            if (offset + 3 > data.Length) return false;
            value = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset + 1));
            offset += 3;
            return true;
        }

        if (first == 0xFE)
        {
            if (offset + 5 > data.Length) return false;
            value = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset + 1));
            offset += 5;
            return true;
        }

        // 0xFF
        if (offset + 9 > data.Length) return false;
        value = BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(offset + 1));
        offset += 9;
        return true;
    }
}
