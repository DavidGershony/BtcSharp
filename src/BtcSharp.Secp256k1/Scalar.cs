// Copyright (c) BtcSharp contributors
// Ported from libsecp256k1 (MIT/Apache-2.0) via NBitcoin.Secp256k1
// 8x32-bit limb representation, little-endian limb order

using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace BtcSharp.Secp256k1
{
    /// <summary>
    /// A 256-bit scalar value modulo the secp256k1 group order N.
    /// Uses an 8x32-bit limb representation in little-endian limb order.
    /// All arithmetic is performed modulo N and is constant-time for secret scalar operations.
    /// </summary>
    public readonly struct Scalar : IEquatable<Scalar>
    {
        // ----------------------------------------------------------------
        // Fields: 8 x 32-bit unsigned limbs, little-endian order
        // (d0 = least-significant limb, d7 = most-significant limb)
        // ----------------------------------------------------------------

        /// <summary>Limb 0 (least significant 32 bits).</summary>
        public readonly uint d0;
        /// <summary>Limb 1.</summary>
        public readonly uint d1;
        /// <summary>Limb 2.</summary>
        public readonly uint d2;
        /// <summary>Limb 3.</summary>
        public readonly uint d3;
        /// <summary>Limb 4.</summary>
        public readonly uint d4;
        /// <summary>Limb 5.</summary>
        public readonly uint d5;
        /// <summary>Limb 6.</summary>
        public readonly uint d6;
        /// <summary>Limb 7 (most significant 32 bits).</summary>
        public readonly uint d7;

        // ----------------------------------------------------------------
        // secp256k1 group order N
        // N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        // Stored as 8 x 32-bit limbs in little-endian limb order.
        // ----------------------------------------------------------------

        internal const uint SECP256K1_N_0 = 0xD0364141u;
        internal const uint SECP256K1_N_1 = 0xBFD25E8Cu;
        internal const uint SECP256K1_N_2 = 0xAF48A03Bu;
        internal const uint SECP256K1_N_3 = 0xBAAEDCE6u;
        internal const uint SECP256K1_N_4 = 0xFFFFFFFEu;
        internal const uint SECP256K1_N_5 = 0xFFFFFFFFu;
        internal const uint SECP256K1_N_6 = 0xFFFFFFFFu;
        internal const uint SECP256K1_N_7 = 0xFFFFFFFFu;

        // ----------------------------------------------------------------
        // N/2 (half the group order) for IsHigh check
        // N/2 = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
        // ----------------------------------------------------------------

        internal const uint SECP256K1_N_H_0 = 0x681B20A0u;
        internal const uint SECP256K1_N_H_1 = 0xDFE92F46u;
        internal const uint SECP256K1_N_H_2 = 0x57A4501Du;
        internal const uint SECP256K1_N_H_3 = 0x5D576E73u;
        internal const uint SECP256K1_N_H_4 = 0xFFFFFFFFu;
        internal const uint SECP256K1_N_H_5 = 0xFFFFFFFFu;
        internal const uint SECP256K1_N_H_6 = 0xFFFFFFFFu;
        internal const uint SECP256K1_N_H_7 = 0x7FFFFFFFu;

        // ----------------------------------------------------------------
        // 2^256 - N (the "complement"), used for reduction.
        // 2^256 - N = 0x14551231950B75FC4402DA1732FC9BEBF
        // ----------------------------------------------------------------

        internal const uint SECP256K1_N_C_0 = 0x2FC9BEBFu;
        internal const uint SECP256K1_N_C_1 = 0x402DA173u;
        internal const uint SECP256K1_N_C_2 = 0x50B75FC4u;
        internal const uint SECP256K1_N_C_3 = 0x45512319u;
        internal const uint SECP256K1_N_C_4 = 0x1u;

        // ----------------------------------------------------------------
        // Well-known constants
        // ----------------------------------------------------------------

        /// <summary>The scalar value zero.</summary>
        public static readonly Scalar Zero = new Scalar(0, 0, 0, 0, 0, 0, 0, 0);

        /// <summary>The scalar value one.</summary>
        public static readonly Scalar One = new Scalar(1, 0, 0, 0, 0, 0, 0, 0);

        // ----------------------------------------------------------------
        // Constructor
        // ----------------------------------------------------------------

        /// <summary>
        /// Creates a scalar from 8 unsigned 32-bit limbs in little-endian limb order.
        /// </summary>
        /// <param name="d0">Limb 0 (least significant).</param>
        /// <param name="d1">Limb 1.</param>
        /// <param name="d2">Limb 2.</param>
        /// <param name="d3">Limb 3.</param>
        /// <param name="d4">Limb 4.</param>
        /// <param name="d5">Limb 5.</param>
        /// <param name="d6">Limb 6.</param>
        /// <param name="d7">Limb 7 (most significant).</param>
        public Scalar(uint d0, uint d1, uint d2, uint d3, uint d4, uint d5, uint d6, uint d7)
        {
            this.d0 = d0;
            this.d1 = d1;
            this.d2 = d2;
            this.d3 = d3;
            this.d4 = d4;
            this.d5 = d5;
            this.d6 = d6;
            this.d7 = d7;
        }

        // ----------------------------------------------------------------
        // Properties
        // ----------------------------------------------------------------

        /// <summary>Returns true if this scalar is zero.</summary>
        public bool IsZero
        {
            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            get => (d0 | d1 | d2 | d3 | d4 | d5 | d6 | d7) == 0;
        }

        /// <summary>Returns true if this scalar is one.</summary>
        public bool IsOne
        {
            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            get => d0 == 1 && (d1 | d2 | d3 | d4 | d5 | d6 | d7) == 0;
        }

        /// <summary>
        /// Returns 1 if this scalar is even, 0 if odd.
        /// </summary>
        public int IsEven
        {
            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            get => (d0 & 1) == 0 ? 1 : 0;
        }

        /// <summary>
        /// Returns true if this scalar is greater than N/2 (the half group order).
        /// Used for low-S normalization in ECDSA signatures.
        /// </summary>
        public bool IsHigh
        {
            get
            {
                bool yes = false;
                bool no = false;
                no |= (d7 < SECP256K1_N_H_7);
                yes |= (d7 > SECP256K1_N_H_7) & !no;
                no |= (d6 < SECP256K1_N_H_6) & !yes;
                yes |= (d6 > SECP256K1_N_H_6) & !no;
                no |= (d5 < SECP256K1_N_H_5) & !yes;
                yes |= (d5 > SECP256K1_N_H_5) & !no;
                no |= (d4 < SECP256K1_N_H_4) & !yes;
                yes |= (d4 > SECP256K1_N_H_4) & !no;
                no |= (d3 < SECP256K1_N_H_3) & !yes;
                yes |= (d3 > SECP256K1_N_H_3) & !no;
                no |= (d2 < SECP256K1_N_H_2) & !yes;
                yes |= (d2 > SECP256K1_N_H_2) & !no;
                no |= (d1 < SECP256K1_N_H_1) & !yes;
                yes |= (d1 > SECP256K1_N_H_1) & !no;
                yes |= (d0 > SECP256K1_N_H_0) & !no;
                return yes;
            }
        }

        /// <summary>
        /// Returns true if this scalar is greater than or equal to the group order N.
        /// A properly reduced scalar should never overflow.
        /// </summary>
        public bool IsOverflow
        {
            get
            {
                bool yes = false;
                bool no = false;
                no |= (d7 < SECP256K1_N_7);
                no |= (d6 < SECP256K1_N_6) & !yes;
                no |= (d5 < SECP256K1_N_5) & !yes;
                no |= (d4 < SECP256K1_N_4) & !yes;
                yes |= (d4 > SECP256K1_N_4) & !no;
                no |= (d3 < SECP256K1_N_3) & !yes;
                yes |= (d3 > SECP256K1_N_3) & !no;
                no |= (d2 < SECP256K1_N_2) & !yes;
                yes |= (d2 > SECP256K1_N_2) & !no;
                no |= (d1 < SECP256K1_N_1) & !yes;
                yes |= (d1 > SECP256K1_N_1) & !no;
                yes |= (d0 >= SECP256K1_N_0) & !no;
                return yes;
            }
        }

        // ----------------------------------------------------------------
        // Bit extraction
        // ----------------------------------------------------------------

        /// <summary>
        /// Extracts <paramref name="count"/> bits starting at bit position <paramref name="offset"/>.
        /// Constant-time. The result is in the range [0, 2^count - 1].
        /// </summary>
        /// <param name="offset">The bit offset (0 = least significant bit).</param>
        /// <param name="count">The number of bits to extract (must be &lt;= 32).</param>
        /// <returns>The extracted bits as an integer.</returns>
        public int GetBits(int offset, int count)
        {
            Debug.Assert(offset >= 0);
            Debug.Assert(count >= 0);
            Debug.Assert((offset + count - 1) >> 5 == offset >> 5); // must not cross a limb boundary
            return (int)((GetLimb(offset >> 5) >> (offset & 0x1F)) & ((1u << count) - 1));
        }

        /// <summary>
        /// Extracts <paramref name="count"/> bits starting at bit position <paramref name="offset"/>.
        /// Variable-time version - may cross a limb boundary.
        /// Use only for non-secret data.
        /// </summary>
        /// <param name="offset">The bit offset (0 = least significant bit).</param>
        /// <param name="count">The number of bits to extract (must be &lt;= 32).</param>
        /// <returns>The extracted bits as an integer.</returns>
        public int GetBitsVariable(int offset, int count)
        {
            Debug.Assert(offset >= 0);
            Debug.Assert(count >= 0 && count <= 32);
            Debug.Assert(offset + count <= 256);
            if ((offset + count - 1) >> 5 == offset >> 5)
            {
                return (int)((GetLimb(offset >> 5) >> (offset & 0x1F)) & ((1u << count) - 1));
            }
            else
            {
                Debug.Assert((offset >> 5) + 1 < 8);
                return (int)(((GetLimb(offset >> 5) >> (offset & 0x1F))
                    | (GetLimb((offset >> 5) + 1) << (32 - (offset & 0x1F))))
                    & ((1u << count) - 1));
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private uint GetLimb(int index)
        {
            return index switch
            {
                0 => d0,
                1 => d1,
                2 => d2,
                3 => d3,
                4 => d4,
                5 => d5,
                6 => d6,
                7 => d7,
                _ => 0
            };
        }

        // ----------------------------------------------------------------
        // Serialization
        // ----------------------------------------------------------------

        /// <summary>
        /// Creates a scalar from 32 big-endian bytes, reducing modulo N if necessary.
        /// </summary>
        /// <param name="bytes">Exactly 32 bytes in big-endian byte order.</param>
        /// <param name="overflow">Set to 1 if the input was &gt;= N and was reduced, 0 otherwise.</param>
        /// <returns>The resulting scalar, reduced mod N.</returns>
        public static Scalar Create(ReadOnlySpan<byte> bytes, out int overflow)
        {
            Debug.Assert(bytes.Length == 32);

            uint r0 = (uint)bytes[31] | ((uint)bytes[30] << 8) | ((uint)bytes[29] << 16) | ((uint)bytes[28] << 24);
            uint r1 = (uint)bytes[27] | ((uint)bytes[26] << 8) | ((uint)bytes[25] << 16) | ((uint)bytes[24] << 24);
            uint r2 = (uint)bytes[23] | ((uint)bytes[22] << 8) | ((uint)bytes[21] << 16) | ((uint)bytes[20] << 24);
            uint r3 = (uint)bytes[19] | ((uint)bytes[18] << 8) | ((uint)bytes[17] << 16) | ((uint)bytes[16] << 24);
            uint r4 = (uint)bytes[15] | ((uint)bytes[14] << 8) | ((uint)bytes[13] << 16) | ((uint)bytes[12] << 24);
            uint r5 = (uint)bytes[11] | ((uint)bytes[10] << 8) | ((uint)bytes[9] << 16) | ((uint)bytes[8] << 24);
            uint r6 = (uint)bytes[7] | ((uint)bytes[6] << 8) | ((uint)bytes[5] << 16) | ((uint)bytes[4] << 24);
            uint r7 = (uint)bytes[3] | ((uint)bytes[2] << 8) | ((uint)bytes[1] << 16) | ((uint)bytes[0] << 24);

            var r = new Scalar(r0, r1, r2, r3, r4, r5, r6, r7);
            overflow = r.CheckOverflow();
            r = r.Reduce(overflow);
            return r;
        }

        /// <summary>
        /// Tries to create a scalar from 32 big-endian bytes.
        /// Returns false if the value is &gt;= N (overflow).
        /// </summary>
        /// <param name="bytes">Exactly 32 bytes in big-endian byte order.</param>
        /// <param name="scalar">The resulting scalar if successful.</param>
        /// <returns>True if the value was in range [0, N), false otherwise.</returns>
        public static bool TryCreate(ReadOnlySpan<byte> bytes, out Scalar scalar)
        {
            scalar = Create(bytes, out int overflow);
            if (overflow != 0)
            {
                scalar = Zero;
                return false;
            }
            return true;
        }

        /// <summary>
        /// Writes this scalar as 32 big-endian bytes to the given span.
        /// </summary>
        /// <param name="output">A span of at least 32 bytes to receive the output.</param>
        public void WriteTo(Span<byte> output)
        {
            Debug.Assert(output.Length >= 32);
            output[0] = (byte)(d7 >> 24); output[1] = (byte)(d7 >> 16); output[2] = (byte)(d7 >> 8); output[3] = (byte)d7;
            output[4] = (byte)(d6 >> 24); output[5] = (byte)(d6 >> 16); output[6] = (byte)(d6 >> 8); output[7] = (byte)d6;
            output[8] = (byte)(d5 >> 24); output[9] = (byte)(d5 >> 16); output[10] = (byte)(d5 >> 8); output[11] = (byte)d5;
            output[12] = (byte)(d4 >> 24); output[13] = (byte)(d4 >> 16); output[14] = (byte)(d4 >> 8); output[15] = (byte)d4;
            output[16] = (byte)(d3 >> 24); output[17] = (byte)(d3 >> 16); output[18] = (byte)(d3 >> 8); output[19] = (byte)d3;
            output[20] = (byte)(d2 >> 24); output[21] = (byte)(d2 >> 16); output[22] = (byte)(d2 >> 8); output[23] = (byte)d2;
            output[24] = (byte)(d1 >> 24); output[25] = (byte)(d1 >> 16); output[26] = (byte)(d1 >> 8); output[27] = (byte)d1;
            output[28] = (byte)(d0 >> 24); output[29] = (byte)(d0 >> 16); output[30] = (byte)(d0 >> 8); output[31] = (byte)d0;
        }

        /// <summary>
        /// Returns this scalar as a 32-byte big-endian array.
        /// </summary>
        /// <returns>A new 32-byte array.</returns>
        public byte[] ToBytes()
        {
            var result = new byte[32];
            WriteTo(result);
            return result;
        }

        // ----------------------------------------------------------------
        // Internal helpers: overflow check and reduction
        // ----------------------------------------------------------------

        /// <summary>
        /// Returns 1 if this scalar >= N, 0 otherwise. Constant-time.
        /// </summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal int CheckOverflow()
        {
            bool yes = false;
            bool no = false;
            no |= (d7 < SECP256K1_N_7);
            no |= (d6 < SECP256K1_N_6) & !yes;
            no |= (d5 < SECP256K1_N_5) & !yes;
            no |= (d4 < SECP256K1_N_4) & !yes;
            yes |= (d4 > SECP256K1_N_4) & !no;
            no |= (d3 < SECP256K1_N_3) & !yes;
            yes |= (d3 > SECP256K1_N_3) & !no;
            no |= (d2 < SECP256K1_N_2) & !yes;
            yes |= (d2 > SECP256K1_N_2) & !no;
            no |= (d1 < SECP256K1_N_1) & !yes;
            yes |= (d1 > SECP256K1_N_1) & !no;
            yes |= (d0 >= SECP256K1_N_0) & !no;
            return yes ? 1 : 0;
        }

        /// <summary>
        /// Subtracts N from this scalar if <paramref name="overflow"/> is nonzero. Constant-time.
        /// Adds (2^256 - N) * overflow to this value, which is equivalent to subtracting N when
        /// the carry out (2^256) is discarded.
        /// </summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal Scalar Reduce(int overflow)
        {
            Debug.Assert(overflow == 0 || overflow == 1);
            ulong t;
            unchecked
            {
                t = (ulong)d0 + (ulong)(SECP256K1_N_C_0 & (uint)-(long)overflow);
                uint r0 = (uint)t; t >>= 32;
                t += (ulong)d1 + (ulong)(SECP256K1_N_C_1 & (uint)-(long)overflow);
                uint r1 = (uint)t; t >>= 32;
                t += (ulong)d2 + (ulong)(SECP256K1_N_C_2 & (uint)-(long)overflow);
                uint r2 = (uint)t; t >>= 32;
                t += (ulong)d3 + (ulong)(SECP256K1_N_C_3 & (uint)-(long)overflow);
                uint r3 = (uint)t; t >>= 32;
                t += (ulong)d4 + (ulong)(SECP256K1_N_C_4 & (uint)-(long)overflow);
                uint r4 = (uint)t; t >>= 32;
                t += d5;
                uint r5 = (uint)t; t >>= 32;
                t += d6;
                uint r6 = (uint)t; t >>= 32;
                t += d7;
                uint r7 = (uint)t;
                return new Scalar(r0, r1, r2, r3, r4, r5, r6, r7);
            }
        }

        // ----------------------------------------------------------------
        // Arithmetic: Addition
        // ----------------------------------------------------------------

        /// <summary>
        /// Adds another scalar to this one modulo N.
        /// </summary>
        /// <param name="other">The scalar to add.</param>
        /// <param name="overflow">Set to 1 if the unreduced sum was &gt;= N, 0 otherwise.</param>
        /// <returns>The sum reduced modulo N.</returns>
        public Scalar Add(in Scalar other, out int overflow)
        {
            unchecked
            {
                ulong t = (ulong)d0 + other.d0;
                uint r0 = (uint)t; t >>= 32;
                t += (ulong)d1 + other.d1;
                uint r1 = (uint)t; t >>= 32;
                t += (ulong)d2 + other.d2;
                uint r2 = (uint)t; t >>= 32;
                t += (ulong)d3 + other.d3;
                uint r3 = (uint)t; t >>= 32;
                t += (ulong)d4 + other.d4;
                uint r4 = (uint)t; t >>= 32;
                t += (ulong)d5 + other.d5;
                uint r5 = (uint)t; t >>= 32;
                t += (ulong)d6 + other.d6;
                uint r6 = (uint)t; t >>= 32;
                t += (ulong)d7 + other.d7;
                uint r7 = (uint)t; t >>= 32;

                var result = new Scalar(r0, r1, r2, r3, r4, r5, r6, r7);
                int over = result.CheckOverflow();
                overflow = over | (int)t;
                result = result.Reduce(overflow);
                return result;
            }
        }

        // ----------------------------------------------------------------
        // Arithmetic: Conditional add bit
        // ----------------------------------------------------------------

        /// <summary>
        /// Conditionally adds 2^<paramref name="bit"/> to this scalar.
        /// </summary>
        /// <param name="bit">The bit position to add (must be &lt; 256).</param>
        /// <param name="flag">If nonzero, performs the addition; otherwise returns the original value.</param>
        /// <returns>The result of the conditional addition.</returns>
        public Scalar CAddBit(uint bit, int flag)
        {
            Debug.Assert(bit < 256);
            uint d0 = this.d0, d1 = this.d1, d2 = this.d2, d3 = this.d3;
            uint d4 = this.d4, d5 = this.d5, d6 = this.d6, d7 = this.d7;

            unchecked
            {
                ulong t = (ulong)(flag != 0 ? 1u : 0u) << (int)(bit & 0x1F);
                int limbIndex = (int)(bit >> 5);

                if (limbIndex == 0) { t += d0; d0 = (uint)t; t >>= 32; limbIndex++; } else goto skip1;
                if (limbIndex == 1) { t += d1; d1 = (uint)t; t >>= 32; limbIndex++; } else goto skip2;
                if (limbIndex == 2) { t += d2; d2 = (uint)t; t >>= 32; limbIndex++; } else goto skip3;
                if (limbIndex == 3) { t += d3; d3 = (uint)t; t >>= 32; limbIndex++; } else goto skip4;
                if (limbIndex == 4) { t += d4; d4 = (uint)t; t >>= 32; limbIndex++; } else goto skip5;
                if (limbIndex == 5) { t += d5; d5 = (uint)t; t >>= 32; limbIndex++; } else goto skip6;
                if (limbIndex == 6) { t += d6; d6 = (uint)t; t >>= 32; limbIndex++; } else goto skip7;
                if (limbIndex == 7) { t += d7; d7 = (uint)t; }
                goto done;

                skip1:
                if (limbIndex == 1) { t += d1; d1 = (uint)t; t >>= 32; } else goto skip2;
                t += d2; d2 = (uint)t; t >>= 32;
                t += d3; d3 = (uint)t; t >>= 32;
                t += d4; d4 = (uint)t; t >>= 32;
                t += d5; d5 = (uint)t; t >>= 32;
                t += d6; d6 = (uint)t; t >>= 32;
                t += d7; d7 = (uint)t;
                goto done;

                skip2:
                if (limbIndex == 2) { t += d2; d2 = (uint)t; t >>= 32; } else goto skip3;
                t += d3; d3 = (uint)t; t >>= 32;
                t += d4; d4 = (uint)t; t >>= 32;
                t += d5; d5 = (uint)t; t >>= 32;
                t += d6; d6 = (uint)t; t >>= 32;
                t += d7; d7 = (uint)t;
                goto done;

                skip3:
                if (limbIndex == 3) { t += d3; d3 = (uint)t; t >>= 32; } else goto skip4;
                t += d4; d4 = (uint)t; t >>= 32;
                t += d5; d5 = (uint)t; t >>= 32;
                t += d6; d6 = (uint)t; t >>= 32;
                t += d7; d7 = (uint)t;
                goto done;

                skip4:
                if (limbIndex == 4) { t += d4; d4 = (uint)t; t >>= 32; } else goto skip5;
                t += d5; d5 = (uint)t; t >>= 32;
                t += d6; d6 = (uint)t; t >>= 32;
                t += d7; d7 = (uint)t;
                goto done;

                skip5:
                if (limbIndex == 5) { t += d5; d5 = (uint)t; t >>= 32; } else goto skip6;
                t += d6; d6 = (uint)t; t >>= 32;
                t += d7; d7 = (uint)t;
                goto done;

                skip6:
                if (limbIndex == 6) { t += d6; d6 = (uint)t; t >>= 32; } else goto skip7;
                t += d7; d7 = (uint)t;
                goto done;

                skip7:
                t += d7; d7 = (uint)t;

                done:
                return new Scalar(d0, d1, d2, d3, d4, d5, d6, d7);
            }
        }

        // ----------------------------------------------------------------
        // Arithmetic: Negation
        // ----------------------------------------------------------------

        /// <summary>
        /// Returns the additive inverse of this scalar modulo N.
        /// If this scalar is zero, returns zero.
        /// </summary>
        /// <returns>N - this, or zero if this is zero.</returns>
        public Scalar Negate()
        {
            uint nonzero = 0xFFFFFFFFu * (uint)(IsZero ? 0 : 1);
            unchecked
            {
                ulong t = (ulong)(~d0) + SECP256K1_N_0 + 1;
                uint r0 = (uint)(t & nonzero); t >>= 32;
                t += (ulong)(~d1) + SECP256K1_N_1;
                uint r1 = (uint)(t & nonzero); t >>= 32;
                t += (ulong)(~d2) + SECP256K1_N_2;
                uint r2 = (uint)(t & nonzero); t >>= 32;
                t += (ulong)(~d3) + SECP256K1_N_3;
                uint r3 = (uint)(t & nonzero); t >>= 32;
                t += (ulong)(~d4) + SECP256K1_N_4;
                uint r4 = (uint)(t & nonzero); t >>= 32;
                t += (ulong)(~d5) + SECP256K1_N_5;
                uint r5 = (uint)(t & nonzero); t >>= 32;
                t += (ulong)(~d6) + SECP256K1_N_6;
                uint r6 = (uint)(t & nonzero); t >>= 32;
                t += (ulong)(~d7) + SECP256K1_N_7;
                uint r7 = (uint)(t & nonzero);
                return new Scalar(r0, r1, r2, r3, r4, r5, r6, r7);
            }
        }

        // ----------------------------------------------------------------
        // Arithmetic: Half (divide by 2 mod N)
        // ----------------------------------------------------------------

        /// <summary>
        /// Returns this scalar divided by 2, modulo N.
        /// If odd, adds N first to make even, then shifts right by one.
        /// </summary>
        /// <returns>this / 2 mod N.</returns>
        public Scalar Half()
        {
            unchecked
            {
                uint mask = 0u - (d0 & 1u);
                ulong t = (ulong)(SECP256K1_N_0 & mask) + d0;
                uint r0 = (uint)t; t >>= 32;
                t += (ulong)(SECP256K1_N_1 & mask) + d1;
                uint r1 = (uint)t; t >>= 32;
                t += (ulong)(SECP256K1_N_2 & mask) + d2;
                uint r2 = (uint)t; t >>= 32;
                t += (ulong)(SECP256K1_N_3 & mask) + d3;
                uint r3 = (uint)t; t >>= 32;
                t += (ulong)(SECP256K1_N_4 & mask) + d4;
                uint r4 = (uint)t; t >>= 32;
                t += (ulong)(SECP256K1_N_5 & mask) + d5;
                uint r5 = (uint)t; t >>= 32;
                t += (ulong)(SECP256K1_N_6 & mask) + d6;
                uint r6 = (uint)t; t >>= 32;
                t += (ulong)(SECP256K1_N_7 & mask) + d7;
                uint r7 = (uint)t;
                uint highBit = (uint)(t >> 32);

                // Right shift by 1
                r0 = (r0 >> 1) | (r1 << 31);
                r1 = (r1 >> 1) | (r2 << 31);
                r2 = (r2 >> 1) | (r3 << 31);
                r3 = (r3 >> 1) | (r4 << 31);
                r4 = (r4 >> 1) | (r5 << 31);
                r5 = (r5 >> 1) | (r6 << 31);
                r6 = (r6 >> 1) | (r7 << 31);
                r7 = (r7 >> 1) | (highBit << 31);

                return new Scalar(r0, r1, r2, r3, r4, r5, r6, r7);
            }
        }

        // ----------------------------------------------------------------
        // Arithmetic: Multiplication
        // ----------------------------------------------------------------

        /// <summary>
        /// Multiplies this scalar by <paramref name="other"/> modulo N.
        /// Uses schoolbook multiply followed by Barrett-like reduction.
        /// </summary>
        /// <param name="other">The scalar to multiply by.</param>
        /// <returns>The product modulo N.</returns>
        public Scalar Multiply(in Scalar other)
        {
            Span<uint> l = stackalloc uint[16];
            Mul512(in this, in other, l);
            Reduce512(l, out Scalar result);
            return result;
        }

        /// <summary>
        /// Squares this scalar modulo N.
        /// </summary>
        /// <returns>this^2 mod N.</returns>
        public Scalar Sqr()
        {
            return Multiply(in this);
        }

        /// <summary>
        /// Performs schoolbook multiplication of two 256-bit scalars, producing a 512-bit result in 16 limbs.
        /// </summary>
        private static void Mul512(in Scalar a, in Scalar b, Span<uint> l)
        {
            unchecked
            {
                l.Slice(0, 16).Clear();

                Span<uint> aa = stackalloc uint[8];
                aa[0] = a.d0; aa[1] = a.d1; aa[2] = a.d2; aa[3] = a.d3;
                aa[4] = a.d4; aa[5] = a.d5; aa[6] = a.d6; aa[7] = a.d7;

                Span<uint> bb = stackalloc uint[8];
                bb[0] = b.d0; bb[1] = b.d1; bb[2] = b.d2; bb[3] = b.d3;
                bb[4] = b.d4; bb[5] = b.d5; bb[6] = b.d6; bb[7] = b.d7;

                for (int i = 0; i < 8; i++)
                {
                    ulong carry = 0;
                    for (int j = 0; j < 8; j++)
                    {
                        carry += (ulong)aa[i] * bb[j] + l[i + j];
                        l[i + j] = (uint)carry;
                        carry >>= 32;
                    }
                    l[i + 8] = (uint)carry;
                }
            }
        }

        // ----------------------------------------------------------------
        // Arithmetic: Reduce512
        // ----------------------------------------------------------------

        /// <summary>
        /// Reduces a 512-bit number (16 x 32-bit limbs) modulo the secp256k1 group order N.
        /// Uses the identity 2^256 ≡ N_C (mod N) to iteratively fold the high half.
        /// </summary>
        /// <param name="limbs">16 limbs representing a 512-bit number in little-endian limb order.</param>
        /// <param name="result">The reduced scalar.</param>
        public static void Reduce512(ReadOnlySpan<uint> limbs, out Scalar result)
        {
            unchecked
            {
                // Working buffer: copy the 512-bit input
                Span<uint> r = stackalloc uint[16];
                limbs.Slice(0, 16).CopyTo(r);

                Span<uint> temp = stackalloc uint[16];

                // Repeatedly fold: replace r[8..15] * 2^256 with r[8..15] * N_C
                // Each round reduces the bit-width significantly:
                //   Round 1: 512 -> ~385 bits
                //   Round 2: ~385 -> ~258 bits
                //   Round 3: ~258 -> ~256 bits (if needed)
                for (int round = 0; round < 3; round++)
                {
                    // Check if high limbs are all zero
                    bool anyHigh = false;
                    for (int i = 8; i < 16; i++)
                    {
                        if (r[i] != 0) { anyHigh = true; break; }
                    }
                    if (!anyHigh) break;

                    // Compute temp = r[8..15] * N_C using schoolbook multiplication
                    temp.Clear();
                    for (int i = 0; i < 8; i++)
                    {
                        uint n = r[8 + i];
                        if (n == 0) continue;

                        ulong carry = 0;
                        carry += (ulong)n * SECP256K1_N_C_0 + temp[i];
                        temp[i] = (uint)carry; carry >>= 32;
                        carry += (ulong)n * SECP256K1_N_C_1 + temp[i + 1];
                        temp[i + 1] = (uint)carry; carry >>= 32;
                        carry += (ulong)n * SECP256K1_N_C_2 + temp[i + 2];
                        temp[i + 2] = (uint)carry; carry >>= 32;
                        carry += (ulong)n * SECP256K1_N_C_3 + temp[i + 3];
                        temp[i + 3] = (uint)carry; carry >>= 32;
                        carry += (ulong)n * SECP256K1_N_C_4 + temp[i + 4];
                        temp[i + 4] = (uint)carry; carry >>= 32;
                        for (int k = i + 5; carry > 0 && k < 16; k++)
                        {
                            carry += temp[k];
                            temp[k] = (uint)carry;
                            carry >>= 32;
                        }
                    }

                    // r = r[0..7] + temp (high limbs consumed by the multiplication)
                    // Clear high limbs first since they've been folded into temp
                    for (int i = 8; i < 16; i++) r[i] = 0;

                    ulong c = 0;
                    for (int i = 0; i < 16; i++)
                    {
                        c += (ulong)r[i] + temp[i];
                        r[i] = (uint)c;
                        c >>= 32;
                    }
                }

                var s = new Scalar(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]);
                int over = s.CheckOverflow();
                result = s.Reduce(over);
            }
        }

        // ----------------------------------------------------------------
        // Arithmetic: Modular Inverse
        // ----------------------------------------------------------------

        /// <summary>
        /// Computes the modular multiplicative inverse of this scalar modulo N,
        /// using Fermat's little theorem: x^(-1) = x^(N-2) mod N.
        /// The exponentiation uses an addition chain with a precomputed nibble table.
        /// Returns zero if the input is zero.
        /// </summary>
        /// <returns>this^(-1) mod N.</returns>
        public Scalar Inverse()
        {
            // Compute x^(N-2) mod N using an addition chain.
            // N = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
            // N-2 = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD036413F
            //
            // The top 128 bits of N-2:
            // FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE = 2^128 - 2 = 127 ones followed by a 0
            //
            // The bottom 128 bits of N-2:
            // BAAEDCE6AF48A03BBFD25E8CD036413F

            Scalar x1 = this;

            // Build up powers: x^(2^k - 1) for k = 2, 3, 6, 8, 14, 28, 56, 112, 126
            // These are "all-ones" in the exponent for k consecutive bits.

            // x_10 = x^(2^2 - 1) = x^3
            Scalar x_10 = x1.Sqr();               // x^2
            x_10 = x_10.Multiply(in x1);           // x^3

            // x_11 = x^(2^3 - 1) = x^7
            Scalar x_11 = x_10.Sqr();              // x^6
            x_11 = x_11.Multiply(in x1);           // x^7

            // x_110 = x^(2^6 - 1) = x^63
            Scalar x_110 = x_11;
            for (int i = 0; i < 3; i++) x_110 = x_110.Sqr();
            x_110 = x_110.Multiply(in x_11);       // x^63

            // x_1000 = x^(2^8 - 1) = x^255
            Scalar x_1000 = x_110;
            for (int i = 0; i < 2; i++) x_1000 = x_1000.Sqr();
            x_1000 = x_1000.Multiply(in x_10);     // x^255

            // x_1110 = x^(2^14 - 1) = x^16383
            Scalar x_1110 = x_1000;
            for (int i = 0; i < 6; i++) x_1110 = x_1110.Sqr();
            x_1110 = x_1110.Multiply(in x_110);

            // x_11100 = x^(2^28 - 1)
            Scalar x_11100 = x_1110;
            for (int i = 0; i < 14; i++) x_11100 = x_11100.Sqr();
            x_11100 = x_11100.Multiply(in x_1110);

            // x_111000 = x^(2^56 - 1)
            Scalar x_111000 = x_11100;
            for (int i = 0; i < 28; i++) x_111000 = x_111000.Sqr();
            x_111000 = x_111000.Multiply(in x_11100);

            // x_1110000 = x^(2^112 - 1)
            Scalar x_1110000 = x_111000;
            for (int i = 0; i < 56; i++) x_1110000 = x_1110000.Sqr();
            x_1110000 = x_1110000.Multiply(in x_111000);

            // x_1111110 = x^(2^126 - 1)
            Scalar x_1111110 = x_1110000;
            for (int i = 0; i < 14; i++) x_1111110 = x_1111110.Sqr();
            x_1111110 = x_1111110.Multiply(in x_1110);

            // Build x^(2^128 - 2), the top 128 bits of N-2.
            // 2^128 - 2 = (2^127 - 1) * 2
            // 2^127 - 1 = (2^126 - 1) * 2 + 1
            Scalar acc = x_1111110;
            acc = acc.Sqr();
            acc = acc.Multiply(in x1);  // x^(2^127 - 1)
            acc = acc.Sqr();            // x^(2^128 - 2)

            // Now handle the bottom 128 bits of N-2 using a precomputed nibble table.
            // Precompute x^1 through x^15 from scratch (literal powers, not chain notation).
            Scalar[] tab = new Scalar[16];
            tab[0] = One;
            tab[1] = x1;
            tab[2] = x1.Sqr();                         // x^2
            tab[3] = tab[2].Multiply(in x1);            // x^3
            tab[4] = tab[2].Sqr();                      // x^4
            tab[5] = tab[4].Multiply(in x1);            // x^5
            tab[6] = tab[3].Sqr();                      // x^6
            tab[7] = tab[6].Multiply(in x1);            // x^7
            tab[8] = tab[4].Sqr();                      // x^8
            tab[9] = tab[8].Multiply(in x1);            // x^9
            tab[10] = tab[5].Sqr();                     // x^10
            tab[11] = tab[10].Multiply(in x1);          // x^11
            tab[12] = tab[6].Sqr();                     // x^12
            tab[13] = tab[12].Multiply(in x1);          // x^13
            tab[14] = tab[7].Sqr();                     // x^14
            tab[15] = tab[14].Multiply(in x1);          // x^15

            // Lower 128 bits of N-2 as nibbles (MSB first):
            // 0xBAAEDCE6AF48A03BBFD25E8CD036413F
            //
            // B A A E  D C E 6  A F 4 8  A 0 3 B  B F D 2  5 E 8 C  D 0 3 6  4 1 3 F
            ReadOnlySpan<byte> nibbles = stackalloc byte[]
            {
                0xB, 0xA, 0xA, 0xE, 0xD, 0xC, 0xE, 0x6,
                0xA, 0xF, 0x4, 0x8, 0xA, 0x0, 0x3, 0xB,
                0xB, 0xF, 0xD, 0x2, 0x5, 0xE, 0x8, 0xC,
                0xD, 0x0, 0x3, 0x6, 0x4, 0x1, 0x3, 0xF
            };

            for (int i = 0; i < nibbles.Length; i++)
            {
                // Square 4 times (shift exponent left by 4 bits)
                acc = acc.Sqr();
                acc = acc.Sqr();
                acc = acc.Sqr();
                acc = acc.Sqr();
                int nib = nibbles[i];
                if (nib != 0)
                {
                    acc = acc.Multiply(in tab[nib]);
                }
            }

            return acc;
        }

        // ----------------------------------------------------------------
        // Equality
        // ----------------------------------------------------------------

        /// <summary>
        /// Determines whether this scalar equals another scalar.
        /// </summary>
        /// <param name="other">The scalar to compare with.</param>
        /// <returns>True if both scalars represent the same value.</returns>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public bool Equals(Scalar other)
        {
            return (d0 ^ other.d0) == 0
                && (d1 ^ other.d1) == 0
                && (d2 ^ other.d2) == 0
                && (d3 ^ other.d3) == 0
                && (d4 ^ other.d4) == 0
                && (d5 ^ other.d5) == 0
                && (d6 ^ other.d6) == 0
                && (d7 ^ other.d7) == 0;
        }

        /// <summary>
        /// Determines whether this scalar equals another object.
        /// </summary>
        /// <param name="obj">The object to compare with.</param>
        /// <returns>True if <paramref name="obj"/> is a <see cref="Scalar"/> with the same value.</returns>
        public override bool Equals(object? obj)
        {
            return obj is Scalar other && Equals(other);
        }

        /// <summary>
        /// Returns a hash code for this scalar.
        /// </summary>
        /// <returns>A hash code value.</returns>
        public override int GetHashCode()
        {
            unchecked
            {
                int hash = 17;
                hash = hash * 31 + (int)d0;
                hash = hash * 31 + (int)d1;
                hash = hash * 31 + (int)d2;
                hash = hash * 31 + (int)d3;
                hash = hash * 31 + (int)d4;
                hash = hash * 31 + (int)d5;
                hash = hash * 31 + (int)d6;
                hash = hash * 31 + (int)d7;
                return hash;
            }
        }

        /// <summary>
        /// Equality operator.
        /// </summary>
        public static bool operator ==(in Scalar left, in Scalar right) => left.Equals(right);

        /// <summary>
        /// Inequality operator.
        /// </summary>
        public static bool operator !=(in Scalar left, in Scalar right) => !left.Equals(right);
    }
}
