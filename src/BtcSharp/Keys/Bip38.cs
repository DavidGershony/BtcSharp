using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using BtcSharp.Cryptography;
using BtcSharp.Encodings;
using BtcSharp.Network;

namespace BtcSharp.Keys;

/// <summary>
/// BIP38 password-encrypted private keys.
/// Supports non-EC-multiply mode for encrypting/decrypting private keys with a passphrase.
/// </summary>
public static class Bip38
{
    private const byte PrefixByte0 = 0x01;
    private const byte PrefixByte1 = 0x42;
    private const byte FlagCompressed = 0xE0;
    private const byte FlagUncompressed = 0xC0;

    private const int ScryptN = 16384;
    private const int ScryptR = 8;
    private const int ScryptP = 8;
    private const int ScryptDkLen = 64;

    /// <summary>
    /// Encrypts a private key with a passphrase using BIP38.
    /// </summary>
    /// <param name="key">The private key to encrypt.</param>
    /// <param name="passphrase">The passphrase for encryption.</param>
    /// <returns>A Base58Check-encoded encrypted key string (starting with "6P").</returns>
    public static string Encrypt(PrivateKey key, string passphrase)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(passphrase);

        // 1. Compute the P2PKH address string
        var address = ComputeP2PkhAddress(key);

        // 2. Compute addressHash = first 4 bytes of SHA256(SHA256(address_utf8))
        Span<byte> addressHash = stackalloc byte[4];
        ComputeAddressHash(address, addressHash);

        // 3. Derive key material using Scrypt
        var passphraseBytes = Encoding.UTF8.GetBytes(passphrase);
        var derivedKey = ScryptDeriveBytes(passphraseBytes, addressHash, ScryptN, ScryptR, ScryptP, ScryptDkLen);

        var derivedHalf1 = derivedKey.AsSpan(0, 32);
        var derivedHalf2 = derivedKey.AsSpan(32, 32);

        // 4. Get private key bytes
        Span<byte> privKeyBytes = stackalloc byte[32];
        key.ECKey.WriteToSpan(privKeyBytes);

        // 5. XOR private key with derivedHalf1
        Span<byte> encrypted1 = stackalloc byte[16];
        Span<byte> encrypted2 = stackalloc byte[16];
        XorBytes(privKeyBytes.Slice(0, 16), derivedHalf1.Slice(0, 16), encrypted1);
        XorBytes(privKeyBytes.Slice(16, 16), derivedHalf1.Slice(16, 16), encrypted2);

        // 6. AES-256-ECB encrypt
        Span<byte> encryptedPart1 = stackalloc byte[16];
        Span<byte> encryptedPart2 = stackalloc byte[16];
        AesEncryptBlock(derivedHalf2, encrypted1, encryptedPart1);
        AesEncryptBlock(derivedHalf2, encrypted2, encryptedPart2);

        // 7. Assemble: 0x0142 + flagByte + addressHash(4) + encryptedPart1(16) + encryptedPart2(16) = 39 bytes
        byte flagByte = key.IsCompressed ? FlagCompressed : FlagUncompressed;
        Span<byte> payload = stackalloc byte[39];
        payload[0] = PrefixByte0;
        payload[1] = PrefixByte1;
        payload[2] = flagByte;
        addressHash.CopyTo(payload.Slice(3));
        encryptedPart1.CopyTo(payload.Slice(7));
        encryptedPart2.CopyTo(payload.Slice(23));

        // 8. Base58Check encode
        var result = Base58Check.Encode(payload);

        // Clear sensitive data from the stack
        privKeyBytes.Clear();
        encrypted1.Clear();
        encrypted2.Clear();
        CryptographicOperations.ZeroMemory(derivedKey);

        return result;
    }

    /// <summary>
    /// Decrypts a BIP38-encrypted key string with a passphrase.
    /// </summary>
    /// <param name="encryptedKey">The Base58Check-encoded encrypted key string.</param>
    /// <param name="passphrase">The passphrase for decryption.</param>
    /// <param name="network">The network for the resulting key. If null, uses mainnet.</param>
    /// <returns>The decrypted <see cref="PrivateKey"/>.</returns>
    /// <exception cref="FormatException">Thrown when the encrypted key format is invalid.</exception>
    /// <exception cref="CryptographicException">Thrown when the passphrase is incorrect.</exception>
    public static PrivateKey Decrypt(string encryptedKey, string passphrase, Network.Network? network = null)
    {
        if (!TryDecrypt(encryptedKey, passphrase, network, out var result, out var errorMessage))
        {
            if (errorMessage!.Contains("passphrase", StringComparison.OrdinalIgnoreCase))
                throw new CryptographicException(errorMessage);
            throw new FormatException(errorMessage);
        }

        return result!;
    }

    /// <summary>
    /// Tries to decrypt a BIP38-encrypted key string.
    /// </summary>
    /// <param name="encryptedKey">The Base58Check-encoded encrypted key string.</param>
    /// <param name="passphrase">The passphrase for decryption.</param>
    /// <param name="network">The network for the resulting key. If null, uses mainnet.</param>
    /// <param name="result">When this method returns <c>true</c>, contains the decrypted private key; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> if decryption succeeded; otherwise <c>false</c>.</returns>
    public static bool TryDecrypt(string encryptedKey, string passphrase, Network.Network? network, out PrivateKey? result)
    {
        return TryDecrypt(encryptedKey, passphrase, network, out result, out _);
    }

    /// <summary>
    /// Internal decryption method that also returns an error message on failure.
    /// </summary>
    private static bool TryDecrypt(string encryptedKey, string passphrase, Network.Network? network, out PrivateKey? result, out string? errorMessage)
    {
        result = null;
        errorMessage = null;
        network ??= Network.Network.Main;

        if (string.IsNullOrEmpty(encryptedKey) || string.IsNullOrEmpty(passphrase))
        {
            errorMessage = "Encrypted key and passphrase must not be null or empty.";
            return false;
        }

        // 1. Decode Base58Check
        if (!Base58Check.TryDecode(encryptedKey, out var decoded) || decoded == null)
        {
            errorMessage = "Invalid Base58Check encoding.";
            return false;
        }

        // BIP38 non-EC-multiply payload is 39 bytes: 2 prefix + 1 flag + 4 addressHash + 16 encrypted1 + 16 encrypted2
        if (decoded.Length != 39)
        {
            errorMessage = "Invalid BIP38 encrypted key length.";
            return false;
        }

        // 2. Verify prefix 0x0142
        if (decoded[0] != PrefixByte0 || decoded[1] != PrefixByte1)
        {
            errorMessage = "Invalid BIP38 prefix. Only non-EC-multiply mode (0x0142) is supported.";
            return false;
        }

        // 3. Extract fields
        byte flagByte = decoded[2];
        bool compressed;
        if (flagByte == FlagCompressed)
            compressed = true;
        else if (flagByte == FlagUncompressed)
            compressed = false;
        else
        {
            errorMessage = $"Invalid BIP38 flag byte: 0x{flagByte:X2}.";
            return false;
        }

        var addressHash = decoded.AsSpan(3, 4);
        var encryptedPart1 = decoded.AsSpan(7, 16);
        var encryptedPart2 = decoded.AsSpan(23, 16);

        // 4. Derive key material using Scrypt
        var passphraseBytes = Encoding.UTF8.GetBytes(passphrase);
        var derivedKey = ScryptDeriveBytes(passphraseBytes, addressHash, ScryptN, ScryptR, ScryptP, ScryptDkLen);

        var derivedHalf1 = derivedKey.AsSpan(0, 32);
        var derivedHalf2 = derivedKey.AsSpan(32, 32);

        // AES-256-ECB decrypt
        Span<byte> decrypted1 = stackalloc byte[16];
        Span<byte> decrypted2 = stackalloc byte[16];
        AesDecryptBlock(derivedHalf2, encryptedPart1, decrypted1);
        AesDecryptBlock(derivedHalf2, encryptedPart2, decrypted2);

        // XOR with derivedHalf1 to recover private key
        Span<byte> privKeyBytes = stackalloc byte[32];
        XorBytes(decrypted1, derivedHalf1.Slice(0, 16), privKeyBytes.Slice(0, 16));
        XorBytes(decrypted2, derivedHalf1.Slice(16, 16), privKeyBytes.Slice(16, 16));

        // 5. Create private key and verify address hash
        if (!PrivateKey.TryCreate(privKeyBytes, network, compressed, out var privateKey) || privateKey == null)
        {
            privKeyBytes.Clear();
            CryptographicOperations.ZeroMemory(derivedKey);
            errorMessage = "Decrypted data does not form a valid private key.";
            return false;
        }

        // Compute address from recovered key and verify hash
        var address = ComputeP2PkhAddress(privateKey);
        Span<byte> computedHash = stackalloc byte[4];
        ComputeAddressHash(address, computedHash);

        if (!computedHash.SequenceEqual(addressHash))
        {
            privKeyBytes.Clear();
            CryptographicOperations.ZeroMemory(derivedKey);
            privateKey.Dispose();
            errorMessage = "Incorrect passphrase. Address hash verification failed.";
            return false;
        }

        // Clean up
        privKeyBytes.Clear();
        decrypted1.Clear();
        decrypted2.Clear();
        CryptographicOperations.ZeroMemory(derivedKey);

        result = privateKey;
        return true;
    }

    /// <summary>
    /// Computes the P2PKH address string for a private key.
    /// </summary>
    private static string ComputeP2PkhAddress(PrivateKey key)
    {
        var publicKey = key.GetPublicKey();
        var hash = publicKey.Hash;
        var prefix = key.Network.GetBase58Prefix(Base58Type.PubKeyHash);

        Span<byte> payload = stackalloc byte[prefix.Length + 20];
        prefix.CopyTo(payload);
        hash.WriteTo(payload.Slice(prefix.Length));

        return Base58Check.Encode(payload);
    }

    /// <summary>
    /// Computes the BIP38 address hash: first 4 bytes of Hash256(address_string_utf8).
    /// </summary>
    private static void ComputeAddressHash(string address, Span<byte> output)
    {
        var addressBytes = Encoding.UTF8.GetBytes(address);
        Span<byte> hash = stackalloc byte[32];
        BitcoinHash.Hash256(addressBytes, hash);
        hash.Slice(0, 4).CopyTo(output);
    }

    /// <summary>
    /// XOR two byte spans into the destination.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void XorBytes(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, Span<byte> output)
    {
        for (int i = 0; i < output.Length; i++)
            output[i] = (byte)(a[i] ^ b[i]);
    }

    /// <summary>
    /// AES-256-ECB encrypt a single 16-byte block.
    /// </summary>
    private static void AesEncryptBlock(ReadOnlySpan<byte> key256, ReadOnlySpan<byte> input16, Span<byte> output16)
    {
        using var aes = Aes.Create();
        aes.Key = key256.ToArray();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        aes.EncryptEcb(input16, output16, PaddingMode.None);
    }

    /// <summary>
    /// AES-256-ECB decrypt a single 16-byte block.
    /// </summary>
    private static void AesDecryptBlock(ReadOnlySpan<byte> key256, ReadOnlySpan<byte> input16, Span<byte> output16)
    {
        using var aes = Aes.Create();
        aes.Key = key256.ToArray();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        aes.DecryptEcb(input16, output16, PaddingMode.None);
    }

    #region Scrypt Implementation

    /// <summary>
    /// Derives key material using the Scrypt key derivation function.
    /// </summary>
    /// <param name="password">The password bytes.</param>
    /// <param name="salt">The salt bytes.</param>
    /// <param name="n">CPU/memory cost parameter (must be a power of 2).</param>
    /// <param name="r">Block size parameter.</param>
    /// <param name="p">Parallelization parameter.</param>
    /// <param name="dkLen">Desired output length in bytes.</param>
    /// <returns>The derived key bytes.</returns>
    private static byte[] ScryptDeriveBytes(byte[] password, ReadOnlySpan<byte> salt, int n, int r, int p, int dkLen)
    {
        // Step 1: B = PBKDF2-SHA256(password, salt, 1, p * 128 * r)
        int blockSize = 128 * r;
        var b = new byte[p * blockSize];
        Rfc2898DeriveBytes.Pbkdf2(password, salt.ToArray(), b, 1, HashAlgorithmName.SHA256);

        // Step 2: For each block i, apply SMix
        for (int i = 0; i < p; i++)
        {
            var block = b.AsSpan(i * blockSize, blockSize);
            ScryptSMix(block, r, n);
        }

        // Step 3: Output = PBKDF2-SHA256(password, B, 1, dkLen)
        var output = new byte[dkLen];
        Rfc2898DeriveBytes.Pbkdf2(password, b, output, 1, HashAlgorithmName.SHA256);

        return output;
    }

    /// <summary>
    /// SMix function: sequential memory-hard mixing.
    /// </summary>
    private static void ScryptSMix(Span<byte> block, int r, int n)
    {
        int blockWords = 32 * r; // Number of 32-bit words in one block (128*r bytes / 4)
        int blockBytes = 128 * r;

        // Convert block bytes to uint32 array X (little-endian)
        var x = new uint[blockWords];
        for (int i = 0; i < blockWords; i++)
            x[i] = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(i * 4));

        // V[0..N-1]: store N copies
        var v = new uint[n * blockWords];
        for (int i = 0; i < n; i++)
        {
            Array.Copy(x, 0, v, i * blockWords, blockWords);
            ScryptBlockMix(x, r);
        }

        // Mixing phase
        for (int i = 0; i < n; i++)
        {
            // j = Integerify(X) mod N
            // Integerify takes the last 64 bytes of the block; we only need the lower 32 bits mod N
            int j = (int)(x[blockWords - 16] & (uint)(n - 1));

            // X = X XOR V[j]
            var vj = v.AsSpan(j * blockWords, blockWords);
            for (int k = 0; k < blockWords; k++)
                x[k] ^= vj[k];

            ScryptBlockMix(x, r);
        }

        // Write X back to block as little-endian bytes
        for (int i = 0; i < blockWords; i++)
            BinaryPrimitives.WriteUInt32LittleEndian(block.Slice(i * 4), x[i]);
    }

    /// <summary>
    /// BlockMix function using Salsa20/8 core.
    /// </summary>
    private static void ScryptBlockMix(uint[] block, int r)
    {
        int blockWords = 32 * r;
        var x = new uint[16]; // Salsa20 state is 16 uint32 words (64 bytes)
        var y = new uint[blockWords];

        // X = block[2r-1] (last 64-byte chunk)
        Array.Copy(block, blockWords - 16, x, 0, 16);

        for (int i = 0; i < 2 * r; i++)
        {
            // X = X XOR block[i]
            int offset = i * 16;
            for (int j = 0; j < 16; j++)
                x[j] ^= block[offset + j];

            // X = Salsa20/8(X)
            Salsa20Core8(x);

            // Y[i] = X
            // Even blocks go to first half, odd blocks to second half
            int destOffset = (i / 2) * 16 + (i % 2 == 0 ? 0 : r * 16);
            Array.Copy(x, 0, y, destOffset, 16);
        }

        // Copy Y back to block
        Array.Copy(y, 0, block, 0, blockWords);
    }

    /// <summary>
    /// Salsa20/8 core function: 8 rounds of the Salsa20 hash function (in-place).
    /// </summary>
    private static void Salsa20Core8(uint[] x)
    {
        // Work on a copy, then add back
        uint x00 = x[0], x01 = x[1], x02 = x[2], x03 = x[3];
        uint x04 = x[4], x05 = x[5], x06 = x[6], x07 = x[7];
        uint x08 = x[8], x09 = x[9], x10 = x[10], x11 = x[11];
        uint x12 = x[12], x13 = x[13], x14 = x[14], x15 = x[15];

        // Save original values for final addition
        uint s00 = x00, s01 = x01, s02 = x02, s03 = x03;
        uint s04 = x04, s05 = x05, s06 = x06, s07 = x07;
        uint s08 = x08, s09 = x09, s10 = x10, s11 = x11;
        uint s12 = x12, s13 = x13, s14 = x14, s15 = x15;

        // 8 rounds = 4 double-rounds
        for (int i = 0; i < 4; i++)
        {
            // Column round
            x04 ^= RotateLeft(x00 + x12, 7);
            x08 ^= RotateLeft(x04 + x00, 9);
            x12 ^= RotateLeft(x08 + x04, 13);
            x00 ^= RotateLeft(x12 + x08, 18);

            x09 ^= RotateLeft(x05 + x01, 7);
            x13 ^= RotateLeft(x09 + x05, 9);
            x01 ^= RotateLeft(x13 + x09, 13);
            x05 ^= RotateLeft(x01 + x13, 18);

            x14 ^= RotateLeft(x10 + x06, 7);
            x02 ^= RotateLeft(x14 + x10, 9);
            x06 ^= RotateLeft(x02 + x14, 13);
            x10 ^= RotateLeft(x06 + x02, 18);

            x03 ^= RotateLeft(x15 + x11, 7);
            x07 ^= RotateLeft(x03 + x15, 9);
            x11 ^= RotateLeft(x07 + x03, 13);
            x15 ^= RotateLeft(x11 + x07, 18);

            // Row round
            x01 ^= RotateLeft(x00 + x03, 7);
            x02 ^= RotateLeft(x01 + x00, 9);
            x03 ^= RotateLeft(x02 + x01, 13);
            x00 ^= RotateLeft(x03 + x02, 18);

            x06 ^= RotateLeft(x05 + x04, 7);
            x07 ^= RotateLeft(x06 + x05, 9);
            x04 ^= RotateLeft(x07 + x06, 13);
            x05 ^= RotateLeft(x04 + x07, 18);

            x11 ^= RotateLeft(x10 + x09, 7);
            x08 ^= RotateLeft(x11 + x10, 9);
            x09 ^= RotateLeft(x08 + x11, 13);
            x10 ^= RotateLeft(x09 + x08, 18);

            x12 ^= RotateLeft(x15 + x14, 7);
            x13 ^= RotateLeft(x12 + x15, 9);
            x14 ^= RotateLeft(x13 + x12, 13);
            x15 ^= RotateLeft(x14 + x13, 18);
        }

        // Add original values back
        x[0] = x00 + s00;
        x[1] = x01 + s01;
        x[2] = x02 + s02;
        x[3] = x03 + s03;
        x[4] = x04 + s04;
        x[5] = x05 + s05;
        x[6] = x06 + s06;
        x[7] = x07 + s07;
        x[8] = x08 + s08;
        x[9] = x09 + s09;
        x[10] = x10 + s10;
        x[11] = x11 + s11;
        x[12] = x12 + s12;
        x[13] = x13 + s13;
        x[14] = x14 + s14;
        x[15] = x15 + s15;
    }

    /// <summary>
    /// Rotate left for uint32.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint RotateLeft(uint value, int offset)
    {
        return (value << offset) | (value >> (32 - offset));
    }

    #endregion
}
