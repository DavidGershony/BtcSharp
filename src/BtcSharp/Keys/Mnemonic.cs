using System.Security.Cryptography;
using System.Text;
using BtcSharp.Cryptography;

namespace BtcSharp.Keys;

/// <summary>
/// Represents a BIP39 mnemonic sentence for deterministic key generation.
/// Supports 12, 15, 18, 21, or 24-word mnemonics (128-256 bits of entropy).
/// </summary>
public sealed class Mnemonic
{
    private static readonly int[] ValidEntropySizes = [128, 160, 192, 224, 256];
    private static readonly int[] ValidWordCounts = [12, 15, 18, 21, 24];

    /// <summary>The mnemonic words.</summary>
    public IReadOnlyList<string> Words { get; }

    /// <summary>The mnemonic sentence as a space-separated string (NFKD-normalized).</summary>
    public string Sentence { get; }

    private Mnemonic(string[] words)
    {
        Words = words;
        Sentence = string.Join(" ", words);
    }

    /// <summary>
    /// Generate a new random mnemonic with the specified word count.
    /// </summary>
    /// <param name="wordCount">Number of words: 12, 15, 18, 21, or 24. Defaults to 12.</param>
    /// <returns>A new randomly generated <see cref="Mnemonic"/>.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="wordCount"/> is invalid.</exception>
    public static Mnemonic Generate(int wordCount = 12)
    {
        int entropyBits = wordCount switch
        {
            12 => 128,
            15 => 160,
            18 => 192,
            21 => 224,
            24 => 256,
            _ => throw new ArgumentException($"Invalid word count: {wordCount}. Must be 12, 15, 18, 21, or 24.", nameof(wordCount))
        };

        int entropyBytes = entropyBits / 8;
        Span<byte> entropy = stackalloc byte[entropyBytes];
        RandomNumberGenerator.Fill(entropy);

        try
        {
            return FromEntropy(entropy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(entropy);
        }
    }

    /// <summary>
    /// Create a mnemonic from raw entropy bytes.
    /// </summary>
    /// <param name="entropy">The entropy bytes (16, 20, 24, 28, or 32 bytes for 12-24 words).</param>
    /// <returns>A <see cref="Mnemonic"/> encoding the given entropy.</returns>
    /// <exception cref="ArgumentException">Thrown when the entropy length is invalid.</exception>
    public static Mnemonic FromEntropy(ReadOnlySpan<byte> entropy)
    {
        int entropyBits = entropy.Length * 8;
        if (Array.IndexOf(ValidEntropySizes, entropyBits) < 0)
            throw new ArgumentException($"Invalid entropy size: {entropy.Length} bytes. Must be 16, 20, 24, 28, or 32.", nameof(entropy));

        int checksumBits = entropyBits / 32;
        int totalBits = entropyBits + checksumBits;
        int wordCount = totalBits / 11;

        // Compute SHA256 checksum
        Span<byte> hash = stackalloc byte[32];
        BitcoinHash.Sha256(entropy, hash);

        // Build combined bit array: entropy || first checksumBits of hash
        // We work with the bytes directly and extract 11-bit indices
        var entropyWithChecksum = new byte[entropy.Length + 1];
        entropy.CopyTo(entropyWithChecksum);
        entropyWithChecksum[entropy.Length] = hash[0]; // We only need the first byte of hash (up to 8 checksum bits)

        var wordList = WordList.English;
        var words = new string[wordCount];

        for (int i = 0; i < wordCount; i++)
        {
            int index = GetBits(entropyWithChecksum, i * 11, 11);
            words[i] = wordList[index];
        }

        return new Mnemonic(words);
    }

    /// <summary>
    /// Parse a mnemonic from a space-separated sentence.
    /// </summary>
    /// <param name="sentence">The mnemonic sentence.</param>
    /// <returns>The parsed <see cref="Mnemonic"/>.</returns>
    /// <exception cref="FormatException">Thrown when the sentence is invalid or fails checksum validation.</exception>
    public static Mnemonic Parse(string sentence)
    {
        if (!TryParse(sentence, out var result) || result == null)
            throw new FormatException("Invalid mnemonic sentence.");
        return result;
    }

    /// <summary>
    /// Try to parse and validate a mnemonic sentence.
    /// </summary>
    /// <param name="sentence">The mnemonic sentence.</param>
    /// <param name="result">When this method returns true, contains the validated mnemonic; otherwise null.</param>
    /// <returns>True if the mnemonic is valid (correct word count, all words in list, valid checksum).</returns>
    public static bool TryParse(string sentence, out Mnemonic? result)
    {
        result = null;
        if (string.IsNullOrWhiteSpace(sentence))
            return false;

        // Normalize: NFKD, lowercase, split on whitespace
        var normalized = sentence.Normalize(NormalizationForm.FormKD).Trim();
        var words = normalized.Split(' ', StringSplitOptions.RemoveEmptyEntries);

        if (Array.IndexOf(ValidWordCounts, words.Length) < 0)
            return false;

        // Look up word indices
        var indices = new int[words.Length];
        for (int i = 0; i < words.Length; i++)
        {
            var idx = WordList.IndexOf(words[i].ToLowerInvariant());
            if (idx < 0)
                return false;
            indices[i] = idx;
        }

        // Reconstruct entropy and validate checksum
        int totalBits = words.Length * 11;
        int checksumBits = words.Length / 3; // CS = ENT/32, ENT = totalBits - CS, so CS = totalBits/33...
        // Actually: wordCount * 11 = ENT + CS, CS = ENT/32, so ENT = wordCount * 11 * 32 / 33
        int entropyBits = totalBits * 32 / 33;
        checksumBits = entropyBits / 32;
        int entropyBytes = entropyBits / 8;

        // Convert 11-bit indices back to byte array
        var bitBuffer = new byte[entropyBytes + 1]; // extra byte for checksum bits
        for (int i = 0; i < words.Length; i++)
        {
            SetBits(bitBuffer, i * 11, 11, indices[i]);
        }

        // Extract entropy bytes
        var entropy = bitBuffer.AsSpan(0, entropyBytes);

        // Compute expected checksum
        Span<byte> hash = stackalloc byte[32];
        BitcoinHash.Sha256(entropy, hash);

        // Extract the checksum bits from the mnemonic
        int mnemonicChecksum = GetBits(bitBuffer, entropyBits, checksumBits);

        // Extract the expected checksum bits from the hash
        int expectedChecksum = GetBits(hash, 0, checksumBits);

        if (mnemonicChecksum != expectedChecksum)
            return false;

        // Use the lowercased words for consistency
        var normalizedWords = new string[words.Length];
        for (int i = 0; i < words.Length; i++)
            normalizedWords[i] = words[i].ToLowerInvariant();

        result = new Mnemonic(normalizedWords);
        return true;
    }

    /// <summary>
    /// Get the raw entropy bytes encoded by this mnemonic.
    /// </summary>
    /// <returns>The entropy bytes.</returns>
    public byte[] GetEntropy()
    {
        int totalBits = Words.Count * 11;
        int entropyBits = totalBits * 32 / 33;
        int entropyBytes = entropyBits / 8;

        // Look up word indices
        var bitBuffer = new byte[entropyBytes + 1];
        for (int i = 0; i < Words.Count; i++)
        {
            int idx = WordList.IndexOf(Words[i]);
            SetBits(bitBuffer, i * 11, 11, idx);
        }

        return bitBuffer.AsSpan(0, entropyBytes).ToArray();
    }

    /// <summary>
    /// Derive a 64-byte seed from this mnemonic using PBKDF2-HMAC-SHA512.
    /// </summary>
    /// <param name="passphrase">Optional passphrase (BIP39 password). Defaults to empty string.</param>
    /// <returns>A 64-byte seed suitable for BIP32 master key derivation.</returns>
    public byte[] DeriveSeed(string passphrase = "")
    {
        var seed = new byte[64];
        DeriveSeed(passphrase, seed);
        return seed;
    }

    /// <summary>
    /// Derive a 64-byte seed into the destination span.
    /// </summary>
    /// <param name="passphrase">Optional passphrase.</param>
    /// <param name="output">Destination span; must be at least 64 bytes.</param>
    public void DeriveSeed(string passphrase, Span<byte> output)
    {
        // BIP39: PBKDF2(PRF=HMAC-SHA512, Password=mnemonic_sentence, Salt="mnemonic"+passphrase, c=2048, dkLen=64)
        var passwordBytes = Encoding.UTF8.GetBytes(Sentence.Normalize(NormalizationForm.FormKD));
        var saltBytes = Encoding.UTF8.GetBytes("mnemonic" + passphrase.Normalize(NormalizationForm.FormKD));

        Pbkdf2HmacSha512(passwordBytes, saltBytes, 2048, output);
    }

    /// <summary>Returns the mnemonic sentence.</summary>
    public override string ToString() => Sentence;

    /// <summary>
    /// PBKDF2 with HMAC-SHA512 as the PRF.
    /// </summary>
    private static void Pbkdf2HmacSha512(byte[] password, byte[] salt, int iterations, Span<byte> output)
    {
        Rfc2898DeriveBytes.Pbkdf2(password, salt, output, iterations, HashAlgorithmName.SHA512);
    }

    /// <summary>
    /// Extract <paramref name="count"/> bits starting at bit position <paramref name="bitOffset"/>
    /// from the byte array, MSB first.
    /// </summary>
    private static int GetBits(ReadOnlySpan<byte> data, int bitOffset, int count)
    {
        int result = 0;
        for (int i = 0; i < count; i++)
        {
            int byteIndex = (bitOffset + i) / 8;
            int bitIndex = 7 - ((bitOffset + i) % 8);
            if (byteIndex < data.Length && ((data[byteIndex] >> bitIndex) & 1) == 1)
                result |= 1 << (count - 1 - i);
        }
        return result;
    }

    /// <summary>
    /// Set <paramref name="count"/> bits starting at bit position <paramref name="bitOffset"/>
    /// in the byte array, MSB first.
    /// </summary>
    private static void SetBits(byte[] data, int bitOffset, int count, int value)
    {
        for (int i = 0; i < count; i++)
        {
            int byteIndex = (bitOffset + i) / 8;
            int bitIndex = 7 - ((bitOffset + i) % 8);
            if (((value >> (count - 1 - i)) & 1) == 1)
                data[byteIndex] |= (byte)(1 << bitIndex);
        }
    }
}
