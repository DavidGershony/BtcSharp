namespace BtcSharp.Script;

/// <summary>
/// All Bitcoin script opcodes as defined in the Bitcoin protocol.
/// </summary>
public enum Opcode : byte
{
    // ── Push value ──────────────────────────────────────────────────

    /// <summary>An empty array of bytes is pushed onto the stack. Also known as OP_FALSE.</summary>
    OP_0 = 0x00,

    /// <summary>Alias for <see cref="OP_0"/>.</summary>
    OP_FALSE = OP_0,

    /// <summary>The next byte contains the number of bytes to push onto the stack (1-75).</summary>
    OP_PUSHDATA1 = 0x4c,

    /// <summary>The next two bytes (little-endian) contain the number of bytes to push onto the stack.</summary>
    OP_PUSHDATA2 = 0x4d,

    /// <summary>The next four bytes (little-endian) contain the number of bytes to push onto the stack.</summary>
    OP_PUSHDATA4 = 0x4e,

    /// <summary>The number -1 is pushed onto the stack.</summary>
    OP_1NEGATE = 0x4f,

    /// <summary>Transaction is invalid unless occurring in an unexecuted OP_IF branch.</summary>
    OP_RESERVED = 0x50,

    /// <summary>The number 1 is pushed onto the stack. Also known as OP_TRUE.</summary>
    OP_1 = 0x51,

    /// <summary>Alias for <see cref="OP_1"/>.</summary>
    OP_TRUE = OP_1,

    /// <summary>The number 2 is pushed onto the stack.</summary>
    OP_2 = 0x52,

    /// <summary>The number 3 is pushed onto the stack.</summary>
    OP_3 = 0x53,

    /// <summary>The number 4 is pushed onto the stack.</summary>
    OP_4 = 0x54,

    /// <summary>The number 5 is pushed onto the stack.</summary>
    OP_5 = 0x55,

    /// <summary>The number 6 is pushed onto the stack.</summary>
    OP_6 = 0x56,

    /// <summary>The number 7 is pushed onto the stack.</summary>
    OP_7 = 0x57,

    /// <summary>The number 8 is pushed onto the stack.</summary>
    OP_8 = 0x58,

    /// <summary>The number 9 is pushed onto the stack.</summary>
    OP_9 = 0x59,

    /// <summary>The number 10 is pushed onto the stack.</summary>
    OP_10 = 0x5a,

    /// <summary>The number 11 is pushed onto the stack.</summary>
    OP_11 = 0x5b,

    /// <summary>The number 12 is pushed onto the stack.</summary>
    OP_12 = 0x5c,

    /// <summary>The number 13 is pushed onto the stack.</summary>
    OP_13 = 0x5d,

    /// <summary>The number 14 is pushed onto the stack.</summary>
    OP_14 = 0x5e,

    /// <summary>The number 15 is pushed onto the stack.</summary>
    OP_15 = 0x5f,

    /// <summary>The number 16 is pushed onto the stack.</summary>
    OP_16 = 0x60,

    // ── Flow control ────────────────────────────────────────────────

    /// <summary>Does nothing.</summary>
    OP_NOP = 0x61,

    /// <summary>Transaction is invalid unless occurring in an unexecuted OP_IF branch. (Disabled.)</summary>
    OP_VER = 0x62,

    /// <summary>If the top stack value is not false, the statements are executed.</summary>
    OP_IF = 0x63,

    /// <summary>If the top stack value is false, the statements are executed.</summary>
    OP_NOTIF = 0x64,

    /// <summary>Transaction is invalid even when occurring in an unexecuted OP_IF branch. (Disabled.)</summary>
    OP_VERIF = 0x65,

    /// <summary>Transaction is invalid even when occurring in an unexecuted OP_IF branch. (Disabled.)</summary>
    OP_VERNOTIF = 0x66,

    /// <summary>If the preceding OP_IF or OP_NOTIF was not executed, these statements are.</summary>
    OP_ELSE = 0x67,

    /// <summary>Ends an if/else block.</summary>
    OP_ENDIF = 0x68,

    /// <summary>Marks transaction as invalid if top stack value is not true.</summary>
    OP_VERIFY = 0x69,

    /// <summary>Marks transaction as invalid. Can be used to attach data to a transaction (data after OP_RETURN is ignored).</summary>
    OP_RETURN = 0x6a,

    // ── Stack ───────────────────────────────────────────────────────

    /// <summary>Puts the input onto the top of the alt stack. Removes it from the main stack.</summary>
    OP_TOALTSTACK = 0x6b,

    /// <summary>Puts the input onto the top of the main stack. Removes it from the alt stack.</summary>
    OP_FROMALTSTACK = 0x6c,

    /// <summary>Removes the top two stack items.</summary>
    OP_2DROP = 0x6d,

    /// <summary>Duplicates the top two stack items.</summary>
    OP_2DUP = 0x6e,

    /// <summary>Duplicates the top three stack items.</summary>
    OP_3DUP = 0x6f,

    /// <summary>Copies the pair of items two spaces back in the stack to the front.</summary>
    OP_2OVER = 0x70,

    /// <summary>The fifth and sixth items back are moved to the top of the stack.</summary>
    OP_2ROT = 0x71,

    /// <summary>Swaps the top two pairs of items.</summary>
    OP_2SWAP = 0x72,

    /// <summary>If the top stack value is not 0, duplicate it.</summary>
    OP_IFDUP = 0x73,

    /// <summary>Puts the number of stack items onto the stack.</summary>
    OP_DEPTH = 0x74,

    /// <summary>Removes the top stack item.</summary>
    OP_DROP = 0x75,

    /// <summary>Duplicates the top stack item.</summary>
    OP_DUP = 0x76,

    /// <summary>Removes the second-to-top stack item.</summary>
    OP_NIP = 0x77,

    /// <summary>Copies the second-to-top stack item to the top.</summary>
    OP_OVER = 0x78,

    /// <summary>The item n back in the stack is copied to the top.</summary>
    OP_PICK = 0x79,

    /// <summary>The item n back in the stack is moved to the top.</summary>
    OP_ROLL = 0x7a,

    /// <summary>The top three items on the stack are rotated to the left.</summary>
    OP_ROT = 0x7b,

    /// <summary>The top two items on the stack are swapped.</summary>
    OP_SWAP = 0x7c,

    /// <summary>The item at the top of the stack is copied and inserted before the second-to-top item.</summary>
    OP_TUCK = 0x7d,

    // ── Splice ──────────────────────────────────────────────────────

    /// <summary>Concatenates two strings. (Disabled.)</summary>
    OP_CAT = 0x7e,

    /// <summary>Returns a section of a string. (Disabled.)</summary>
    OP_SUBSTR = 0x7f,

    /// <summary>Keeps only characters left of the specified point in a string. (Disabled.)</summary>
    OP_LEFT = 0x80,

    /// <summary>Keeps only characters right of the specified point in a string. (Disabled.)</summary>
    OP_RIGHT = 0x81,

    /// <summary>Pushes the string length of the top element of the stack.</summary>
    OP_SIZE = 0x82,

    // ── Bitwise logic ───────────────────────────────────────────────

    /// <summary>Flips all of the bits in the input. (Disabled.)</summary>
    OP_INVERT = 0x83,

    /// <summary>Boolean and between each bit in the inputs. (Disabled.)</summary>
    OP_AND = 0x84,

    /// <summary>Boolean or between each bit in the inputs. (Disabled.)</summary>
    OP_OR = 0x85,

    /// <summary>Boolean exclusive or between each bit in the inputs. (Disabled.)</summary>
    OP_XOR = 0x86,

    /// <summary>Returns 1 if the inputs are exactly equal, 0 otherwise.</summary>
    OP_EQUAL = 0x87,

    /// <summary>Same as OP_EQUAL, but runs OP_VERIFY afterward.</summary>
    OP_EQUALVERIFY = 0x88,

    /// <summary>Transaction is invalid unless occurring in an unexecuted OP_IF branch.</summary>
    OP_RESERVED1 = 0x89,

    /// <summary>Transaction is invalid unless occurring in an unexecuted OP_IF branch.</summary>
    OP_RESERVED2 = 0x8a,

    // ── Arithmetic ──────────────────────────────────────────────────

    /// <summary>1 is added to the input.</summary>
    OP_1ADD = 0x8b,

    /// <summary>1 is subtracted from the input.</summary>
    OP_1SUB = 0x8c,

    /// <summary>The input is multiplied by 2. (Disabled.)</summary>
    OP_2MUL = 0x8d,

    /// <summary>The input is divided by 2. (Disabled.)</summary>
    OP_2DIV = 0x8e,

    /// <summary>The sign of the input is flipped.</summary>
    OP_NEGATE = 0x8f,

    /// <summary>The input is made positive.</summary>
    OP_ABS = 0x90,

    /// <summary>If the input is 0 or 1, it is flipped. Otherwise the output will be 0.</summary>
    OP_NOT = 0x91,

    /// <summary>Returns 0 if the input is 0. 1 otherwise.</summary>
    OP_0NOTEQUAL = 0x92,

    /// <summary>a is added to b.</summary>
    OP_ADD = 0x93,

    /// <summary>b is subtracted from a.</summary>
    OP_SUB = 0x94,

    /// <summary>a is multiplied by b. (Disabled.)</summary>
    OP_MUL = 0x95,

    /// <summary>a is divided by b. (Disabled.)</summary>
    OP_DIV = 0x96,

    /// <summary>Returns the remainder after dividing a by b. (Disabled.)</summary>
    OP_MOD = 0x97,

    /// <summary>Shifts a left b bits, preserving sign. (Disabled.)</summary>
    OP_LSHIFT = 0x98,

    /// <summary>Shifts a right b bits, preserving sign. (Disabled.)</summary>
    OP_RSHIFT = 0x99,

    /// <summary>If both a and b are not 0, the output is 1. Otherwise 0.</summary>
    OP_BOOLAND = 0x9a,

    /// <summary>If a or b is not 0, the output is 1. Otherwise 0.</summary>
    OP_BOOLOR = 0x9b,

    /// <summary>Returns 1 if the numbers are equal, 0 otherwise.</summary>
    OP_NUMEQUAL = 0x9c,

    /// <summary>Same as OP_NUMEQUAL, but runs OP_VERIFY afterward.</summary>
    OP_NUMEQUALVERIFY = 0x9d,

    /// <summary>Returns 1 if the numbers are not equal, 0 otherwise.</summary>
    OP_NUMNOTEQUAL = 0x9e,

    /// <summary>Returns 1 if a is less than b, 0 otherwise.</summary>
    OP_LESSTHAN = 0x9f,

    /// <summary>Returns 1 if a is greater than b, 0 otherwise.</summary>
    OP_GREATERTHAN = 0xa0,

    /// <summary>Returns 1 if a is less than or equal to b, 0 otherwise.</summary>
    OP_LESSTHANOREQUAL = 0xa1,

    /// <summary>Returns 1 if a is greater than or equal to b, 0 otherwise.</summary>
    OP_GREATERTHANOREQUAL = 0xa2,

    /// <summary>Returns the smaller of a and b.</summary>
    OP_MIN = 0xa3,

    /// <summary>Returns the larger of a and b.</summary>
    OP_MAX = 0xa4,

    /// <summary>Returns 1 if x is within the specified range (left-inclusive), 0 otherwise.</summary>
    OP_WITHIN = 0xa5,

    // ── Crypto ──────────────────────────────────────────────────────

    /// <summary>The input is hashed using RIPEMD-160.</summary>
    OP_RIPEMD160 = 0xa6,

    /// <summary>The input is hashed using SHA-1.</summary>
    OP_SHA1 = 0xa7,

    /// <summary>The input is hashed using SHA-256.</summary>
    OP_SHA256 = 0xa8,

    /// <summary>The input is hashed first with SHA-256 and then with RIPEMD-160.</summary>
    OP_HASH160 = 0xa9,

    /// <summary>The input is hashed two times with SHA-256.</summary>
    OP_HASH256 = 0xaa,

    /// <summary>All signature checking words will only match signatures after the most recently-executed OP_CODESEPARATOR.</summary>
    OP_CODESEPARATOR = 0xab,

    /// <summary>Puts 1 on the stack if the signature is valid for the given public key and transaction hash, 0 otherwise.</summary>
    OP_CHECKSIG = 0xac,

    /// <summary>Same as OP_CHECKSIG, but OP_VERIFY is executed afterward.</summary>
    OP_CHECKSIGVERIFY = 0xad,

    /// <summary>Compares the first signature against each public key until it finds an ECDSA match.</summary>
    OP_CHECKMULTISIG = 0xae,

    /// <summary>Same as OP_CHECKMULTISIG, but OP_VERIFY is executed afterward.</summary>
    OP_CHECKMULTISIGVERIFY = 0xaf,

    // ── NOP and Locktime ────────────────────────────────────────────

    /// <summary>No operation. Reserved for future soft-fork upgrades.</summary>
    OP_NOP1 = 0xb0,

    /// <summary>Marks transaction as invalid if the top stack item is greater than the transaction's nLockTime field (BIP 65).</summary>
    OP_CHECKLOCKTIMEVERIFY = 0xb1,

    /// <summary>Marks transaction as invalid if the relative lock time of the input is not equal to or longer than the value of the top stack item (BIP 112).</summary>
    OP_CHECKSEQUENCEVERIFY = 0xb2,

    /// <summary>No operation. Reserved for future soft-fork upgrades.</summary>
    OP_NOP4 = 0xb3,

    /// <summary>No operation. Reserved for future soft-fork upgrades.</summary>
    OP_NOP5 = 0xb4,

    /// <summary>No operation. Reserved for future soft-fork upgrades.</summary>
    OP_NOP6 = 0xb5,

    /// <summary>No operation. Reserved for future soft-fork upgrades.</summary>
    OP_NOP7 = 0xb6,

    /// <summary>No operation. Reserved for future soft-fork upgrades.</summary>
    OP_NOP8 = 0xb7,

    /// <summary>No operation. Reserved for future soft-fork upgrades.</summary>
    OP_NOP9 = 0xb8,

    /// <summary>No operation. Reserved for future soft-fork upgrades.</summary>
    OP_NOP10 = 0xb9,

    // ── Tapscript ───────────────────────────────────────────────────

    /// <summary>OP_CHECKSIGADD for Tapscript (BIP 342). Pops a public key, a CScriptNum n, and a signature, pushes n+1 if sig is valid, n otherwise.</summary>
    OP_CHECKSIGADD = 0xba,

    // ── Internal ────────────────────────────────────────────────────

    /// <summary>Represents any opcode that is not assigned. Matches any opcode not otherwise assigned.</summary>
    OP_INVALIDOPCODE = 0xff,
}
