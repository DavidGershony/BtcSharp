using System.CommandLine;
using BtcSharp.Keys;
using BtcSharp.Wallet.Wallet;

namespace BtcSharp.Wallet.Commands;

public static class RecoverCommand
{
    public static Command Create()
    {
        var mnemonicArg = new Argument<string>(
            "mnemonic",
            "The BIP39 mnemonic phrase (quoted string)");

        var networkOption = new Option<string>(
            "--network",
            () => "testnet4",
            "Bitcoin test network (testnet3 or testnet4)");

        var cmd = new Command("recover", "Recover wallet from a mnemonic phrase")
        {
            mnemonicArg,
            networkOption
        };

        cmd.SetHandler(Execute, mnemonicArg, networkOption);
        return cmd;
    }

    private static void Execute(string mnemonicSentence, string network)
    {
        if (!WalletState.IsValidNetwork(network))
        {
            Console.Error.WriteLine($"Error: Unsupported network '{network}'. Use 'testnet3' or 'testnet4'.");
            return;
        }

        if (WalletState.Exists())
        {
            Console.Error.WriteLine("Error: Wallet already exists at " + WalletState.GetFilePath());
            Console.Error.WriteLine("Delete the existing wallet file first if you want to recover.");
            return;
        }

        if (!Mnemonic.TryParse(mnemonicSentence, out var mnemonic) || mnemonic == null)
        {
            Console.Error.WriteLine("Error: Invalid mnemonic phrase.");
            return;
        }

        var state = new WalletState
        {
            Mnemonic = mnemonic.Sentence,
            NetworkName = network,
            ReceiveIndex = 0,
            ChangeIndex = 0,
        };
        state.Save();

        Console.WriteLine("Wallet recovered successfully!");
        Console.WriteLine($"Wallet file: {WalletState.GetFilePath()}");
        Console.WriteLine($"Network: {network}");
        Console.WriteLine($"Words: {mnemonic.Words.Count}");
    }
}
