using System.CommandLine;
using BtcSharp.Keys;
using BtcSharp.Wallet.Wallet;

namespace BtcSharp.Wallet.Commands;

public static class InitCommand
{
    public static Command Create()
    {
        var wordCountOption = new Option<int>(
            "--words",
            () => 12,
            "Number of mnemonic words (12, 15, 18, 21, or 24)");

        var networkOption = new Option<string>(
            "--network",
            () => "testnet4",
            "Bitcoin test network (testnet3 or testnet4)");

        var cmd = new Command("init", "Create a new wallet with a BIP39 mnemonic")
        {
            wordCountOption,
            networkOption
        };

        cmd.SetHandler(Execute, wordCountOption, networkOption);
        return cmd;
    }

    private static void Execute(int wordCount, string network)
    {
        if (!WalletState.IsValidNetwork(network))
        {
            Console.Error.WriteLine($"Error: Unsupported network '{network}'. Use 'testnet3' or 'testnet4'.");
            return;
        }

        if (WalletState.Exists())
        {
            Console.Error.WriteLine("Error: Wallet already exists at " + WalletState.GetFilePath());
            Console.Error.WriteLine("Delete the existing wallet file first if you want to create a new one.");
            return;
        }

        var mnemonic = Mnemonic.Generate(wordCount);

        var state = new WalletState
        {
            Mnemonic = mnemonic.Sentence,
            NetworkName = network,
            ReceiveIndex = 0,
            ChangeIndex = 0,
        };
        state.Save();

        Console.WriteLine("Wallet created successfully!");
        Console.WriteLine();
        Console.WriteLine("IMPORTANT: Write down your mnemonic phrase and store it safely.");
        Console.WriteLine("This is the ONLY way to recover your wallet.");
        Console.WriteLine();
        Console.WriteLine($"Mnemonic ({wordCount} words):");
        Console.WriteLine($"  {mnemonic.Sentence}");
        Console.WriteLine();
        Console.WriteLine($"Wallet file: {WalletState.GetFilePath()}");
        Console.WriteLine($"Network: {network}");
    }
}
