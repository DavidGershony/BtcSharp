using System.CommandLine;
using BtcSharp.Keys;
using BtcSharp.Network;
using BtcSharp.Wallet.Wallet;

namespace BtcSharp.Wallet.Commands;

public static class AddressCommand
{
    public static Command Create()
    {
        var taprootOption = new Option<bool>(
            "--taproot",
            "Generate a P2TR (Taproot) address instead of P2WPKH");

        var listOption = new Option<bool>(
            "--list",
            "List all generated addresses");

        var cmd = new Command("address", "Generate the next receive address")
        {
            taprootOption,
            listOption
        };

        cmd.SetHandler(Execute, taprootOption, listOption);
        return cmd;
    }

    private static void Execute(bool taproot, bool list)
    {
        var state = WalletState.Load();
        if (state == null)
        {
            Console.Error.WriteLine("Error: No wallet found. Run 'init' or 'recover' first.");
            return;
        }

        var mnemonic = Mnemonic.Parse(state.Mnemonic);
        using var keyManager = new KeyManager(mnemonic, KnownNetworks.TestNet);

        if (list)
        {
            Console.WriteLine("Generated Receive Addresses:");
            for (int i = 0; i <= state.ReceiveIndex; i++)
            {
                var addr = taproot
                    ? (object)keyManager.GetTaprootReceiveAddress(i)
                    : keyManager.GetReceiveAddress(i);
                string marker = i == state.ReceiveIndex ? " (next)" : "";
                Console.WriteLine($"  [{i}] {addr}{marker}");
            }
            return;
        }

        // Generate next address and increment index
        string address;
        if (taproot)
        {
            address = keyManager.GetTaprootReceiveAddress(state.ReceiveIndex).ToString();
        }
        else
        {
            address = keyManager.GetReceiveAddress(state.ReceiveIndex).ToString();
        }

        string addressType = taproot ? "P2TR (Taproot)" : "P2WPKH (SegWit)";
        Console.WriteLine($"Address type: {addressType}");
        Console.WriteLine($"Index:        {state.ReceiveIndex}");
        Console.WriteLine($"Address:      {address}");

        state.ReceiveIndex++;
        state.Save();
    }
}
