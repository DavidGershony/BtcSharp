using System.CommandLine;
using BtcSharp.Keys;
using BtcSharp.Network;
using BtcSharp.Wallet.Wallet;

namespace BtcSharp.Wallet.Commands;

public static class InfoCommand
{
    public static Command Create()
    {
        var cmd = new Command("info", "Show wallet info (master fingerprint, xpub)");
        cmd.SetHandler(Execute);
        return cmd;
    }

    private static void Execute()
    {
        var state = WalletState.Load();
        if (state == null)
        {
            Console.Error.WriteLine("Error: No wallet found. Run 'init' or 'recover' first.");
            return;
        }

        var mnemonic = Mnemonic.Parse(state.Mnemonic);
        using var keyManager = new KeyManager(mnemonic, KnownNetworks.TestNet);

        Console.WriteLine("Wallet Info");
        Console.WriteLine("===========");
        Console.WriteLine($"  Network:            {state.NetworkName}");
        Console.WriteLine($"  Master fingerprint: {keyManager.GetFingerprint()}");
        Console.WriteLine($"  BIP84 xpub:         {keyManager.GetBip84Xpub()}");
        Console.WriteLine($"  BIP86 xpub:         {keyManager.GetBip86Xpub()}");
        Console.WriteLine($"  Receive index:      {state.ReceiveIndex}");
        Console.WriteLine($"  Change index:       {state.ChangeIndex}");
        Console.WriteLine($"  Known txs:          {state.KnownTransactions.Count}");
        Console.WriteLine($"  Wallet file:        {WalletState.GetFilePath()}");
    }
}
