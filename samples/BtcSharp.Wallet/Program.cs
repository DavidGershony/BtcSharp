using System.CommandLine;
using BtcSharp.Wallet.Commands;

var rootCommand = new RootCommand("BtcSharp Testnet4 Wallet - a CLI Bitcoin wallet for testing")
{
    InitCommand.Create(),
    RecoverCommand.Create(),
    InfoCommand.Create(),
    AddressCommand.Create(),
    BalanceCommand.Create(),
    UtxosCommand.Create(),
    SendCommand.Create(),
    PsbtCommand.Create(),
    BlockCommand.Create(),
    TxCommand.Create(),
    FeesCommand.Create(),
};

return await rootCommand.InvokeAsync(args);
