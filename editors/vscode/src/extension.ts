import * as vscode from "vscode";
import {
  LanguageClient,
  LanguageClientOptions,
  ServerOptions,
} from "vscode-languageclient/node";

let client: LanguageClient | undefined;

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  const start = async () => {
    const config = vscode.workspace.getConfiguration("realmspec");
    const serverPath = config.get<string>("serverPath", "realmspec");

    const serverOptions: ServerOptions = {
      command: serverPath,
      args: ["lsp"],
    };

    const clientOptions: LanguageClientOptions = {
      documentSelector: [{ scheme: "file", language: "realmspec" }],
      synchronize: {
        fileEvents: vscode.workspace.createFileSystemWatcher("**/*.realm"),
      },
    };

    client = new LanguageClient(
      "realmspec",
      "RealmSpec Language Server",
      serverOptions,
      clientOptions
    );

    await client.start();
  };

  context.subscriptions.push(
    vscode.commands.registerCommand("realmspec.restartServer", async () => {
      if (client) {
        await client.stop();
        client = undefined;
      }
      await start();
      vscode.window.showInformationMessage("RealmSpec LSP restarted.");
    })
  );

  context.subscriptions.push(
    vscode.workspace.onDidChangeConfiguration(async (e) => {
      if (e.affectsConfiguration("realmspec.serverPath")) {
        if (client) {
          await client.stop();
          client = undefined;
        }
        await start();
      }
    })
  );

  await start();
}

export async function deactivate(): Promise<void> {
  if (client) {
    await client.stop();
    client = undefined;
  }
}
