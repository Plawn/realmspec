import * as vscode from "vscode";
import {
  LanguageClient,
  LanguageClientOptions,
  ServerOptions,
} from "vscode-languageclient/node";

let client: LanguageClient | undefined;
let watcher: vscode.FileSystemWatcher | undefined;

async function stopClient(): Promise<void> {
  if (client) {
    await client.stop();
    client = undefined;
  }
  if (watcher) {
    watcher.dispose();
    watcher = undefined;
  }
}

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  const start = async () => {
    await stopClient();

    const config = vscode.workspace.getConfiguration("realmspec");
    const serverPath = config.get<string>("serverPath", "realmspec");

    const serverOptions: ServerOptions = {
      command: serverPath,
      args: ["lsp"],
    };

    watcher = vscode.workspace.createFileSystemWatcher("**/*.realm");
    const clientOptions: LanguageClientOptions = {
      documentSelector: [{ scheme: "file", language: "realmspec" }],
      synchronize: {
        fileEvents: watcher,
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
      await start();
      vscode.window.showInformationMessage("RealmSpec LSP restarted.");
    })
  );

  context.subscriptions.push(
    vscode.workspace.onDidChangeConfiguration(async (e) => {
      if (e.affectsConfiguration("realmspec.serverPath")) {
        await start();
      }
    })
  );

  await start();
}

export async function deactivate(): Promise<void> {
  await stopClient();
}
