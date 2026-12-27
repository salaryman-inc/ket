import * as cp from "child_process";
import * as vscode from "vscode";
import {
  buildResolveCommandArgs,
  composeReviewUiUrl,
  discoverDaemonDescriptor,
  getMachineSetting,
  resolveKetCliPath,
} from "./security";

export {
  buildResolveCommandArgs,
  composeReviewUiUrl,
  discoverDaemonDescriptor,
  getMachineSetting,
  isValidNodeId,
  normalizeLoopbackOrigin,
  parseDaemonDescriptor,
  resolveKetCliPath,
} from "./security";

interface LspPosition {
  line: number;
  character: number;
}

interface LspRange {
  start: LspPosition;
  end: LspPosition;
}

interface LspDiagnostic {
  range: LspRange;
  severity?: number;
  code?: string | number;
  source?: string;
  message: string;
}

interface LspCommand {
  title: string;
  command: string;
  arguments?: unknown[];
}

interface LspCodeLens {
  range: LspRange;
  command?: LspCommand;
}

interface LspCodeAction {
  title: string;
  kind?: string;
  command?: LspCommand;
}

interface LspHover {
  contents?: { kind?: string; value?: string } | string;
  range?: LspRange;
}

interface KetStatusParams {
  frontier: string;
  merkleRoot?: string;
  superpositionCount?: number;
  causalConflictCount?: number;
  conflictCount?: number;
  dirtySymbolCount?: number;
  pendingPatchCount?: number;
  syncState?: string;
  daemonUrl?: string | null;
}

interface RpcMessage {
  jsonrpc: string;
  id?: number;
  method?: string;
  params?: unknown;
  result?: unknown;
  error?: { code: number; message: string };
}

class KetLspClient {
  private proc: cp.ChildProcess | null = null;
  private buffer: Buffer = Buffer.from("");
  private nextId = 1;
  private pending = new Map<
    number,
    { resolve: (val: unknown) => void; reject: (err: Error) => void }
  >();
  private latestStatus: KetStatusParams | null = null;

  constructor(
    private readonly output: vscode.OutputChannel,
    private readonly diagnostics: vscode.DiagnosticCollection,
    private readonly statusBar: vscode.StatusBarItem
  ) {}

  public get status(): KetStatusParams | null {
    return this.latestStatus;
  }

  public async start(workspaceFolder?: vscode.WorkspaceFolder): Promise<void> {
    await this.stop();
    if (vscode.workspace.isTrusted === false) {
      this.statusBar.text = "Ket: untrusted workspace";
      this.statusBar.tooltip = "Trust this workspace to start ket-lsp.";
      this.statusBar.show();
      return;
    }
    const cfg = vscode.workspace.getConfiguration("ket");
    const serverPath = getMachineSetting<string>(cfg, "serverPath", "ket");
    const serverArgs = getMachineSetting<string[]>(cfg, "serverArgs", ["lsp"]);
    const cwd = workspaceFolder?.uri.fsPath;

    this.output.appendLine(`Starting Ket LSP: ${serverPath} ${serverArgs.join(" ")}`);
    const child = cp.spawn(serverPath, serverArgs, {
      cwd,
      env: process.env,
      stdio: "pipe",
      shell: false,
    });
    this.proc = child;
    this.buffer = Buffer.from("");

    child.stdout?.on("data", (chunk: Buffer) => this.onData(chunk));
    child.stderr?.on("data", (chunk: Buffer) => {
      this.output.appendLine(`[ket-lsp stderr] ${chunk.toString("utf8").trimEnd()}`);
    });
    child.on("error", (err: Error) => {
      this.output.appendLine(`Failed to start ket-lsp: ${err.message}`);
      this.statusBar.text = "Ket: offline";
      this.statusBar.tooltip = `Failed to launch ${serverPath}: ${err.message}`;
    });
    child.on("exit", (code: number | null) => {
      this.output.appendLine(`ket-lsp exited with code ${code ?? "null"}`);
      for (const [, waiter] of this.pending) {
        waiter.reject(new Error("ket-lsp exited"));
      }
      this.pending.clear();
    });

    const rootUri = workspaceFolder ? workspaceFolder.uri.toString() : null;
    await this.sendRequest("initialize", {
      processId: process.pid,
      rootUri,
      workspaceFolders: workspaceFolder
        ? [{ uri: workspaceFolder.uri.toString(), name: workspaceFolder.name }]
        : [],
      capabilities: {
        textDocument: {
          hover: { contentFormat: ["markdown", "plaintext"] },
          publishDiagnostics: {},
          codeLens: {},
          codeAction: {},
        },
      },
    });
    this.sendNotification("initialized", {});

    for (const doc of vscode.workspace.textDocuments) {
      if (doc.uri.scheme === "file") {
        this.didOpen(doc);
      }
    }
  }

  public async stop(): Promise<void> {
    const child = this.proc;
    this.proc = null;
    if (!child) return;
    try {
      await this.sendRequestOn(child, "shutdown", null);
      this.sendNotificationOn(child, "exit", null);
    } catch {
      child.kill();
    }
  }

  public didOpen(doc: vscode.TextDocument): void {
    this.sendNotification("textDocument/didOpen", {
      textDocument: {
        uri: doc.uri.toString(),
        languageId: doc.languageId,
        version: doc.version,
        text: doc.getText(),
      },
    });
  }

  public didChange(doc: vscode.TextDocument): void {
    this.sendNotification("textDocument/didChange", {
      textDocument: {
        uri: doc.uri.toString(),
        version: doc.version,
      },
      contentChanges: [{ text: doc.getText() }],
    });
  }

  public didSave(doc: vscode.TextDocument): void {
    this.sendNotification("textDocument/didSave", {
      textDocument: { uri: doc.uri.toString() },
      text: doc.getText(),
    });
  }

  public didClose(doc: vscode.TextDocument): void {
    this.sendNotification("textDocument/didClose", {
      textDocument: { uri: doc.uri.toString() },
    });
  }

  public async hover(
    doc: vscode.TextDocument,
    position: vscode.Position
  ): Promise<vscode.Hover | undefined> {
    const raw = (await this.sendRequest("textDocument/hover", {
      textDocument: { uri: doc.uri.toString() },
      position: { line: position.line, character: position.character },
    })) as LspHover | null;
    if (!raw || !raw.contents) return undefined;
    const text = typeof raw.contents === "string" ? raw.contents : raw.contents.value ?? "";
    if (!text) return undefined;
    const md = new vscode.MarkdownString(text);
    md.isTrusted = false;
    const range = raw.range ? toVscodeRange(raw.range) : undefined;
    return new vscode.Hover(md, range);
  }

  public async codeLens(doc: vscode.TextDocument): Promise<vscode.CodeLens[]> {
    const raw = (await this.sendRequest("textDocument/codeLens", {
      textDocument: { uri: doc.uri.toString() },
    })) as LspCodeLens[] | null;
    if (!Array.isArray(raw)) return [];
    return raw.map((item) => new vscode.CodeLens(toVscodeRange(item.range), item.command));
  }

  public async codeActions(
    doc: vscode.TextDocument,
    range: vscode.Range
  ): Promise<vscode.CodeAction[]> {
    const raw = (await this.sendRequest("textDocument/codeAction", {
      textDocument: { uri: doc.uri.toString() },
      range: {
        start: { line: range.start.line, character: range.start.character },
        end: { line: range.end.line, character: range.end.character },
      },
      context: { diagnostics: [] },
    })) as LspCodeAction[] | null;
    if (!Array.isArray(raw)) return [];
    return raw.map((item) => {
      const action = new vscode.CodeAction(item.title, vscode.CodeActionKind.QuickFix);
      action.command = item.command;
      return action;
    });
  }

  private sendRequest(method: string, params: unknown): Promise<unknown> {
    if (!this.proc) {
      return Promise.reject(new Error("ket-lsp is not running"));
    }
    return this.sendRequestOn(this.proc, method, params);
  }

  private sendRequestOn(
    child: cp.ChildProcess,
    method: string,
    params: unknown
  ): Promise<unknown> {
    const id = this.nextId++;
    const payload = JSON.stringify({ jsonrpc: "2.0", id, method, params });
    this.writeRaw(child, payload);
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
    });
  }

  private sendNotification(method: string, params: unknown): void {
    if (!this.proc) return;
    this.sendNotificationOn(this.proc, method, params);
  }

  private sendNotificationOn(child: cp.ChildProcess, method: string, params: unknown): void {
    const payload = JSON.stringify({ jsonrpc: "2.0", method, params });
    this.writeRaw(child, payload);
  }

  private writeRaw(child: cp.ChildProcess, jsonBody: string): void {
    const byteLen = Buffer.byteLength(jsonBody, "utf8");
    const frame = `Content-Length: ${byteLen}\r\n\r\n${jsonBody}`;
    child.stdin?.write(frame);
  }

  private onData(chunk: Buffer): void {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    for (;;) {
      const sep = this.buffer.indexOf("\r\n\r\n");
      if (sep < 0) return;
      const header = this.buffer.subarray(0, sep).toString("utf8");
      const match = /content-length:\s*(\d+)/i.exec(header);
      if (!match) {
        this.buffer = this.buffer.subarray(sep + 4);
        continue;
      }
      const len = Number(match[1]);
      const bodyStart = sep + 4;
      if (this.buffer.length < bodyStart + len) return;
      const body = this.buffer.subarray(bodyStart, bodyStart + len).toString("utf8");
      this.buffer = this.buffer.subarray(bodyStart + len);
      try {
        const msg = JSON.parse(body) as RpcMessage;
        this.handleMessage(msg);
      } catch (err) {
        this.output.appendLine(`Malformed LSP JSON: ${String(err)}`);
      }
    }
  }

  private handleMessage(msg: RpcMessage): void {
    if (typeof msg.id === "number" && !msg.method) {
      const waiter = this.pending.get(msg.id);
      if (!waiter) return;
      this.pending.delete(msg.id);
      if (msg.error) {
        waiter.reject(new Error(msg.error.message));
      } else {
        waiter.resolve(msg.result);
      }
      return;
    }

    if (msg.method === "textDocument/publishDiagnostics") {
      const params = msg.params as { uri: string; diagnostics: LspDiagnostic[] };
      const uri = vscode.Uri.parse(params.uri);
      const converted = (params.diagnostics || []).map((d) => {
        const diag = new vscode.Diagnostic(
          toVscodeRange(d.range),
          d.message,
          toVscodeSeverity(d.severity)
        );
        diag.source = d.source ?? "ket";
        diag.code = d.code;
        return diag;
      });
      this.diagnostics.set(uri, converted);
      return;
    }

    if (msg.method === "ket/status") {
      const st = msg.params as KetStatusParams;
      this.latestStatus = st;
      const conflicts = st.conflictCount ?? st.dirtySymbolCount ?? 0;
      const label = conflicts === 1 ? "1 conflict" : `${conflicts} conflicts`;
      this.statusBar.text = `Ket: ${st.frontier} | ${label}`;
      this.statusBar.backgroundColor =
        conflicts > 0 ? new vscode.ThemeColor("statusBarItem.warningBackground") : undefined;
      this.statusBar.tooltip = [
        `Frontier: ${st.frontier}`,
        `Merkle: ${(st.merkleRoot ?? "").slice(0, 16) || "n/a"}`,
        `Superpositions: ${st.superpositionCount ?? 0}`,
        `Causal Conflicts: ${st.causalConflictCount ?? 0}`,
        `Sync: ${st.syncState ?? "unknown"}`,
        st.daemonUrl ? `Web UI: ${st.daemonUrl}` : "Local offline read-only mode",
      ].join("\n");
      this.statusBar.show();
    }
  }
}

function toVscodeRange(r: LspRange): vscode.Range {
  return new vscode.Range(
    new vscode.Position(r.start.line, r.start.character),
    new vscode.Position(r.end.line, r.end.character)
  );
}

function toVscodeSeverity(sev?: number): vscode.DiagnosticSeverity {
  switch (sev) {
    case 2:
      return vscode.DiagnosticSeverity.Warning;
    case 3:
      return vscode.DiagnosticSeverity.Information;
    case 4:
      return vscode.DiagnosticSeverity.Hint;
    default:
      return vscode.DiagnosticSeverity.Error;
  }
}

function buildReviewUiUrl(
  client: KetLspClient,
  nodeId?: string,
  daemonUrlArg?: string
): string | null {
  if (vscode.workspace.isTrusted === false) return null;
  const cfg = vscode.workspace.getConfiguration("ket");
  const cfgUrl = getMachineSetting<string>(cfg, "webUiUrl", "").trim();
  const folderPath = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
  const descriptor = discoverDaemonDescriptor(folderPath);
  return composeReviewUiUrl({
    cfgUrl,
    daemonUrlArg,
    statusDaemonUrl: client.status?.daemonUrl,
    descriptor,
    nodeId,
  });
}

let activeClient: KetLspClient | null = null;

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  const output = vscode.window.createOutputChannel("Ket LSP");
  const diagnostics = vscode.languages.createDiagnosticCollection("ket");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBar.command = "ket.openReviewUi";
  statusBar.text = "Ket: connecting...";
  statusBar.show();

  const client = new KetLspClient(output, diagnostics, statusBar);
  activeClient = client;

  const selector: vscode.DocumentSelector = [{ scheme: "file" }];

  context.subscriptions.push(
    output,
    diagnostics,
    statusBar,
    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (doc.uri.scheme === "file") client.didOpen(doc);
    }),
    vscode.workspace.onDidChangeTextDocument((ev) => {
      if (ev.document.uri.scheme === "file") client.didChange(ev.document);
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (doc.uri.scheme === "file") client.didSave(doc);
    }),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      if (doc.uri.scheme === "file") client.didClose(doc);
    }),
    vscode.languages.registerHoverProvider(selector, {
      provideHover: async (doc, pos) => client.hover(doc, pos).catch(() => undefined),
    }),
    vscode.languages.registerCodeLensProvider(selector, {
      provideCodeLenses: async (doc) => client.codeLens(doc).catch(() => []),
    }),
    vscode.languages.registerCodeActionsProvider(selector, {
      provideCodeActions: async (doc, range) => client.codeActions(doc, range).catch(() => []),
    }),
    vscode.commands.registerCommand("ket.openReviewUi", async () => {
      if (vscode.workspace.isTrusted === false) {
        await vscode.window.showWarningMessage(
          "Ket cannot open a workspace daemon Web Review UI in an untrusted workspace."
        );
        return;
      }
      const url = buildReviewUiUrl(client);
      if (!url) {
        await vscode.window.showWarningMessage(
          "No running ket serve-http daemon found. Start one with `ket serve-http .`."
        );
        return;
      }
      await vscode.env.openExternal(vscode.Uri.parse(url));
    }),
    vscode.commands.registerCommand(
      "ket.openSuperpositionDiff",
      async (nodeId?: unknown, _symbol?: unknown, daemonUrl?: unknown) => {
        if (vscode.workspace.isTrusted === false) {
          await vscode.window.showWarningMessage(
            "Ket cannot open a workspace daemon Web Review UI in an untrusted workspace."
          );
          return;
        }
        const url = buildReviewUiUrl(
          client,
          typeof nodeId === "string" ? nodeId : undefined,
          typeof daemonUrl === "string" ? daemonUrl : undefined
        );
        if (!url) {
          await vscode.window.showWarningMessage(
            "No running ket serve-http daemon found. Start one with `ket serve-http .`."
          );
          return;
        }
        await vscode.env.openExternal(vscode.Uri.parse(url));
      }
    ),
    vscode.commands.registerCommand("ket.resolveSuperposition", async (nodeId?: unknown) => {
      if (vscode.workspace.isTrusted === false) {
        await vscode.window.showWarningMessage(
          "Ket cannot run `ket resolve` in an untrusted workspace. Trust this workspace first."
        );
        return;
      }
      const args = buildResolveCommandArgs(nodeId);
      if (!args) {
        if (typeof nodeId === "string" && nodeId.length > 0) {
          await vscode.window.showErrorMessage(
            "Refusing to run `ket resolve`: invalid superposition nodeId."
          );
        } else {
          await vscode.window.showInformationMessage(
            "Invoke this command from a Ket superposition CodeLens or quick fix."
          );
        }
        return;
      }
      const cfg = vscode.workspace.getConfiguration("ket");
      const serverPath = getMachineSetting<string>(cfg, "serverPath", "ket");
      const cliPath = resolveKetCliPath(serverPath);
      const folder = vscode.workspace.workspaceFolders?.[0];
      const execution = new vscode.ProcessExecution(
        cliPath,
        args,
        folder ? { cwd: folder.uri.fsPath } : undefined
      );
      const task = new vscode.Task(
        { type: "ket", command: "resolve" },
        folder ?? vscode.TaskScope.Global,
        `ket resolve ${args[2]}`,
        "ket",
        execution
      );
      task.presentationOptions = {
        reveal: vscode.TaskRevealKind.Always,
        focus: true,
        panel: vscode.TaskPanelKind.Dedicated,
      };
      await vscode.tasks.executeTask(task);
    }),
    vscode.commands.registerCommand("ket.restartServer", async () => {
      if (vscode.workspace.isTrusted === false) {
        await vscode.window.showWarningMessage(
          "Ket cannot start ket-lsp in an untrusted workspace. Trust this workspace first."
        );
        return;
      }
      await client.start(vscode.workspace.workspaceFolders?.[0]);
      await vscode.window.showInformationMessage("Restarted ket-lsp language server.");
    })
  );

  if (typeof vscode.workspace.onDidGrantWorkspaceTrust === "function") {
    context.subscriptions.push(
      vscode.workspace.onDidGrantWorkspaceTrust(() => {
        void client.start(vscode.workspace.workspaceFolders?.[0]);
      })
    );
  }

  await client.start(vscode.workspace.workspaceFolders?.[0]);
}

export async function deactivate(): Promise<void> {
  if (activeClient) {
    await activeClient.stop();
    activeClient = null;
  }
}
