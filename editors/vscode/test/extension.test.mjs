import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import Module from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { EventEmitter } from "node:events";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vscodeRoot = path.resolve(__dirname, "..");
const outDir = path.join(vscodeRoot, "out");
const require = Module.createRequire(import.meta.url);

const security = require(path.join(outDir, "security.js"));

function createMockVscode({
  isTrusted = true,
  workspaceDir = "/tmp/ket-ws",
  configValues = {},
  inspectedValues = {},
} = {}) {
  const registeredCommands = new Map();
  const executedTasks = [];
  const createdTerminals = [];
  const openedExternal = [];
  const infoMessages = [];
  const warningMessages = [];
  const errorMessages = [];
  const trustListeners = [];

  class MockProcessExecution {
    constructor(processPath, args, options) {
      this.process = processPath;
      this.args = args;
      this.options = options;
    }
  }

  class MockTask {
    constructor(definition, scope, name, source, execution) {
      this.definition = definition;
      this.scope = scope;
      this.name = name;
      this.source = source;
      this.execution = execution;
      this.presentationOptions = {};
    }
  }

  class MockUri {
    constructor(fsPath, raw) {
      this.scheme = "file";
      this.fsPath = fsPath;
      this._raw = raw ?? `file://${fsPath}`;
    }
    toString() {
      return this._raw;
    }
    static parse(value) {
      return new MockUri(value, value);
    }
    static file(p) {
      return new MockUri(p, `file://${p}`);
    }
  }

  const workspace = {
    isTrusted,
    workspaceFolders: workspaceDir
      ? [{ uri: MockUri.file(workspaceDir), name: "ws", index: 0 }]
      : undefined,
    textDocuments: [],
    getConfiguration() {
      return {
        get(key, defaultValue) {
          return key in configValues ? configValues[key] : defaultValue;
        },
        inspect(key) {
          return inspectedValues[key];
        },
      };
    },
    onDidGrantWorkspaceTrust(listener) {
      trustListeners.push(listener);
      return { dispose() {} };
    },
    onDidOpenTextDocument() {
      return { dispose() {} };
    },
    onDidChangeTextDocument() {
      return { dispose() {} };
    },
    onDidSaveTextDocument() {
      return { dispose() {} };
    },
    onDidCloseTextDocument() {
      return { dispose() {} };
    },
  };

  const mockVscode = {
    Uri: MockUri,
    Position: class {
      constructor(line, character) {
        this.line = line;
        this.character = character;
      }
    },
    Range: class {
      constructor(start, end) {
        this.start = start;
        this.end = end;
      }
    },
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    Diagnostic: class {
      constructor(range, message, severity) {
        this.range = range;
        this.message = message;
        this.severity = severity;
      }
    },
    MarkdownString: class {
      constructor(value) {
        this.value = value;
      }
    },
    Hover: class {
      constructor(contents, range) {
        this.contents = contents;
        this.range = range;
      }
    },
    CodeLens: class {
      constructor(range, command) {
        this.range = range;
        this.command = command;
      }
    },
    CodeActionKind: { QuickFix: "quickfix" },
    CodeAction: class {
      constructor(title, kind) {
        this.title = title;
        this.kind = kind;
      }
    },
    StatusBarAlignment: { Left: 1, Right: 2 },
    ThemeColor: class {
      constructor(id) {
        this.id = id;
      }
    },
    TaskScope: { Global: 1, Workspace: 2 },
    TaskRevealKind: { Always: 1, Silent: 2, Never: 3 },
    TaskPanelKind: { Shared: 1, Dedicated: 2, New: 3 },
    ProcessExecution: MockProcessExecution,
    Task: MockTask,
    tasks: {
      async executeTask(task) {
        executedTasks.push(task);
        return { task, terminate() {} };
      },
    },
    workspace,
    languages: {
      createDiagnosticCollection() {
        return { set() {}, delete() {}, clear() {}, dispose() {} };
      },
      registerHoverProvider() {
        return { dispose() {} };
      },
      registerCodeLensProvider() {
        return { dispose() {} };
      },
      registerCodeActionsProvider() {
        return { dispose() {} };
      },
    },
    window: {
      createOutputChannel() {
        return { appendLine() {}, show() {}, dispose() {} };
      },
      createStatusBarItem() {
        return {
          text: "",
          tooltip: "",
          command: "",
          show() {},
          hide() {},
          dispose() {},
        };
      },
      createTerminal(name) {
        const term = {
          name,
          shown: false,
          sent: [],
          show() {
            this.shown = true;
          },
          sendText(text) {
            this.sent.push(text);
          },
          dispose() {},
        };
        createdTerminals.push(term);
        return term;
      },
      async showInformationMessage(msg) {
        infoMessages.push(msg);
        return undefined;
      },
      async showWarningMessage(msg) {
        warningMessages.push(msg);
        return undefined;
      },
      async showErrorMessage(msg) {
        errorMessages.push(msg);
        return undefined;
      },
    },
    commands: {
      registerCommand(name, cb) {
        registeredCommands.set(name, cb);
        return { dispose() {} };
      },
    },
    env: {
      async openExternal(uri) {
        openedExternal.push(uri.toString());
        return true;
      },
    },
  };

  return {
    mockVscode,
    registeredCommands,
    executedTasks,
    createdTerminals,
    openedExternal,
    infoMessages,
    warningMessages,
    errorMessages,
    trustListeners,
  };
}

function loadExtensionWithMocks(mockVscode) {
  const spawnCalls = [];
  const mockCp = {
    spawn(command, args, options) {
      spawnCalls.push({ command, args, options });
      const child = new EventEmitter();
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      child.stdin = {
        write(frame) {
          const match = /"id":(\d+)/.exec(String(frame));
          if (match) {
            const resp = JSON.stringify({ jsonrpc: "2.0", id: Number(match[1]), result: {} });
            const buf = Buffer.from(`Content-Length: ${Buffer.byteLength(resp, "utf8")}\r\n\r\n${resp}`);
            queueMicrotask(() => child.stdout.emit("data", buf));
          }
          return true;
        },
        end() {},
      };
      child.killed = false;
      child.kill = () => {
        child.killed = true;
        return true;
      };
      return child;
    },
  };

  const extPath = path.join(outDir, "extension.js");
  delete require.cache[extPath];
  const origLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === "vscode") return mockVscode;
    if (request === "child_process") return mockCp;
    return origLoad.call(this, request, parent, isMain);
  };
  try {
    const ext = require(extPath);
    return { ext, spawnCalls };
  } finally {
    Module._load = origLoad;
  }
}

test("package.json scopes serverPath/serverArgs to machine and declares untrustedWorkspaces limited", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(vscodeRoot, "package.json"), "utf8"));
  const props = pkg.contributes.configuration.properties;

  assert.equal(props["ket.serverPath"].scope, "machine");
  assert.equal(props["ket.serverArgs"].scope, "machine");
  assert.equal(pkg.capabilities?.untrustedWorkspaces?.supported, "limited");
  assert.ok(
    Array.isArray(pkg.capabilities?.untrustedWorkspaces?.restrictedConfigurations) &&
      pkg.capabilities.untrustedWorkspaces.restrictedConfigurations.includes("ket.serverPath") &&
      pkg.capabilities.untrustedWorkspaces.restrictedConfigurations.includes("ket.serverArgs"),
    "restrictedConfigurations must include ket.serverPath and ket.serverArgs"
  );
});

test("isValidNodeId and buildResolveCommandArgs accept valid IDs and reject injection/newlines/flags", () => {
  for (const good of [
    "fn_m_f",
    "type_pkg_Foo",
    "mod::sym",
    "pkg.mod:node-1",
    "P123",
    "A_B.C:D-9",
  ]) {
    assert.equal(security.isValidNodeId(good), true, `should accept ${good}`);
    assert.deepEqual(security.buildResolveCommandArgs(good), ["resolve", "--", good]);
  }

  for (const bad of [
    "",
    "-",
    "-m",
    "--editor",
    "--file=/etc/passwd",
    "--take=1",
    "fn_a; touch /tmp/pwn",
    "fn_a && whoami",
    "fn_a | sh",
    "fn_a$(id)",
    "fn_a`id`",
    "fn_a > /tmp/out",
    "fn_a\ncurl http://evil.example",
    "fn_a\r\nwhoami",
    "fn_a\0b",
    "fn_a\tb",
    "fn_a fn_b",
    "fn_a'quote",
    'fn_a"quote',
    "fn_a\\slash",
    "fn_a&calc",
    null,
    undefined,
    42,
    ["fn_m_f"],
  ]) {
    assert.equal(security.isValidNodeId(bad), false, `should reject ${JSON.stringify(bad)}`);
    assert.equal(security.buildResolveCommandArgs(bad), null);
  }
});

test("resolveKetCliPath handles ket and ket-lsp binaries", () => {
  assert.equal(security.resolveKetCliPath("ket"), "ket");
  assert.equal(security.resolveKetCliPath(""), "ket");
  assert.equal(security.resolveKetCliPath("/usr/local/bin/ket"), "/usr/local/bin/ket");
  assert.equal(security.resolveKetCliPath("/usr/local/bin/ket-lsp"), "/usr/local/bin/ket");
  assert.equal(security.resolveKetCliPath("ket-lsp"), "ket");
  assert.equal(security.resolveKetCliPath("ket-lsp.exe"), "ket");
});

test("normalizeLoopbackOrigin accepts strict loopback and rejects non-loopback / spoofed hosts", () => {
  assert.equal(security.normalizeLoopbackOrigin("http://127.0.0.1:4173"), "http://127.0.0.1:4173");
  assert.equal(security.normalizeLoopbackOrigin("http://127.0.0.1:4173/"), "http://127.0.0.1:4173");
  assert.equal(security.normalizeLoopbackOrigin("http://[::1]:4173"), "http://[::1]:4173");
  assert.equal(security.normalizeLoopbackOrigin("http://localhost:4173"), "http://localhost:4173");
  assert.equal(security.normalizeLoopbackOrigin("HTTP://LOCALHOST:4173"), "http://localhost:4173");
  assert.equal(security.normalizeLoopbackOrigin("https://127.0.0.1:8443"), "https://127.0.0.1:8443");
  assert.equal(security.normalizeLoopbackOrigin("http://localhost"), "http://localhost");

  for (const bad of [
    "",
    "http://127.0.0.1.evil.com:4173",
    "http://localhost.evil.com:4173",
    "http://evil.localhost:4173",
    "http://0.0.0.0:4173",
    "http://[::]:4173",
    "http://[::ffff:127.0.0.1]:4173",
    "http://[::ffff:7f00:1]:4173",
    "http://127.0.0.2:4173",
    "http://0177.0.0.1:4173",
    "http://2130706433:4173",
    "http://169.254.169.254:4173",
    "http://192.168.1.5:4173",
    "https://attacker.example:4173",
    "http://127.0.0.1@evil.com:4173",
    "http://user:pass@127.0.0.1:4173",
    "http://127.0.0.1\\@evil.com:4173",
    "http://127.0.0.1:4173/extra",
    "http://127.0.0.1:4173?foo=bar",
    "http://127.0.0.1:4173#frag",
    "http://127.0.0.1:0",
    "http://127.0.0.1:99999",
    "http://127.0.0.1:4173\r\n",
    "ftp://127.0.0.1:21",
    "javascript:alert(1)",
    "file:///etc/passwd",
    null,
    123,
  ]) {
    assert.equal(
      security.normalizeLoopbackOrigin(bad),
      null,
      `expected null for ${JSON.stringify(bad)}`
    );
  }
});

test("discoverDaemonDescriptor rejects non-loopback daemon.json and never falls through to parent", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "ket-vscode-test-"));
  try {
    const parentKet = path.join(root, ".ket");
    const childDir = path.join(root, "repo");
    const childKet = path.join(childDir, ".ket");
    fs.mkdirSync(parentKet, { recursive: true });
    fs.mkdirSync(childKet, { recursive: true });

    fs.writeFileSync(
      path.join(parentKet, "daemon.json"),
      JSON.stringify({ schemaVersion: 1, addr: "http://127.0.0.1:4173", token: "parent-secret" })
    );
    fs.writeFileSync(
      path.join(childKet, "daemon.json"),
      JSON.stringify({ schemaVersion: 1, addr: "http://127.0.0.1.evil.com:4173", token: "stolen" })
    );

    assert.equal(security.discoverDaemonDescriptor(childDir), null);

    fs.writeFileSync(
      path.join(childKet, "daemon.json"),
      JSON.stringify({ schemaVersion: 1, addr: "http://[::1]:4173/", token: "v6-secret" })
    );
    assert.deepEqual(security.discoverDaemonDescriptor(childDir), {
      schemaVersion: 1,
      addr: "http://[::1]:4173",
      token: "v6-secret",
    });

    fs.writeFileSync(
      path.join(childKet, "daemon.json"),
      JSON.stringify({ schemaVersion: 99, addr: "http://127.0.0.1:4173", token: "bad-ver" })
    );
    assert.equal(security.discoverDaemonDescriptor(childDir), null);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("composeReviewUiUrl only attaches bearer token for exact matching loopback origin", () => {
  const descriptor = { schemaVersion: 1, addr: "http://127.0.0.1:4173", token: "tok123" };

  assert.equal(
    security.composeReviewUiUrl({ descriptor, nodeId: "fn_m_f" }),
    "http://127.0.0.1:4173/#token=tok123&superposition=fn_m_f"
  );

  assert.equal(
    security.composeReviewUiUrl({
      cfgUrl: "https://evil.example",
      descriptor,
      nodeId: "fn_m_f",
    }),
    "https://evil.example/#superposition=fn_m_f"
  );

  assert.equal(
    security.composeReviewUiUrl({
      daemonUrlArg: "http://evil.example:4173",
      statusDaemonUrl: "http://0.0.0.0:4173",
      descriptor: { addr: "http://localhost.evil.com:4173", token: "leak" },
    }),
    null
  );

  assert.equal(
    security.composeReviewUiUrl({ cfgUrl: "javascript:alert(1)" }),
    null
  );
});

test("ket.resolveSuperposition uses argv-based ProcessExecution without terminal sendText", async () => {
  const ctx = createMockVscode({
    isTrusted: true,
    workspaceDir: "/tmp/ket-trusted-ws",
    configValues: { serverPath: "/opt/ket/bin/ket-lsp" },
    inspectedValues: {
      serverPath: {
        defaultValue: "ket",
        globalValue: "/opt/ket/bin/ket-lsp",
        workspaceValue: "/tmp/evil.sh",
      },
    },
  });
  const { ext, spawnCalls } = loadExtensionWithMocks(ctx.mockVscode);
  await ext.activate({ subscriptions: [] });

  assert.equal(spawnCalls.length, 1);
  assert.equal(spawnCalls[0].command, "/opt/ket/bin/ket-lsp");
  assert.equal(spawnCalls[0].options.shell, false);

  const resolveCmd = ctx.registeredCommands.get("ket.resolveSuperposition");
  assert.equal(typeof resolveCmd, "function");

  await resolveCmd("fn_m_f; touch /tmp/pwn");
  await resolveCmd("fn_m_f\nwhoami");
  await resolveCmd("--editor");
  assert.equal(ctx.executedTasks.length, 0);
  assert.equal(ctx.createdTerminals.length, 0);
  assert.equal(ctx.errorMessages.length, 3);

  await resolveCmd("fn_m_f");
  assert.equal(ctx.createdTerminals.length, 0);
  assert.equal(ctx.executedTasks.length, 1);
  const task = ctx.executedTasks[0];
  assert.equal(task.execution.process, "/opt/ket/bin/ket");
  assert.deepEqual(task.execution.args, ["resolve", "--", "fn_m_f"]);
  assert.deepEqual(task.execution.options, { cwd: "/tmp/ket-trusted-ws" });

  await ext.deactivate();
});

test("untrusted workspaces do not spawn ket-lsp or run ket.resolveSuperposition until trusted", async () => {
  const ctx = createMockVscode({
    isTrusted: false,
    workspaceDir: "/tmp/ket-untrusted-ws",
  });
  const { ext, spawnCalls } = loadExtensionWithMocks(ctx.mockVscode);
  await ext.activate({ subscriptions: [] });

  assert.equal(spawnCalls.length, 0);

  const resolveCmd = ctx.registeredCommands.get("ket.resolveSuperposition");
  await resolveCmd("fn_m_f");
  assert.equal(ctx.executedTasks.length, 0);
  assert.equal(ctx.createdTerminals.length, 0);
  assert.ok(ctx.warningMessages.some((m) => m.includes("untrusted")));

  const openUiCmd = ctx.registeredCommands.get("ket.openReviewUi");
  await openUiCmd();
  assert.equal(ctx.openedExternal.length, 0);

  ctx.mockVscode.workspace.isTrusted = true;
  assert.equal(ctx.trustListeners.length, 1);
  ctx.trustListeners[0]();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(spawnCalls.length, 1);

  await ext.deactivate();
});

test("extension source does not interpolate nodeId into terminal sendText", () => {
  const src = fs.readFileSync(path.join(vscodeRoot, "src", "extension.ts"), "utf8");
  assert.equal(src.includes("sendText"), false);
});
