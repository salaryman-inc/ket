// Private oracle. Only scalar results cross back from the restricted child.
import { spawnSync } from "node:child_process";
import ts from "../../sdk/typescript/node_modules/typescript/lib/typescript.js";

export function compile(files) {
  const options = { noEmit: true, strict: true, types: [], skipLibCheck: true, target: ts.ScriptTarget.ES2022 };
  const host = ts.createCompilerHost(options);
  const original = host.getSourceFile;
  host.getCurrentDirectory = () => "/";
  host.directoryExists = (path) => path === "/src" || ts.sys.directoryExists(path);
  host.fileExists = (path) => Object.hasOwn(files, path.replace(/^\//, "")) || ts.sys.fileExists(path);
  host.getSourceFile = (path, ...args) => {
    const text = files[path.replace(/^\//, "")];
    return text == null ? original(path, ...args) : ts.createSourceFile(path, text, options.target);
  };
  const program = ts.createProgram(Object.keys(files), options, host);
  return ts
    .getPreEmitDiagnostics(program)
    .map((d) => ts.flattenDiagnosticMessageText(d.messageText, " "))
    .join("\n");
}

export function accept({ kind, symbols }, files, cwd) {
  if (compile(files)) return false;
  const inputs = [-13, 0, 7, 41];
  const expected = [];
  const calls = [];
  for (const name of Object.keys(symbols)) {
    for (const x of inputs) {
      const core =
        kind === "refactor" ? x + 1 : kind === "collision" ? x * 2 + 3 : kind === "contract" ? x * 2 : x;
      const factor = name === "core" && kind === "contract";
      calls.push(name + "(" + x + (factor ? ", 5" : "") + ")");
      expected.push(
        factor
          ? x * 5
          : name.startsWith("feature")
            ? (kind === "collision" || (kind === "contract" && name !== Object.keys(symbols).at(-1)) ? x : core) +
              Number(name.slice(7)) +
              1
            : core,
      );
    }
  }
  const source = Object.values(files).join("\n").replaceAll("export ", "");
  const js = ts.transpile(source, { target: ts.ScriptTarget.ES2022 });
  const result = spawnSync(process.execPath, ["--permission", "--max-old-space-size=64", "-"], {
    cwd,
    env: {},
    timeout: 3000,
    encoding: "utf8",
    input: js + "\nconsole.log(JSON.stringify([" + calls.join(",") + "]));",
  });
  return result.status === 0 && result.stdout.trim() === JSON.stringify(expected);
}
