import assert from "node:assert/strict";
import ts from "../../sdk/typescript/node_modules/typescript/lib/typescript.js";

export const workloads = ["shared", "refactor", "contract", "collision", "control"];

// Model output is data. Only this arithmetic subset ever reaches a project runner.
export function expression(input) {
  assert(typeof input === "string" && input.length <= 160 && !/[\r\n]/.test(input));
  const tokens = input.match(/\d+|[a-zA-Z]+|[^\s]/g) ?? [];
  assert(tokens.length && tokens.every((t) => /^(?:\d+|x|factor|core|moved|[-+*(),])$/.test(t)));
  const code = tokens.join(" ");
  const file = ts.createSourceFile("expr.ts", code, ts.ScriptTarget.Latest, true);
  assert(!file.parseDiagnostics.length && file.statements.length === 1);
  function check(node) {
    if (ts.isNumericLiteral(node)) return;
    if (ts.isIdentifier(node)) return assert(["x", "factor"].includes(node.text));
    if (ts.isParenthesizedExpression(node)) return check(node.expression);
    if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.MinusToken) return check(node.operand);
    if (ts.isBinaryExpression(node) && ["+", "-", "*"].includes(node.operatorToken.getText())) {
      check(node.left);
      return check(node.right);
    }
    assert(ts.isCallExpression(node) && ["core", "moved"].includes(node.expression.getText()));
    node.arguments.forEach(check);
  }
  check(file.statements[0].expression);
  return code;
}

export function fixture(kind, n) {
  const files = {},
    jobs = [],
    symbols = {};
  const add = (name, body, file = "math") => {
    const path = "src/" + file + ".ts";
    const code = declaration(name, body);
    files[path] = (files[path] ?? "") + code + (kind === "contract" ? "\n\n" : "\n");
    symbols[name] = { path, code, module: "src__" + file };
  };
  const job = (intent, edits, repair = edits) => jobs.push({ intent, edits, repair });
  if (kind === "refactor") {
    add("core", "x - 1");
    add("moved", "0");
    job("Move core's calculation into moved and delegate from core.", { moved: "x - 1", core: "moved(x)" });
    job(
      "Fix core to add one instead of subtracting. Preserve delegation if present.",
      { core: "x + 1" },
      { core: "moved(x)", moved: "x + 1" },
    );
  } else if (kind === "contract") {
    add("core", "x * 2");
    job("Require a second parameter factor in core and multiply x by it.", { core: "x * factor" });
  } else if (kind === "collision") {
    add("core", "x");
    job("Double x before any offset in core.", { core: "x * 2" });
    job("Add three to core's result.", { core: "x + 3" }, { core: "x * 2 + 3" });
  } else if (kind === "shared") files["src/units.ts"] = "export type Unit = number;\n";
  for (let i = jobs.length; i < n; i++) {
    const name = "feature" + i;
    add(name, "0", kind === "control" ? name : "math");
    const caller = kind === "refactor" || (kind === "contract" && i === n - 1);
    const intent = caller ? "Call core(x) using its current signature (factor 2 if required)" : "Use x";
    job(
      intent + " and add " + (i + 1) + " in " + name + ".",
      { [name]: (caller ? "core(x)" : "x") + " + " + (i + 1) },
      { [name]: (kind === "contract" && caller ? "core(x, 2)" : caller ? "core(x)" : "x") + " + " + (i + 1) },
    );
  }
  return { kind, files, jobs, symbols };
}

function declaration(name, body, factor = false) {
  return `export function ${name}(x: number${factor ? ", factor: number" : ""}): number { return ${body}; }`;
}

export function render(kind, edits) {
  return Object.fromEntries(
    Object.entries(edits).map(([name, value]) => {
      const body = expression(value);
      if (kind === "shared") {
        const delta = Number(name.slice(7)) + 1;
        return [
          name,
          `export function ${name}(x: number): number { type Amount = import("./units").Unit; function calculate(x: Amount): Amount { return ${body}; } if (calculate(0) !== ${delta}) throw Error("offset"); return calculate(x); }`,
        ];
      }
      return [name, declaration(name, body, kind === "contract" && name === "core")];
    }),
  );
}
