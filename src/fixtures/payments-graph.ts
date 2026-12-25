import { SemanticGraph } from "../core/graph.ts";
import type { SemanticNode, Witness } from "../core/types.ts";

export function createPaymentsSeed(): {
  graph: SemanticGraph;
  witnesses: Witness[];
} {
  const nodes: SemanticNode[] = [
    // Module: types
    {
      id: "ty_cents",
      module: "types",
      kind: "type",
      name: "Cents",
      exported: true,
      contract: {
        signature: "type @{self} = number",
        behaviorTags: ["integer_minor_units"],
      },
      body: "export type @{self} = number;",
      edges: [],
    },
    {
      id: "ty_user",
      module: "types",
      kind: "type",
      name: "User",
      exported: true,
      contract: {
        signature: 'interface @{self} { id: string; email: string; tier: "free" | "pro" }',
        behaviorTags: [],
      },
      body: `export interface @{self} {
  id: string;
  email: string;
  tier: "free" | "pro";
}`,
      edges: [],
    },
    {
      id: "ty_payment_result",
      module: "types",
      kind: "type",
      name: "PaymentResult",
      exported: true,
      contract: {
        signature:
          "interface @{self} { ok: boolean; chargedCents: @{ty_cents}; feeCents: @{ty_cents}; ref: string; reason?: string }",
        behaviorTags: [],
      },
      body: `export interface @{self} {
  ok: boolean;
  chargedCents: @{ty_cents};
  feeCents: @{ty_cents};
  ref: string;
  reason?: string;
}`,
      edges: [{ to: "ty_cents", kind: "uses_type" }],
    },

    // Module: users
    {
      id: "const_users",
      module: "users",
      kind: "const",
      name: "USERS_DB",
      exported: false,
      contract: {
        signature: "const @{self}: Record<string, @{ty_user}>",
        behaviorTags: [],
      },
      body: `const @{self}: Record<string, @{ty_user}> = {
  u1: { id: "u1", email: "ada@example.com", tier: "pro" },
  u2: { id: "u2", email: "bob@example.com", tier: "free" },
};`,
      edges: [{ to: "ty_user", kind: "uses_type" }],
    },
    {
      id: "fn_findUser",
      module: "users",
      kind: "function",
      name: "findUser",
      exported: true,
      contract: {
        signature: "function @{self}(id: string): @{ty_user} | null",
        behaviorTags: ["missing=returns_null", "non_throwing"],
      },
      body: `export function @{self}(id: string): @{ty_user} | null {
  return @{const_users}[id] ?? null;
}`,
      edges: [
        { to: "ty_user", kind: "uses_type" },
        { to: "const_users", kind: "reads" },
      ],
    },

    // Module: payments
    {
      id: "fn_calculateFee",
      module: "payments",
      kind: "function",
      name: "calculateFee",
      exported: true,
      contract: {
        signature: "function @{self}(amount: @{ty_cents}): @{ty_cents}",
        behaviorTags: ["deterministic"],
      },
      body: `export function @{self}(amount: @{ty_cents}): @{ty_cents} {
  return Math.floor(amount * 0.029) + 30;
}`,
      edges: [{ to: "ty_cents", kind: "uses_type" }],
    },
    {
      id: "fn_chargeCard",
      module: "payments",
      kind: "function",
      name: "chargeCard",
      exported: true,
      contract: {
        signature: "function @{self}(userId: string, amount: @{ty_cents}): @{ty_payment_result}",
        behaviorTags: ["includes_fee"],
      },
      body: `export function @{self}(userId: string, amount: @{ty_cents}): @{ty_payment_result} {
  const fee = @{fn_calculateFee}(amount);
  return {
    ok: true,
    chargedCents: amount + fee,
    feeCents: fee,
    ref: \`chg_\${userId}_\${amount}\`,
  };
}`,
      edges: [
        { to: "ty_cents", kind: "uses_type" },
        { to: "ty_payment_result", kind: "uses_type" },
        { to: "fn_calculateFee", kind: "calls" },
      ],
    },
    {
      id: "fn_processPayment",
      module: "payments",
      kind: "function",
      name: "processPayment",
      exported: true,
      contract: {
        signature:
          "function @{self}(userId: string, amount: @{ty_cents}, idempotencyKey?: string): @{ty_payment_result}",
        behaviorTags: ["rejects_non_positive"],
      },
      body: `export function @{self}(
  userId: string,
  amount: @{ty_cents},
  idempotencyKey?: string,
): @{ty_payment_result} {
  if (amount <= 0) {
    return {
      ok: false,
      chargedCents: 0,
      feeCents: 0,
      ref: "invalid",
      reason: "amount_must_be_positive",
    };
  }
  void idempotencyKey;
  return @{fn_chargeCard}(userId, amount);
}`,
      edges: [
        { to: "ty_cents", kind: "uses_type" },
        { to: "ty_payment_result", kind: "uses_type" },
        { to: "fn_chargeCard", kind: "calls" },
      ],
    },

    // Module: checkout
    {
      id: "fn_checkoutOrder",
      module: "checkout",
      kind: "function",
      name: "checkoutOrder",
      exported: true,
      contract: {
        signature: "function @{self}(userId: string, subtotal: @{ty_cents}): @{ty_payment_result}",
        behaviorTags: ["handles_missing_user"],
      },
      body: `export function @{self}(userId: string, subtotal: @{ty_cents}): @{ty_payment_result} {
  const user = @{fn_findUser}(userId);
  if (!user) {
    return {
      ok: false,
      chargedCents: 0,
      feeCents: 0,
      ref: "none",
      reason: "user_not_found",
    };
  }
  return @{fn_processPayment}(user.id, subtotal);
}`,
      edges: [
        { to: "ty_cents", kind: "uses_type" },
        { to: "ty_payment_result", kind: "uses_type" },
        { to: "fn_findUser", kind: "calls" },
        { to: "fn_processPayment", kind: "calls" },
      ],
    },

    // Module: audit
    {
      id: "fn_formatAuditEntry",
      module: "audit",
      kind: "function",
      name: "formatAuditEntry",
      exported: true,
      contract: {
        signature: "function @{self}(action: string, ref: string): string",
        behaviorTags: ["pure"],
      },
      body: `export function @{self}(action: string, ref: string): string {
  return \`[\${action}] \${ref}\`;
}`,
      edges: [],
    },
  ];

  const graph = new SemanticGraph(nodes.map((n) => [n.id, n]));

  const witnesses: Witness[] = [
    {
      id: "w_baseline_checkout",
      description: "Baseline checkout charges valid user with fee",
      targetNodes: ["fn_checkoutOrder"],
      code: `
        const okRes = @{fn_checkoutOrder}("u1", 1000);
        if (!okRes.ok || okRes.feeCents !== 59 || okRes.chargedCents !== 1059) {
          throw new Error("Unexpected checkout result: " + JSON.stringify(okRes));
        }
        const badRes = @{fn_checkoutOrder}("missing", 1000);
        if (badRes.ok || badRes.reason !== "user_not_found") {
          throw new Error("Expected missing user rejection: " + JSON.stringify(badRes));
        }
      `,
    },
  ];

  return { graph, witnesses };
}
