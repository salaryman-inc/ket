import type { Customer } from "./models.ts";

const CUSTOMERS: Record<string, Customer> = {
  c1: { id: "c1", email: "ava@acme.dev", plan: "enterprise" },
  c2: { id: "c2", email: "ben@acme.dev", plan: "starter" },
};

export function getCustomer(id: string): Customer | null {
  return CUSTOMERS[id] ?? null;
}

export function isEnterpriseCustomer(id: string): boolean {
  const c = getCustomer(id);
  return c?.plan === "enterprise";
}
