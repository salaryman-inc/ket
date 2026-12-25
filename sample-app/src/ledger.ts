import { createHash } from "node:crypto";
import type { MoneyCents } from "./models.ts";

export function signReceipt(
  orderId: string,
  customerId: string,
  totalCents: MoneyCents,
): string {
  return createHash("sha256")
    .update(`${orderId}:${customerId}:${totalCents}`)
    .digest("hex")
    .slice(0, 16);
}
