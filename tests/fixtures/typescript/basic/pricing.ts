import type { LineItem, MoneyCents } from "./models.ts";

export function computeSubtotal(items: LineItem[]): MoneyCents {
  let total = 0;
  for (const item of items) {
    total += item.quantity * item.unitPriceCents;
  }
  return total;
}

export function computeTax(subtotalCents: MoneyCents): MoneyCents {
  return Math.floor(subtotalCents * 0.0825);
}
