import { getCustomer } from "./customers.ts";
import { signReceipt } from "./ledger.ts";
import type { LineItem, OrderReceipt } from "./models.ts";
import { computeSubtotal, computeTax } from "./pricing.ts";

export function placeOrder(
  orderId: string,
  customerId: string,
  items: LineItem[],
): OrderReceipt {
  const customer = getCustomer(customerId);
  if (!customer) {
    throw new Error(`Unknown customer: ${customerId}`);
  }
  const subtotalCents = computeSubtotal(items);
  const taxCents = computeTax(subtotalCents);
  const totalCents = subtotalCents + taxCents;
  const signature = signReceipt(orderId, customer.id, totalCents);
  return {
    orderId,
    customerId: customer.id,
    subtotalCents,
    taxCents,
    totalCents,
    signature,
  };
}
