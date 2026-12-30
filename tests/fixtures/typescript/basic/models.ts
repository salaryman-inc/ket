export type MoneyCents = number;

export interface Customer {
  id: string;
  email: string;
  plan: "starter" | "growth" | "enterprise";
}

export interface LineItem {
  sku: string;
  quantity: number;
  unitPriceCents: MoneyCents;
}

export interface OrderReceipt {
  orderId: string;
  customerId: string;
  subtotalCents: MoneyCents;
  taxCents: MoneyCents;
  totalCents: MoneyCents;
  signature: string;
}
