import { Account as UserAccount, pickField } from "./index.ts";

export function createStarterAccount(owner: string): string {
  const acct = new UserAccount(owner, 500);
  acct.deposit(250);
  const id = pickField(acct, "id");
  return `${id}:${acct.summary()}`;
}
