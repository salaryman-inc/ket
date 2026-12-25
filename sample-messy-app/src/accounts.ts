import BaseEntity from "./base.ts";

let sequenceCounter = 0;

export function nextSequence(): number {
  sequenceCounter += 1;
  return sequenceCounter;
}

export class Account extends BaseEntity {
  readonly owner: string;
  private balanceCents: number;

  constructor(owner: string, initialCents: number) {
    super(`acct_${nextSequence()}`);
    this.owner = owner;
    this.balanceCents = initialCents;
  }

  deposit(cents: number): number {
    this.balanceCents += cents;
    return this.balanceCents;
  }

  summary(): string {
    return `${this.label()}[${this.owner}]=${this.balanceCents}`;
  }
}

export function pickField<T extends { id: string }, K extends keyof T>(
  item: T,
  key: K,
): T[K] {
  return item[key];
}
