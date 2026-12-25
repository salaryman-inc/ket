export interface Identifiable {
  readonly id: string;
}

export default class BaseEntity implements Identifiable {
  readonly id: string;
  constructor(id: string) {
    this.id = id;
  }
  label(): string {
    return `entity:${this.id}`;
  }
}
