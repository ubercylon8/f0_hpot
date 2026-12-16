/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A double-ended queue on a ring buffer: push, unshift, shift, pop and
 * indexed reads in O(1) (amortised over the buffer's doubling), where an
 * array's `shift`, `unshift` and `splice` move every element. The forward
 * queue uses these for ordinary entries and optional burst capacity.
 */
export class Deque<T> {
  private buf: (T | undefined)[];
  private head = 0;
  private len = 0;

  constructor(capacity = 4) {
    let cap = 4;
    while (cap < capacity) cap *= 2;
    this.buf = new Array<T | undefined>(cap);
  }

  get length(): number {
    return this.len;
  }

  push(value: T): void {
    if (this.len === this.buf.length) this.grow();
    this.buf[(this.head + this.len) & (this.buf.length - 1)] = value;
    this.len += 1;
  }

  unshift(value: T): void {
    if (this.len === this.buf.length) this.grow();
    this.head = (this.head - 1) & (this.buf.length - 1);
    this.buf[this.head] = value;
    this.len += 1;
  }

  shift(): T | undefined {
    if (this.len === 0) return undefined;
    const value = this.buf[this.head];
    this.buf[this.head] = undefined;
    this.head = (this.head + 1) & (this.buf.length - 1);
    this.len -= 1;
    return value;
  }

  /** The element at `i` from the head, or `undefined` past either end. */
  at(i: number): T | undefined {
    if (i < 0 || i >= this.len) return undefined;
    return this.buf[(this.head + i) & (this.buf.length - 1)];
  }

  /**
   * Inserts `value` so that it is at index `i` (0 ≤ i ≤ length): the `i`
   * elements before it move one place towards the head, so the cost is
   * O(i), not O(length).
   */
  insertAt(i: number, value: T): void {
    if (i < 0 || i > this.len) throw new RangeError("index out of range");
    if (i === this.len) {
      this.push(value);
      return;
    }
    this.unshift(value);
    const mask = this.buf.length - 1;
    for (let k = 0; k < i; k++) {
      const a = (this.head + k) & mask;
      const b = (this.head + k + 1) & mask;
      const tmp = this.buf[a];
      this.buf[a] = this.buf[b];
      this.buf[b] = tmp;
    }
  }

  /** Keeps the elements `keep` answers true for, in order: O(length). */
  retain(keep: (value: T) => boolean): void {
    const kept: T[] = [];
    for (let k = 0; k < this.len; k++) {
      const v = this.buf[(this.head + k) & (this.buf.length - 1)] as T;
      if (keep(v)) kept.push(v);
    }
    let cap = 4;
    while (cap < kept.length) cap *= 2;
    this.buf = new Array<T | undefined>(cap);
    for (let k = 0; k < kept.length; k++) this.buf[k] = kept[k];
    this.head = 0;
    this.len = kept.length;
  }

  private grow(): void {
    const next = new Array<T | undefined>(this.buf.length * 2);
    for (let k = 0; k < this.len; k++) next[k] = this.buf[(this.head + k) & (this.buf.length - 1)];
    this.buf = next;
    this.head = 0;
  }
}
