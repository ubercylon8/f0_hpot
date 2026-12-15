/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, it, expect } from "vitest";
import { Deque } from "./deque.js";

const contents = <T>(d: Deque<T>): T[] => Array.from({ length: d.length }, (_, i) => d.at(i) as T);

describe("Deque", () => {
  it("pushes and shifts in order across growth", () => {
    const d = new Deque<number>();
    for (let i = 0; i < 100; i++) d.push(i);
    expect(d.length).toBe(100);
    for (let i = 0; i < 100; i++) expect(d.shift()).toBe(i);
    expect(d.shift()).toBeUndefined();
    expect(d.length).toBe(0);
  });

  it("unshifts ahead of the head, wrapping around the buffer", () => {
    const d = new Deque<number>();
    d.push(3);
    d.push(4);
    d.unshift(2);
    d.unshift(1);
    d.unshift(0); // grows while wrapped
    expect(contents(d)).toEqual([0, 1, 2, 3, 4]);
    expect(d.at(-1)).toBeUndefined();
    expect(d.at(5)).toBeUndefined();
  });

  it("inserts at an index, moving only the elements before it", () => {
    const d = new Deque<string>();
    for (const s of ["a", "c", "d"]) d.push(s);
    d.shift(); // head no longer at 0
    d.push("e");
    d.insertAt(0, "b0");
    expect(contents(d)).toEqual(["b0", "c", "d", "e"]);
    d.insertAt(2, "x");
    expect(contents(d)).toEqual(["b0", "c", "x", "d", "e"]);
    d.insertAt(5, "z");
    expect(contents(d)).toEqual(["b0", "c", "x", "d", "e", "z"]);
    expect(() => d.insertAt(7, "no")).toThrow(RangeError);
    expect(() => d.insertAt(-1, "no")).toThrow(RangeError);
  });

  it("retains the elements a predicate keeps, in order", () => {
    const d = new Deque<number>();
    for (let i = 0; i < 20; i++) d.push(i);
    for (let i = 0; i < 5; i++) d.shift();
    d.retain((n) => n % 3 === 0);
    expect(contents(d)).toEqual([6, 9, 12, 15, 18]);
    d.push(21);
    d.unshift(3);
    expect(contents(d)).toEqual([3, 6, 9, 12, 15, 18, 21]);
  });
});
