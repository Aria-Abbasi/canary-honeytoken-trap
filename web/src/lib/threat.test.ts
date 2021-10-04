import { describe, expect, it } from "vitest";

import { clampScore, gaugeArc, levelForScore } from "./threat";

describe("threat helpers", () => {
  it("buckets scores into levels", () => {
    expect(levelForScore(0)).toBe("low");
    expect(levelForScore(19)).toBe("low");
    expect(levelForScore(20)).toBe("elevated");
    expect(levelForScore(44)).toBe("elevated");
    expect(levelForScore(45)).toBe("high");
    expect(levelForScore(69)).toBe("high");
    expect(levelForScore(70)).toBe("critical");
    expect(levelForScore(100)).toBe("critical");
  });

  it("clamps scores into 0..100", () => {
    expect(clampScore(-12)).toBe(0);
    expect(clampScore(140)).toBe(100);
    expect(clampScore(Number.NaN)).toBe(0);
    expect(clampScore(42.6)).toBe(43);
  });

  it("draws a semicircle arc for any score", () => {
    expect(gaugeArc(0)).toBe("M 6 60 A 54 54 0 0 1 6.00 60.00");
    expect(gaugeArc(50)).toBe("M 6 60 A 54 54 0 0 1 60.00 6.00");
    expect(gaugeArc(100)).toBe("M 6 60 A 54 54 0 0 1 114.00 60.00");
  });
});
