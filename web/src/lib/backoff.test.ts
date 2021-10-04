import { describe, expect, it } from "vitest";

import { POLL_BASE_MS, POLL_MAX_MS, nextPollDelay } from "./backoff";

describe("nextPollDelay", () => {
  it("doubles the delay after a failed refresh", () => {
    expect(nextPollDelay(POLL_BASE_MS, false)).toBe(POLL_BASE_MS * 2);
    expect(nextPollDelay(POLL_BASE_MS * 2, false)).toBe(POLL_BASE_MS * 4);
  });

  it("caps the delay at the maximum", () => {
    expect(nextPollDelay(POLL_MAX_MS, false)).toBe(POLL_MAX_MS);
    expect(nextPollDelay(50000, false)).toBe(POLL_MAX_MS);
  });

  it("resets to the base delay after a successful refresh", () => {
    expect(nextPollDelay(POLL_MAX_MS, true)).toBe(POLL_BASE_MS);
    expect(nextPollDelay(1234, true)).toBe(POLL_BASE_MS);
  });

  it("falls back to the base delay for invalid input", () => {
    expect(nextPollDelay(Number.NaN, false)).toBe(POLL_BASE_MS * 2);
    expect(nextPollDelay(-10, false)).toBe(POLL_BASE_MS * 2);
  });
});
