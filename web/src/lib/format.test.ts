import { describe, expect, it } from "vitest";

import { formatBytes, formatRelative, formatTimestamp, truncateMiddle } from "./format";

describe("format helpers", () => {
  it("formats relative ages", () => {
    const now = Date.parse("2021-09-14T09:00:00Z");
    expect(formatRelative("2021-09-14T08:59:40Z", now)).toBe("just now");
    expect(formatRelative("2021-09-14T08:55:00Z", now)).toBe("5m ago");
    expect(formatRelative("2021-09-14T06:00:00Z", now)).toBe("3h ago");
    expect(formatRelative("2021-09-12T09:00:00Z", now)).toBe("2d ago");
  });

  it("handles missing and invalid values", () => {
    expect(formatRelative(null)).toBe("never");
    expect(formatTimestamp(null)).toBe("never");
    expect(formatRelative("not-a-date")).toBe("not-a-date");
  });

  it("truncates long values in the middle", () => {
    expect(truncateMiddle("short", 20)).toBe("short");
    const truncated = truncateMiddle("A".repeat(40), 21);
    expect(truncated).toContain("…");
    expect(truncated.length).toBeLessThanOrEqual(21);
  });

  it("formats byte sizes", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(900)).toBe("900 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(20 * 1024 * 1024)).toBe("20 MB");
  });
});
