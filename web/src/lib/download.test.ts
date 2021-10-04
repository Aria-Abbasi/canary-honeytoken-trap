import { describe, expect, it } from "vitest";

import { decodeBase64 } from "./download";

describe("decodeBase64", () => {
  it("decodes an ASCII payload", () => {
    const decoded = decodeBase64("aGVsbG8=");
    expect(Array.from(decoded)).toEqual(Array.from(new TextEncoder().encode("hello")));
  });

  it("ignores whitespace and handles empty input", () => {
    expect(Array.from(decodeBase64("aGVs\nbG8="))).toEqual(
      Array.from(new TextEncoder().encode("hello"))
    );
    expect(decodeBase64("").length).toBe(0);
  });

  it("decodes binary bytes without corrupting them", () => {
    const original = new Uint8Array([0, 1, 2, 253, 254, 255]);
    const encoded = btoa(String.fromCharCode(...original));
    expect(Array.from(decodeBase64(encoded))).toEqual(Array.from(original));
  });
});
