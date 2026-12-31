import { createHmac } from "node:crypto";
import { describe, it, expect } from "vitest";
import { verifyS2sHeader } from "../s2s-verify.js";

function mint(secret: string, unixSeconds = Math.floor(Date.now() / 1000)): string {
  const message = `t=${unixSeconds}`;
  const hex = createHmac("sha256", secret).update(message).digest("hex");
  return `${message},v1=${hex}`;
}

describe("verifyS2sHeader", () => {
  const secret = "test-secret-not-for-production";

  it("accepts a fresh valid header", () => {
    expect(verifyS2sHeader(mint(secret), secret)).toBe(true);
  });

  it("rejects empty secret, missing header, bad shape, skew, and wrong key", () => {
    expect(verifyS2sHeader(mint(secret), "")).toBe(false);
    expect(verifyS2sHeader(undefined, secret)).toBe(false);
    expect(verifyS2sHeader("not-valid", secret)).toBe(false);
    expect(verifyS2sHeader(mint(secret, Math.floor(Date.now() / 1000) - 10_000), secret)).toBe(
      false,
    );
    expect(verifyS2sHeader(mint("other-secret"), secret)).toBe(false);
  });
});
