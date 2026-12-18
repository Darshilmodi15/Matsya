import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  evaluatePasswordStrength,
  validatePasswordStrength,
} from "@/lib/orca/input-validation";

const REPO_ROOT = path.resolve(__dirname, "../../..");
const FRONTEND_ROOT = path.resolve(__dirname, "../..");

describe("Security headers, clickjacking defense, strict CSP, and password policy", () => {
  it("configures all required security headers and strict CSP in both vercel.json files", () => {
    for (const relPath of ["vercel.json", "frontend/vercel.json"]) {
      const config = JSON.parse(
        fs.readFileSync(path.join(REPO_ROOT, relPath), "utf8"),
      ) as {
        headers?: Array<{
          source: string;
          headers: Array<{ key: string; value: string }>;
        }>;
      };

      const globalRule = config.headers?.find((h) => h.source === "/(.*)");
      expect(globalRule, `${relPath}: missing /(.*) headers rule`).toBeDefined();

      const headerMap = new Map(
        (globalRule?.headers ?? []).map((h) => [h.key.toLowerCase(), h.value]),
      );

      expect(headerMap.get("strict-transport-security")).toContain("max-age=63072000");
      expect(headerMap.get("x-frame-options")).toBe("DENY");
      expect(headerMap.get("x-content-type-options")).toBe("nosniff");
      expect(headerMap.get("referrer-policy")).toBe("strict-origin-when-cross-origin");

      const permissions = headerMap.get("permissions-policy") ?? "";
      expect(permissions).toContain("geolocation=(self)");
      expect(permissions).toContain("microphone=(self)");
      expect(permissions).toContain("camera=()");

      const csp = headerMap.get("content-security-policy") ?? "";
      expect(csp).toContain("default-src 'self'");
      expect(csp).toContain("frame-ancestors 'none'");
      expect(csp).toContain("object-src 'none'");
      expect(csp).toContain("https://api.matsya.app");
      expect(csp).toContain("https://accounts.google.com");
      expect(csp).toContain("https://challenges.cloudflare.com");

      // Strict script-src must NOT allow unsafe-inline or unsafe-eval
      const scriptSrc = csp
        .split(";")
        .map((d) => d.trim())
        .find((d) => d.startsWith("script-src "));
      expect(scriptSrc).toBeDefined();
      expect(scriptSrc).not.toContain("'unsafe-inline'");
      expect(scriptSrc).not.toContain("'unsafe-eval'");

      // Standalone offline trip reader keeps its dedicated sandboxed CSP override
      const offlineRule = config.headers?.find(
        (h) => h.source === "/offline-trip-reader.html",
      );
      expect(offlineRule).toBeDefined();
      const offlineCsp = offlineRule?.headers.find(
        (h) => h.key.toLowerCase() === "content-security-policy",
      )?.value;
      expect(offlineCsp).toContain("frame-ancestors 'none'");
      expect(offlineCsp).toContain("connect-src 'none'");
    }
  });

  it("loads theme bootstrap from external /theme-init.js with no inline executable script in index.html", () => {
    const html = fs.readFileSync(path.join(FRONTEND_ROOT, "index.html"), "utf8");
    expect(html).toContain('<script src="/theme-init.js"></script>');
    expect(fs.existsSync(path.join(FRONTEND_ROOT, "public/theme-init.js"))).toBe(true);
    // Ensure no inline executable <script> tags remain in index.html
    const inlineScripts = [...html.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*application\/ld\+json)[^>]*>/gi)];
    expect(inlineScripts).toHaveLength(0);
  });

  it("rejects weak, common, sequential, and identity-derived passwords while accepting strong passwords", () => {
    const rejected = [
      "123456",
      "12345678",
      "1234567890",
      "0987654321",
      "password",
      "password123",
      "qwerty123",
      "11111111",
      "aaaaaaaa",
      "abcdefgh",
      "matsya123",
      "onlylowercase1",
      "ALLUPPERCASE1",
      "NoDigitsHere!",
    ];
    for (const weak of rejected) {
      expect(
        validatePasswordStrength(weak),
        `Expected weak password ${JSON.stringify(weak)} to be rejected`,
      ).not.toBeNull();
    }

    expect(
      validatePasswordStrength("captain99!Strong", { email: "captain99@example.com" }),
    ).not.toBeNull();
    expect(
      validatePasswordStrength("RameshKoli2026!", { name: "Ramesh Koli" }),
    ).not.toBeNull();

    for (const strong of [
      "StrongPass123",
      "safe-password-123",
      "Coastal!Guard92",
      "Veraval#Boat2026",
    ]) {
      expect(
        validatePasswordStrength(strong, { email: "fisher@example.com", name: "Arjun Patel" }),
        `Expected strong password ${JSON.stringify(strong)} to be accepted`,
      ).toBeNull();
    }

    expect(evaluatePasswordStrength("1234567890").label).toBe("Weak");
    expect(evaluatePasswordStrength("Coastal!Guard92").label).toBe("Strong");
  });
});
