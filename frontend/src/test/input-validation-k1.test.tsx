import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import {
  isSafeExternalUrl,
  sanitizeTelHref,
  validateDisplayName,
  validateFeedbackContact,
} from "@/lib/orca/input-validation";
import { MarkdownRenderer } from "@/components/orca/MarkdownRenderer";
import { IncidentCard } from "@/components/orca/IncidentCard";
import { I18nProvider } from "@/lib/orca/i18n";

describe("K1 input validation and output escaping", () => {
  it("accepts legitimate Latin and Indic display names", () => {
    const validNames = [
      "Ramesh Kumar",
      "Dr. A. K. Verma",
      "A.P.J. Abdul Kalam",
      "Mary-Jane O'Connor",
      "Jean-Luc D\u2019Angelo",
      "राजेश पटेल",
      "દર્શિલ મોદી",
      "முருகன் வேல்",
      "సాయి కుమార్",
      "A".repeat(60),
    ];
    for (const name of validNames) {
      expect(validateDisplayName(name), `expected valid: ${name}`).toBeNull();
    }
  });

  it("rejects domains, URLs, XSS, markdown links, @, and >60-char names", () => {
    const badNames = [
      "evil.com",
      "sub.evil.co.uk",
      "www.evil.com",
      "http://evil.com",
      "<script>alert(1)</script>",
      "[x](http://evil.com)",
      "user@evil.com",
      "A".repeat(61),
      "...",
      "Captain 123",
    ];
    for (const name of badNames) {
      expect(validateDisplayName(name), `expected rejection: ${name}`).not.toBeNull();
    }
  });

  it("validates feedback contact strictly (email/phone only, no URLs/domains/XSS/markdown)", () => {
    expect(validateFeedbackContact("")).toBeNull();
    expect(validateFeedbackContact("fisher.ramesh@example.com")).toBeNull();
    expect(validateFeedbackContact("+91 98765 43210")).toBeNull();

    for (const bad of [
      "evil.com",
      "https://evil.com",
      "<script>alert(1)</script>",
      "[x](http://evil.com)",
      "@evil",
    ]) {
      expect(validateFeedbackContact(bad), `expected rejection: ${bad}`).not.toBeNull();
    }
  });

  it("escapes HTML and blocks unsafe links in MarkdownRenderer", () => {
    const { container } = render(
      <MarkdownRenderer
        content={`Hello <script>alert(1)</script> [click](javascript:alert(1)) [safe](HTTPS://matsya.app)`}
      />,
    );
    expect(container.querySelector("script")).toBeNull();
    expect(container.textContent).toContain("<script>alert(1)</script>");
    const anchors = Array.from(container.querySelectorAll("a"));
    expect(anchors).toHaveLength(1);
    expect(anchors[0].getAttribute("href")).toBe("HTTPS://matsya.app");
    expect(anchors[0].getAttribute("rel")).toBe("noopener noreferrer");
    expect(anchors[0].getAttribute("target")).toBe("_blank");
  });

  it("escapes XSS and sanitizes tel href in Officer/Admin IncidentCard", () => {
    const xss = "<script>alert(1)</script>";
    const { container } = render(
      <I18nProvider>
        <IncidentCard
          incident={{
            sos_id: "SOS-K1TEST",
            status: "RECEIVED",
            assigned_mrcc: "MRCC Mumbai",
            recorded_telemetry: {
              lat: 18.92,
              lon: 72.83,
              reporter_name: xss,
              vessel_name: "[x](http://evil.com)",
              contact_phone: "javascript:alert(1)",
              notes: `Notes ${xss}`,
            },
          }}
        />
      </I18nProvider>,
    );
    expect(container.querySelector("script")).toBeNull();
    expect(screen.getByText(xss)).toBeTruthy();
    const telLinks = Array.from(container.querySelectorAll('a[href^="tel:"]'));
    expect(telLinks).toHaveLength(0);
    expect(sanitizeTelHref("javascript:alert(1)")).toBeNull();
    expect(sanitizeTelHref("+91 98765 43210")).toBe("tel:+91 98765 43210");
    expect(isSafeExternalUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeExternalUrl("https://incois.gov.in")).toBe(true);
  });
});
