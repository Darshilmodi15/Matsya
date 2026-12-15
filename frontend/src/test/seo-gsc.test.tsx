import fs from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { SEO } from "@/components/SEO";
import { PolicyPage } from "@/components/orca/PolicyPage";
import FaqPage from "@/pages/FaqPage";
import LandingPage from "@/pages/LandingPage";
import { I18nProvider } from "@/lib/orca/i18n";
import { ThemeProvider } from "@/lib/orca/theme";
import { SessionProvider } from "@/lib/orca/session";
import { getCanonicalBaseUrl } from "@/lib/brand";
import { PUBLIC_ROUTE_META, buildHomeJsonLd } from "@/lib/seo-data";

vi.mock("@/services/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/services/api")>();
  return {
    ...actual,
    warmUpBackend: vi.fn(),
    getCurrentUser: vi.fn().mockResolvedValue(null),
  };
});

const REPO_ROOT = path.resolve(__dirname, "../../..");
const FRONTEND_ROOT = path.resolve(__dirname, "../..");

function resetDocumentHead() {
  document.title = "";
  document
    .querySelectorAll(
      'link[rel="canonical"], meta[name="robots"], meta[name="description"], meta[property^="og:"], meta[name^="twitter:"], script[type="application/ld+json"]',
    )
    .forEach((node) => node.remove());
}

describe("GSC SEO, canonicals, redirects, noindex, and sitemap verification", () => {
  beforeEach(() => {
    resetDocumentHead();
  });

  it("always resolves canonical base URL to https://matsya.app regardless of runtime host", () => {
    expect(getCanonicalBaseUrl()).toBe("https://matsya.app");
  });

  it("enforces www -> apex permanent redirect, trailingSlash: false, X-Robots-Tag headers, and per-route rewrites in both vercel.json files", () => {
    for (const relConfigPath of ["vercel.json", "frontend/vercel.json"]) {
      const raw = fs.readFileSync(path.join(REPO_ROOT, relConfigPath), "utf8");
      const config = JSON.parse(raw) as {
        trailingSlash?: boolean;
        redirects?: Array<{
          source: string;
          has?: Array<{ type: string; value: string }>;
          destination: string;
          permanent?: boolean;
        }>;
        headers?: Array<{
          source: string;
          headers: Array<{ key: string; value: string }>;
        }>;
        rewrites?: Array<{ source: string; destination: string }>;
      };

      expect(config.trailingSlash, `${relConfigPath}: trailingSlash`).toBe(false);

      const wwwRootRedirect = config.redirects?.find(
        (r) =>
          r.source === "/" &&
          r.has?.some((h) => h.type === "host" && h.value.includes("www")) &&
          r.destination === "https://matsya.app/",
      );
      expect(wwwRootRedirect, `${relConfigPath}: www root redirect`).toBeDefined();
      expect(wwwRootRedirect?.permanent).toBe(true);

      const wwwRedirect = config.redirects?.find(
        (r) =>
          r.source === "/:path*" &&
          r.has?.some((h) => h.type === "host" && h.value.includes("www")) &&
          r.destination === "https://matsya.app/:path*",
      );
      expect(wwwRedirect, `${relConfigPath}: www subpath redirect`).toBeDefined();
      expect(wwwRedirect?.permanent).toBe(true);

      const noindexSources = new Set(
        (config.headers ?? [])
          .filter((h) =>
            h.headers.some(
              (hdr) =>
                hdr.key.toLowerCase() === "x-robots-tag" &&
                hdr.value.toLowerCase() === "noindex, nofollow",
            ),
          )
          .map((h) => h.source),
      );

      for (const privatePath of [
        "/auth",
        "/login",
        "/dashboard",
        "/map",
        "/alerts",
        "/assistant",
        "/services",
        "/emergency",
        "/location",
        "/settings",
        "/officer",
        "/admin",
        "/operations",
        "/thank-you",
        "/app-shell.html",
      ]) {
        expect(
          noindexSources.has(privatePath),
          `${relConfigPath}: Missing X-Robots-Tag on ${privatePath}`,
        ).toBe(true);
      }

      for (const publicPath of ["/", "/index.html", "/faq", "/privacy", "/terms", "/seo/(.*)"]) {
        expect(
          noindexSources.has(publicPath),
          `${relConfigPath}: Unexpected noindex header on ${publicPath}`,
        ).toBe(false);
      }

      const rewriteMap = new Map(
        (config.rewrites ?? []).map((r) => [r.source, r.destination]),
      );
      expect(rewriteMap.get("/")).toBe("/index.html");
      expect(rewriteMap.get("/faq")).toBe("/seo/faq.html");
      expect(rewriteMap.get("/privacy")).toBe("/seo/privacy.html");
      expect(rewriteMap.get("/terms")).toBe("/seo/terms.html");
      expect(
        (config.rewrites ?? []).some((r) => r.destination === "/app-shell.html"),
      ).toBe(true);
    }
  });

  it("publishes ONLY the 4 canonical indexable URLs in sitemap.xml", () => {
    const xml = fs.readFileSync(path.join(FRONTEND_ROOT, "public/sitemap.xml"), "utf8");
    const locs = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1].trim());
    expect(locs).toEqual([
      "https://matsya.app/",
      "https://matsya.app/faq",
      "https://matsya.app/privacy",
      "https://matsya.app/terms",
    ]);
    expect(xml).not.toContain("www.matsya.app");
    expect(xml).not.toContain("http://matsya.app");
    expect(xml).not.toContain("/login");
    expect(xml).not.toContain("/auth");
    expect(xml).not.toContain("/dashboard");
    expect(xml).not.toContain("/map");
    expect(xml).not.toContain("/alerts");
  });

  it("keeps auth and private routes crawlable in robots.txt so Googlebot can honor noindex", () => {
    const robots = fs.readFileSync(path.join(FRONTEND_ROOT, "public/robots.txt"), "utf8");
    expect(robots).toContain("Sitemap: https://matsya.app/sitemap.xml");
    for (const mustBeCrawlable of ["/auth", "/login", "/dashboard", "/map", "/alerts"]) {
      expect(robots).not.toMatch(new RegExp(`^Disallow:\\s*${mustBeCrawlable}\\b`, "im"));
    }
  });

  it("sets noindex, nofollow and removes canonical, og:url, and JSON-LD on private routes", () => {
    const { rerender } = render(
      <MemoryRouter initialEntries={["/"]}>
        <SEO
          title={PUBLIC_ROUTE_META["/"].title}
          description={PUBLIC_ROUTE_META["/"].description}
          canonical={PUBLIC_ROUTE_META["/"].canonical}
          jsonLd={buildHomeJsonLd()}
        />
      </MemoryRouter>,
    );

    expect(document.querySelector('meta[name="robots"]')?.getAttribute("content")).toBe(
      "index, follow",
    );
    expect(document.querySelector('link[rel="canonical"]')?.getAttribute("href")).toBe(
      "https://matsya.app/",
    );
    expect(document.querySelector('meta[property="og:url"]')?.getAttribute("content")).toBe(
      "https://matsya.app/",
    );
    expect(
      document.querySelector('script[type="application/ld+json"][data-matsya-seo="true"]'),
    ).not.toBeNull();

    // Navigating to an auth/private page must wipe canonical, og:url, and JSON-LD
    rerender(
      <MemoryRouter initialEntries={["/login"]}>
        <SEO title="Login | Matsya" description="Sign in." noindex />
      </MemoryRouter>,
    );

    expect(document.querySelector('meta[name="robots"]')?.getAttribute("content")).toBe(
      "noindex, nofollow",
    );
    expect(document.querySelector('link[rel="canonical"]')).toBeNull();
    expect(document.querySelector('meta[property="og:url"]')).toBeNull();
    expect(
      document.querySelector('script[type="application/ld+json"][data-matsya-seo="true"]'),
    ).toBeNull();
  });

  it("renders unique self-referencing canonicals, descriptions, JSON-LD, and internal links across /, /faq, /privacy, and /terms", async () => {
    // 1. LandingPage (/)
    const home = render(
      <MemoryRouter initialEntries={["/"]}>
        <ThemeProvider>
          <I18nProvider>
            <Routes>
              <Route path="/" element={<LandingPage />} />
            </Routes>
          </I18nProvider>
        </ThemeProvider>
      </MemoryRouter>,
    );

    const homeHrefs = [...home.container.querySelectorAll("a[href]")].map((a) =>
      a.getAttribute("href"),
    );
    expect(homeHrefs).toContain("/faq");
    expect(homeHrefs).toContain("/privacy");
    expect(homeHrefs).toContain("/terms");
    expect(document.querySelector('link[rel="canonical"]')?.getAttribute("href")).toBe(
      "https://matsya.app/",
    );
    const homeJson = JSON.parse(
      document.querySelector('script[type="application/ld+json"][data-matsya-seo="true"]')
        ?.textContent || "{}",
    ) as { "@graph"?: Array<{ "@type": string }> };
    expect(homeJson["@graph"]?.map((n) => n["@type"])).toEqual([
      "Organization",
      "WebSite",
      "SoftwareApplication",
    ]);
    home.unmount();
    resetDocumentHead();

    // 2. PrivacyPage (/privacy)
    const privacy = render(
      <MemoryRouter initialEntries={["/privacy"]}>
        <ThemeProvider>
          <I18nProvider>
            <PolicyPage kind="privacy" />
          </I18nProvider>
        </ThemeProvider>
      </MemoryRouter>,
    );
    const privacyDesc = document
      .querySelector('meta[name="description"]')
      ?.getAttribute("content");
    expect(document.querySelector('link[rel="canonical"]')?.getAttribute("href")).toBe(
      "https://matsya.app/privacy",
    );
    expect(document.querySelector('meta[property="og:url"]')?.getAttribute("content")).toBe(
      "https://matsya.app/privacy",
    );
    const privacyHrefs = [...privacy.container.querySelectorAll("a[href]")].map((a) =>
      a.getAttribute("href"),
    );
    expect(privacyHrefs).toContain("/");
    expect(privacyHrefs).toContain("/terms");
    expect(privacyHrefs).toContain("/faq");
    privacy.unmount();
    resetDocumentHead();

    // 3. TermsPage (/terms)
    const terms = render(
      <MemoryRouter initialEntries={["/terms"]}>
        <ThemeProvider>
          <I18nProvider>
            <PolicyPage kind="terms" />
          </I18nProvider>
        </ThemeProvider>
      </MemoryRouter>,
    );
    const termsDesc = document
      .querySelector('meta[name="description"]')
      ?.getAttribute("content");
    expect(document.querySelector('link[rel="canonical"]')?.getAttribute("href")).toBe(
      "https://matsya.app/terms",
    );
    expect(termsDesc).not.toBe(privacyDesc);
    const termsHrefs = [...terms.container.querySelectorAll("a[href]")].map((a) =>
      a.getAttribute("href"),
    );
    expect(termsHrefs).toContain("/");
    expect(termsHrefs).toContain("/privacy");
    expect(termsHrefs).toContain("/faq");
    terms.unmount();
    resetDocumentHead();

    // 4. FaqPage (/faq)
    const faq = render(
      <MemoryRouter initialEntries={["/faq"]}>
        <ThemeProvider>
          <I18nProvider>
            <SessionProvider>
              <FaqPage />
            </SessionProvider>
          </I18nProvider>
        </ThemeProvider>
      </MemoryRouter>,
    );
    await waitFor(() => {
      expect(document.querySelector('link[rel="canonical"]')?.getAttribute("href")).toBe(
        "https://matsya.app/faq",
      );
    });
    const faqJson = JSON.parse(
      document.querySelector('script[type="application/ld+json"][data-matsya-seo="true"]')
        ?.textContent || "{}",
    ) as { "@type"?: string; mainEntity?: unknown[] };
    expect(faqJson["@type"]).toBe("FAQPage");
    expect(faqJson.mainEntity?.length).toBe(7);
    const faqHrefs = [...faq.container.querySelectorAll("a[href]")].map((a) =>
      a.getAttribute("href"),
    );
    expect(faqHrefs).toContain("/");
    expect(faqHrefs).toContain("/privacy");
    expect(faqHrefs).toContain("/terms");
    faq.unmount();
  });

  it("emits build-time static per-route HTML with exact canonicals, JSON-LD, and private app-shell noindex", () => {
    const distDir = path.join(FRONTEND_ROOT, "dist");
    if (!fs.existsSync(path.join(distDir, "app-shell.html"))) {
      return;
    }

    const publicChecks: Array<{
      file: string;
      canonical: string;
      schemaType: string;
      links: string[];
    }> = [
      {
        file: "index.html",
        canonical: "https://matsya.app/",
        schemaType: "SoftwareApplication",
        links: ['href="/faq"', 'href="/privacy"', 'href="/terms"'],
      },
      {
        file: "seo/faq.html",
        canonical: "https://matsya.app/faq",
        schemaType: "FAQPage",
        links: ['href="/"', 'href="/privacy"', 'href="/terms"'],
      },
      {
        file: "seo/privacy.html",
        canonical: "https://matsya.app/privacy",
        schemaType: "WebPage",
        links: ['href="/"', 'href="/terms"', 'href="/faq"'],
      },
      {
        file: "seo/terms.html",
        canonical: "https://matsya.app/terms",
        schemaType: "WebPage",
        links: ['href="/"', 'href="/privacy"', 'href="/faq"'],
      },
    ];

    for (const check of publicChecks) {
      const html = fs.readFileSync(path.join(distDir, check.file), "utf8");
      expect(html).toContain(`<link rel="canonical" href="${check.canonical}" />`);
      expect(html).toContain(`<meta property="og:url" content="${check.canonical}" />`);
      expect(html).toContain('<meta name="robots" content="index, follow" />');
      expect(html).toContain('type="application/ld+json"');
      expect(html).toContain(check.schemaType);
      for (const link of check.links) {
        expect(html).toContain(link);
      }
      expect(html).not.toContain("www.matsya.app");
    }

    const appShell = fs.readFileSync(path.join(distDir, "app-shell.html"), "utf8");
    expect(appShell).toContain('<meta name="robots" content="noindex, nofollow" />');
    expect(appShell).not.toContain('rel="canonical"');
    expect(appShell).not.toContain('property="og:url"');
    expect(appShell).not.toContain("application/ld+json");
  });
});
