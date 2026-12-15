import type { Plugin } from "vite";
import {
  DEFAULT_OG_IMAGE_URL,
  DEFAULT_SUPPORT_EMAIL,
  PUBLIC_ROUTE_META,
  STATIC_ENGLISH_FAQ_ITEMS,
  STATIC_PRIVACY_SECTIONS,
  STATIC_TERMS_SECTIONS,
  buildFaqJsonLd,
  buildHomeJsonLd,
  buildPolicyWebPageJsonLd,
  type PublicRouteMeta,
} from "../src/lib/seo-data.js";

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function serializeJsonLd(data: Record<string, unknown>): string {
  // Prevent accidental </script> breakout inside JSON-LD script tags
  return JSON.stringify(data).replaceAll("<", "\\u003c");
}

function upsertHeadTag(html: string, pattern: RegExp, replacement: string): string {
  if (pattern.test(html)) {
    return html.replace(pattern, replacement);
  }
  return html.replace("</head>", `    ${replacement}\n  </head>`);
}

function removeHeadTag(html: string, pattern: RegExp): string {
  return html.replace(pattern, "");
}

function buildPublicHtml(
  template: string,
  meta: PublicRouteMeta,
  jsonLd: Record<string, unknown>,
  bodyHtml: string,
): string {
  const title = escapeHtml(meta.title);
  const description = escapeHtml(meta.description);
  const keywords = escapeHtml(meta.keywords);
  const canonical = escapeHtml(meta.canonical);
  const ogImage = escapeHtml(DEFAULT_OG_IMAGE_URL);

  let out = template;
  out = upsertHeadTag(out, /<title>[\s\S]*?<\/title>/i, `<title>${title}</title>`);
  out = upsertHeadTag(
    out,
    /<meta\s+name="description"[^>]*>/i,
    `<meta name="description" content="${description}" />`,
  );
  out = upsertHeadTag(
    out,
    /<meta\s+name="keywords"[^>]*>/i,
    `<meta name="keywords" content="${keywords}" />`,
  );
  out = upsertHeadTag(
    out,
    /<meta\s+name="robots"[^>]*>/i,
    `<meta name="robots" content="index, follow" />`,
  );
  out = upsertHeadTag(
    out,
    /<link\s+rel="canonical"[^>]*>/i,
    `<link rel="canonical" href="${canonical}" />`,
  );
  out = upsertHeadTag(
    out,
    /<meta\s+property="og:url"[^>]*>/i,
    `<meta property="og:url" content="${canonical}" />`,
  );
  out = upsertHeadTag(
    out,
    /<meta\s+property="og:title"[^>]*>/i,
    `<meta property="og:title" content="${title}" />`,
  );
  out = upsertHeadTag(
    out,
    /<meta\s+property="og:description"[^>]*>/i,
    `<meta property="og:description" content="${description}" />`,
  );
  out = upsertHeadTag(
    out,
    /<meta\s+property="og:image"[^>]*>/i,
    `<meta property="og:image" content="${ogImage}" />`,
  );
  out = upsertHeadTag(
    out,
    /<meta\s+name="twitter:title"[^>]*>/i,
    `<meta name="twitter:title" content="${title}" />`,
  );
  out = upsertHeadTag(
    out,
    /<meta\s+name="twitter:description"[^>]*>/i,
    `<meta name="twitter:description" content="${description}" />`,
  );
  out = upsertHeadTag(
    out,
    /<meta\s+name="twitter:image"[^>]*>/i,
    `<meta name="twitter:image" content="${ogImage}" />`,
  );
  out = upsertHeadTag(
    out,
    /<script\s+type="application\/ld\+json"\s+data-matsya-seo="true"[\s\S]*?<\/script>/i,
    `<script type="application/ld+json" data-matsya-seo="true">${serializeJsonLd(jsonLd)}</script>`,
  );

  // Inject semantic static HTML inside #root so crawlers see real content & internal links
  // even before JavaScript hydrates (React createRoot replaces #root cleanly on mount).
  out = out.replace(/<div\s+id="root"><\/div>/i, `<div id="root">${bodyHtml}</div>`);
  return out;
}

function buildPrivateAppShellHtml(template: string): string {
  let out = template;
  out = upsertHeadTag(
    out,
    /<meta\s+name="robots"[^>]*>/i,
    `<meta name="robots" content="noindex, nofollow" />`,
  );
  out = removeHeadTag(out, /\s*<link\s+rel="canonical"[^>]*>\s*/gi);
  out = removeHeadTag(out, /\s*<meta\s+property="og:url"[^>]*>\s*/gi);
  out = removeHeadTag(
    out,
    /\s*<script\s+type="application\/ld\+json"\s+data-matsya-seo="true"[\s\S]*?<\/script>\s*/gi,
  );
  return out;
}

function renderStaticShell(contentHtml: string): string {
  return (
    `<div style="max-width:52rem;margin:0 auto;padding:2rem 1.25rem;font-family:Inter,system-ui,sans-serif;line-height:1.6">` +
    `<header style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:1rem;padding-bottom:1rem;border-bottom:1px solid rgba(127,127,127,0.2)">` +
    `<a href="/" style="font-weight:700;text-decoration:none;color:inherit">Matsya</a>` +
    `<nav aria-label="Primary" style="display:flex;flex-wrap:wrap;gap:1rem;font-size:0.875rem">` +
    `<a href="/">Home</a>` +
    `<a href="/faq">FAQ</a>` +
    `<a href="/privacy">Privacy Policy</a>` +
    `<a href="/terms">Terms of Service</a>` +
    `</nav>` +
    `</header>` +
    `<main style="padding:1.5rem 0">${contentHtml}</main>` +
    `<footer style="padding-top:1rem;border-top:1px solid rgba(127,127,127,0.2);font-size:0.8125rem;display:flex;flex-wrap:wrap;gap:1rem">` +
    `<a href="/">Matsya (powered by ORCA)</a>` +
    `<a href="/faq">FAQ</a>` +
    `<a href="/privacy">Privacy Policy</a>` +
    `<a href="/terms">Terms of Service</a>` +
    `<a href="mailto:${escapeHtml(DEFAULT_SUPPORT_EMAIL)}">${escapeHtml(DEFAULT_SUPPORT_EMAIL)}</a>` +
    `</footer>` +
    `</div>`
  );
}

function renderHomeStaticBody(): string {
  return renderStaticShell(
    `<h1>A clearer view of the sea.</h1>` +
      `<p>Matsya, powered by ORCA — coastal safety alerts, source-backed sea conditions, Potential Fishing Zone (PFZ) discovery, IMBL geofencing, and multilingual voice assistance across India's coastline.</p>` +
      `<section><h2>Key Capabilities</h2><ul>` +
      `<li>Live wave height, wind speed, and marine risk briefings backed by INCOIS and Open-Meteo.</li>` +
      `<li>Potential Fishing Zone (PFZ) guidance and EEZ / IMBL boundary proximity alerts.</li>` +
      `<li>Multilingual text and voice marine assistant across English and 10 Indian coastal languages.</li>` +
      `<li>Emergency SOS incident logging alongside direct Indian Coast Guard (1554) and 112 helplines.</li>` +
      `</ul></section>` +
      `<p>Learn more in our <a href="/faq">Frequently Asked Questions</a>, read our <a href="/privacy">Privacy Policy</a>, or review our <a href="/terms">Terms of Service</a>.</p>`,
  );
}

function renderFaqStaticBody(): string {
  const faqItemsHtml = STATIC_ENGLISH_FAQ_ITEMS.map(
    (item) =>
      `<article><h2>${escapeHtml(item.question)}</h2><p>${escapeHtml(item.answer)}</p></article>`,
  ).join("");
  return renderStaticShell(
    `<h1>Frequently Asked Questions</h1>` +
      `<p>Clear answers about Matsya, data sources, location sharing, and emergencies.</p>` +
      `<section>${faqItemsHtml}</section>` +
      `<p>In an emergency at sea, call <a href="tel:112">112</a> or Indian Coast Guard <a href="tel:1554">1554</a> immediately.</p>`,
  );
}

function renderPolicyStaticBody(
  title: string,
  sections: ReadonlyArray<{ heading: string; body: string }>,
  otherHref: "/privacy" | "/terms",
  otherLabel: string,
): string {
  const sectionsHtml = sections
    .map(
      (section) =>
        `<section><h2>${escapeHtml(section.heading)}</h2><p>${escapeHtml(section.body)}</p></section>`,
    )
    .join("");
  return renderStaticShell(
    `<h1>${escapeHtml(title)}</h1>` +
      `<p>Last updated: December 2026</p>` +
      sectionsHtml +
      `<p>See also: <a href="${otherHref}">${escapeHtml(otherLabel)}</a> · <a href="/faq">FAQ</a> · <a href="/">Back to Matsya Home</a></p>`,
  );
}

/**
 * Generates per-route static HTML entry points at build time so crawlers
 * immediately receive exact self-referencing canonicals, unique titles &
 * descriptions, JSON-LD structured data, and crawlable internal links for
 * public routes (`/`, `/faq`, `/privacy`, `/terms`), while private/auth routes
 * served via `/app-shell.html` receive `noindex, nofollow` with no canonical.
 */
export function seoRoutesPlugin(): Plugin {
  return {
    name: "matsya-seo-routes",
    enforce: "post",
    generateBundle(_options, bundle) {
      const indexAsset = bundle["index.html"];
      if (!indexAsset || indexAsset.type !== "asset") return;
      const baseTemplate =
        typeof indexAsset.source === "string"
          ? indexAsset.source
          : Buffer.from(indexAsset.source).toString("utf8");

      // 1. Private / Auth / 404 SPA fallback shell (noindex, nofollow, no canonical)
      this.emitFile({
        type: "asset",
        fileName: "app-shell.html",
        source: buildPrivateAppShellHtml(baseTemplate),
      });

      // 2. Public indexable sub-routes (served via vercel.json rewrites with 200 OK)
      this.emitFile({
        type: "asset",
        fileName: "seo/faq.html",
        source: buildPublicHtml(
          baseTemplate,
          PUBLIC_ROUTE_META["/faq"],
          buildFaqJsonLd(),
          renderFaqStaticBody(),
        ),
      });
      this.emitFile({
        type: "asset",
        fileName: "seo/privacy.html",
        source: buildPublicHtml(
          baseTemplate,
          PUBLIC_ROUTE_META["/privacy"],
          buildPolicyWebPageJsonLd("/privacy"),
          renderPolicyStaticBody(
            "Privacy Policy",
            STATIC_PRIVACY_SECTIONS,
            "/terms",
            "Terms of Service",
          ),
        ),
      });
      this.emitFile({
        type: "asset",
        fileName: "seo/terms.html",
        source: buildPublicHtml(
          baseTemplate,
          PUBLIC_ROUTE_META["/terms"],
          buildPolicyWebPageJsonLd("/terms"),
          renderPolicyStaticBody(
            "Terms of Service",
            STATIC_TERMS_SECTIONS,
            "/privacy",
            "Privacy Policy",
          ),
        ),
      });

      // 3. Homepage index.html (self-referencing canonical + JSON-LD + static links)
      indexAsset.source = buildPublicHtml(
        baseTemplate,
        PUBLIC_ROUTE_META["/"],
        buildHomeJsonLd(),
        renderHomeStaticBody(),
      );
    },
  };
}
