import { useEffect, useMemo } from "react";
import { useLocation } from "react-router-dom";
import { APP_NAME, getCanonicalBaseUrl } from "@/lib/brand";
import { PUBLIC_ROUTE_META } from "@/lib/seo-data";

export interface SEOProps {
  title?: string;
  description?: string;
  keywords?: string;
  image?: string;
  type?: string;
  canonical?: string;
  noindex?: boolean;
  jsonLd?: Record<string, unknown> | ReadonlyArray<Record<string, unknown>>;
}

const DEFAULT_TITLE = PUBLIC_ROUTE_META["/"].title;
const DEFAULT_DESCRIPTION = PUBLIC_ROUTE_META["/"].description;
const DEFAULT_IMAGE = "/og-image.png?v=6";

export function SEO({
  title,
  description,
  keywords,
  image,
  type = "website",
  canonical,
  noindex = false,
  jsonLd,
}: SEOProps) {
  const location = useLocation();
  const jsonLdPayload = useMemo(
    () => (jsonLd ? JSON.stringify(jsonLd) : null),
    [jsonLd],
  );

  useEffect(() => {
    const baseUrl = getCanonicalBaseUrl();
    const fullTitle = title
      ? title.includes(APP_NAME)
        ? title
        : `${title} | ${APP_NAME}`
      : DEFAULT_TITLE;
    const finalDesc = description || DEFAULT_DESCRIPTION;
    const rawImage = image || DEFAULT_IMAGE;
    const finalImage =
      rawImage.startsWith("/") && baseUrl ? `${baseUrl}${rawImage}` : rawImage;
    const normalizedPath =
      location.pathname === "/" ? "/" : location.pathname.replace(/\/+$/, "");
    const finalCanonical = canonical || `${baseUrl}${normalizedPath}`;

    // Update document title
    document.title = fullTitle;

    // Helper to set or create meta tag
    const setMeta = (selector: string, attrName: string, attrVal: string, contentVal: string) => {
      let element = document.querySelector(selector);
      if (!element) {
        element = document.createElement("meta");
        element.setAttribute(attrName, attrVal);
        document.head.appendChild(element);
      }
      element.setAttribute("content", contentVal);
    };

    // Standard Meta
    setMeta('meta[name="description"]', "name", "description", finalDesc);
    setMeta(
      'meta[name="robots"]',
      "name",
      "robots",
      noindex ? "noindex, nofollow" : "index, follow",
    );
    if (keywords) {
      setMeta('meta[name="keywords"]', "name", "keywords", keywords);
    }

    // Open Graph
    setMeta('meta[property="og:title"]', "property", "og:title", fullTitle);
    setMeta('meta[property="og:description"]', "property", "og:description", finalDesc);
    setMeta('meta[property="og:type"]', "property", "og:type", type);
    setMeta('meta[property="og:image"]', "property", "og:image", finalImage);

    // Twitter Card
    setMeta('meta[name="twitter:title"]', "name", "twitter:title", fullTitle);
    setMeta('meta[name="twitter:description"]', "name", "twitter:description", finalDesc);
    setMeta('meta[name="twitter:image"]', "name", "twitter:image", finalImage);

    // Canonical link & og:url: omit on noindex/private/404 pages so crawlers never see
    // conflicting canonicals (e.g. /map redirecting to /login must never declare /login canonical).
    const existingCanonical = document.querySelector('link[rel="canonical"]') as HTMLLinkElement | null;
    const existingOgUrl = document.querySelector('meta[property="og:url"]');
    if (noindex) {
      existingCanonical?.remove();
      existingOgUrl?.remove();
    } else {
      let linkCanonical = existingCanonical;
      if (!linkCanonical) {
        linkCanonical = document.createElement("link");
        linkCanonical.setAttribute("rel", "canonical");
        document.head.appendChild(linkCanonical);
      }
      linkCanonical.setAttribute("href", finalCanonical);
      setMeta('meta[property="og:url"]', "property", "og:url", finalCanonical);
    }

    // Structured data (JSON-LD): emit on indexable pages when supplied, clear on other routes.
    const existingJsonLd = document.querySelector(
      'script[type="application/ld+json"][data-matsya-seo="true"]',
    );
    if (!noindex && jsonLdPayload) {
      let scriptEl = existingJsonLd;
      if (!scriptEl) {
        scriptEl = document.createElement("script");
        scriptEl.setAttribute("type", "application/ld+json");
        scriptEl.setAttribute("data-matsya-seo", "true");
        document.head.appendChild(scriptEl);
      }
      scriptEl.textContent = jsonLdPayload;
    } else {
      existingJsonLd?.remove();
    }
  }, [title, description, keywords, image, type, canonical, noindex, jsonLdPayload, location.pathname]);

  return null;
}
