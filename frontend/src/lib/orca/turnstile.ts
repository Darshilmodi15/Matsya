/**
 * Shared Cloudflare Turnstile configuration helper (K3).
 * Kept outside TurnstileWidget.tsx so React Fast Refresh only sees component exports.
 */
export function getTurnstileSiteKey(): string {
  return String(import.meta.env.VITE_TURNSTILE_SITE_KEY || "").trim();
}
