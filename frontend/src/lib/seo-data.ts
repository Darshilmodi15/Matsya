/**
 * Pure, runtime-agnostic SEO metadata and JSON-LD builders shared between
 * client components (`SEO.tsx`, public pages) and the Vite build-time
 * static route HTML generator (`frontend/tooling/seo-routes-plugin.ts`).
 *
 * Keep this file free of browser globals, `import.meta.env`, and path aliases
 * so Node-side Vite tooling can import it directly.
 */

export const CANONICAL_SITE_URL = "https://matsya.app";
export const DEFAULT_OG_IMAGE_URL = `${CANONICAL_SITE_URL}/og-image.png?v=6`;
export const DEFAULT_SUPPORT_EMAIL = "support@matsya.app";

export type PublicRoutePath = "/" | "/faq" | "/privacy" | "/terms";

export interface PublicRouteMeta {
  path: PublicRoutePath;
  title: string;
  description: string;
  canonical: string;
  keywords: string;
}

export const PUBLIC_ROUTE_META: Record<PublicRoutePath, PublicRouteMeta> = {
  "/": {
    path: "/",
    title: "Matsya — Coastal Safety & Marine Decision Support",
    description:
      "Matsya, powered by ORCA — source-backed sea conditions, wave and wind safety briefings, Potential Fishing Zone discovery, IMBL geofencing, and multilingual voice assistance across India's coastline.",
    canonical: `${CANONICAL_SITE_URL}/`,
    keywords:
      "Matsya, powered by ORCA, INCOIS, Potential Fishing Zone, PFZ, IMBL Geofencing, Maritime Safety, Coastal Weather, Indian Coast Guard, Fishing Safety",
  },
  "/faq": {
    path: "/faq",
    title: "Frequently Asked Questions | Matsya",
    description:
      "Answers to common questions about Matsya, INCOIS and Open-Meteo marine data sources, 11 supported Indian languages, coastal location sharing, and SOS emergency handling.",
    canonical: `${CANONICAL_SITE_URL}/faq`,
    keywords:
      "Matsya FAQ, coastal safety questions, INCOIS marine data, Potential Fishing Zones, fishing safety India, Coast Guard 1554",
  },
  "/privacy": {
    path: "/privacy",
    title: "Privacy Policy | Matsya",
    description:
      "Matsya Privacy Policy and India DPDP Act 2023 notice covering collected account and coastal safety data, 90-day IP and failed-login log retention, third-party processors, and user privacy rights.",
    canonical: `${CANONICAL_SITE_URL}/privacy`,
    keywords:
      "Matsya privacy policy, DPDP Act 2023, maritime safety data privacy, coastal location privacy, data retention",
  },
  "/terms": {
    path: "/terms",
    title: "Terms of Service | Matsya",
    description:
      "Matsya Terms of Service and maritime safety disclaimers covering prototype status, marine forecast and AI limitations, emergency SOS rules (call 112 or Coast Guard 1554), and acceptable use.",
    canonical: `${CANONICAL_SITE_URL}/terms`,
    keywords:
      "Matsya terms of service, maritime safety disclaimer, fishing forecast disclaimer, Coast Guard 1554, emergency SOS terms",
  },
};

export interface StaticFaqItem {
  id: string;
  question: string;
  answer: string;
}

export const STATIC_ENGLISH_FAQ_ITEMS: ReadonlyArray<StaticFaqItem> = [
  {
    id: "what-is-matsya",
    question: "What is Matsya?",
    answer:
      "A safety assistant for fishers. You ask in your own language and get one clear answer, safe, caution or unsafe, with the reasons and the source of the data.",
  },
  {
    id: "official-warning",
    question: "Is Matsya an official weather warning?",
    answer:
      "No. Matsya helps you decide. Always follow IMD, INCOIS and the Coast Guard for official warnings.",
  },
  {
    id: "is-it-free",
    question: "Is it free?",
    answer: "Yes, for fishers.",
  },
  {
    id: "languages",
    question: "Which languages does it support?",
    answer: "English and 10 Indian languages, including romanised text.",
  },
  {
    id: "data-sources",
    question: "Where does the data come from?",
    answer:
      "INCOIS, Open-Meteo and maritime boundary datasets. Every answer shows whether its data is live, cached or demo.",
  },
  {
    id: "location-and-sos",
    question: "What happens to my location and SOS?",
    answer:
      "Your location is used only to give you safety information. If you record an SOS, the details are saved so that officers can see them. Matsya does not dispatch rescue itself, so call 112 or the Coast Guard on 1554 in an emergency.",
  },
  {
    id: "contact-support",
    question: "How do I contact support?",
    answer: `Write to ${DEFAULT_SUPPORT_EMAIL}.`,
  },
];

export const STATIC_PRIVACY_SECTIONS: ReadonlyArray<{ heading: string; body: string }> = [
  {
    heading: "1. Scope & Data We Collect",
    body: "Matsya (with its assistant Sagar Mitra and localized personas, powered by ORCA) is operated by Team Matsya. We collect the personal and operational data you provide or generate while using the service: verified email address, optional mobile phone number, selected coastal location and active live GPS location tracks, submitted SOS records, chat messages, and product feedback.",
  },
  {
    heading: "2. Why We Process Your Data (Purposes)",
    body: "We process this data to verify and secure your account, deliver location-specific marine weather, safety briefings, alerts, maps, and multilingual Q&A, display recorded SOS details to authorized coastal officers, and improve platform safety and reliability. Optional analytics are disabled unless you explicitly consent in Cookie settings.",
  },
  {
    heading: "3. Data Retention",
    body: "Account profile records and chat history are retained while your account remains active or until you request erasure. Stored IP addresses and failed-login security logs are retained for at most 90 days and then automatically purged or cleared; wherever stored at rest, IP addresses are truncated to network prefixes (/24 for IPv4, /48 for IPv6) or stored as keyed one-way hashes rather than full raw IPs.",
  },
  {
    heading: "4. Data Sharing & Service Providers",
    body: "We do not sell your personal data. During an SOS submission, recorded SOS details are made visible to authorized coastal officers through the Matsya Officer Portal (recording an SOS does not guarantee rescue dispatch — always call 112 or Coast Guard 1554). Service infrastructure providers include Vercel, Render, Cloudflare, Resend, Google Gemini, INCOIS, Open-Meteo, and Bhashini.",
  },
  {
    heading: "5. Your Rights & Grievance Contact (India's DPDP Act, 2023)",
    body: `Under India's Digital Personal Data Protection (DPDP) Act, 2023, you have the right to access, correct, or erase your personal data, withdraw consent, nominate another individual, and seek grievance redressal by contacting ${DEFAULT_SUPPORT_EMAIL}.`,
  },
  {
    heading: "6. Security, Age Notice & Service Emails",
    body: "Matsya is intended for adult users (18+) and uses HTTPS encryption, hashed passwords and OTPs, and role-based access control. Essential security and service emails (verification OTPs, unfamiliar sign-in alerts, password reset notices, SOS receipts) cannot be muted; optional product emails can be muted in Notification settings.",
  },
];

export const STATIC_TERMS_SECTIONS: ReadonlyArray<{ heading: string; body: string }> = [
  {
    heading: "1. Not an Official Warning Service",
    body: "Matsya, its assistant Sagar Mitra (and localized regional personas), powered by ORCA, is a marine decision-support prototype developed by Team Matsya. It is NOT an official weather warning service, government navigation authority, or rescue dispatch service. Always follow official warnings from IMD, INCOIS, and the Indian Coast Guard.",
  },
  {
    heading: "2. Forecasts, Maps & AI Disclaimers",
    body: "Weather, wave, wind, tide, Potential Fishing Zone (PFZ), and maritime boundary (EEZ/IMBL) displays rely on third-party data (INCOIS, Open-Meteo, and public boundary datasets). Missing alerts or unavailable data never mean conditions are safe, and AI answers can be incomplete or inaccurate.",
  },
  {
    heading: "3. Emergency SOS & Simulation Mode Rules",
    body: "In any real emergency at sea, immediately call 112 or the Indian Coast Guard on 1554 (or transmit on VHF Channel 16). Recording an SOS in Matsya creates an internal incident record for authorized officers and does not guarantee external rescue dispatch. Simulation mode is for demonstrations only.",
  },
  {
    heading: "4. Accounts & Acceptable Use",
    body: "You are responsible for safeguarding your account credentials and providing accurate details. Do not attempt unauthorized access to officer or admin portals, interfere with rate limits, scrape the service, or submit abusive content.",
  },
  {
    heading: "5. Limitation of Liability & Contact",
    body: `To the maximum extent permitted by applicable Indian law, Matsya is provided "as is" and "as available" without warranties of accuracy, uptime, fitness for navigation, or safety. You remain solely responsible for every voyage and seamanship decision. For terms inquiries, write to ${DEFAULT_SUPPORT_EMAIL}.`,
  },
];

export function buildHomeJsonLd(): Record<string, unknown> {
  return {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "Organization",
        "@id": `${CANONICAL_SITE_URL}/#organization`,
        name: "Matsya",
        alternateName: "Team Matsya",
        url: `${CANONICAL_SITE_URL}/`,
        logo: {
          "@type": "ImageObject",
          url: `${CANONICAL_SITE_URL}/android-chrome-512x512.png?v=6`,
        },
        contactPoint: [
          {
            "@type": "ContactPoint",
            contactType: "customer support",
            email: DEFAULT_SUPPORT_EMAIL,
            areaServed: "IN",
            availableLanguage: [
              "English",
              "Hindi",
              "Gujarati",
              "Marathi",
              "Tamil",
              "Telugu",
              "Malayalam",
              "Bengali",
              "Kannada",
              "Odia",
              "Punjabi",
            ],
          },
        ],
      },
      {
        "@type": "WebSite",
        "@id": `${CANONICAL_SITE_URL}/#website`,
        url: `${CANONICAL_SITE_URL}/`,
        name: "Matsya",
        description: PUBLIC_ROUTE_META["/"].description,
        publisher: {
          "@id": `${CANONICAL_SITE_URL}/#organization`,
        },
        inLanguage: "en-IN",
      },
      {
        "@type": "SoftwareApplication",
        "@id": `${CANONICAL_SITE_URL}/#application`,
        name: "Matsya",
        alternateName: "Matsya, powered by ORCA",
        url: `${CANONICAL_SITE_URL}/`,
        applicationCategory: "UtilitiesApplication",
        operatingSystem: "Web",
        isAccessibleForFree: true,
        offers: {
          "@type": "Offer",
          price: "0",
          priceCurrency: "INR",
        },
        description: PUBLIC_ROUTE_META["/"].description,
        publisher: {
          "@id": `${CANONICAL_SITE_URL}/#organization`,
        },
        inLanguage: ["en", "hi", "gu", "mr", "ta", "te", "ml", "bn", "kn", "or", "pa"],
        featureList: [
          "Source-backed sea state, wave height, and wind safety briefings",
          "Potential Fishing Zone (PFZ) discovery",
          "IMBL and coastal geofence proximity warnings",
          "Multilingual text and voice assistant across 11 Indian languages",
          "Emergency SOS logging and Coast Guard 1554 / 112 helpline access",
        ],
      },
    ],
  };
}

export function buildFaqJsonLd(
  items: ReadonlyArray<{ question: string; answer: string }> = STATIC_ENGLISH_FAQ_ITEMS,
): Record<string, unknown> {
  return {
    "@context": "https://schema.org",
    "@type": "FAQPage",
    "@id": `${CANONICAL_SITE_URL}/faq#faqpage`,
    url: `${CANONICAL_SITE_URL}/faq`,
    name: PUBLIC_ROUTE_META["/faq"].title,
    description: PUBLIC_ROUTE_META["/faq"].description,
    isPartOf: {
      "@id": `${CANONICAL_SITE_URL}/#website`,
    },
    mainEntity: items.map((item) => ({
      "@type": "Question",
      name: item.question,
      acceptedAnswer: {
        "@type": "Answer",
        text: item.answer,
      },
    })),
  };
}

export function buildPolicyWebPageJsonLd(route: "/privacy" | "/terms"): Record<string, unknown> {
  const meta = PUBLIC_ROUTE_META[route];
  return {
    "@context": "https://schema.org",
    "@type": "WebPage",
    "@id": `${meta.canonical}#webpage`,
    url: meta.canonical,
    name: meta.title,
    description: meta.description,
    isPartOf: {
      "@id": `${CANONICAL_SITE_URL}/#website`,
    },
    inLanguage: "en-IN",
  };
}
