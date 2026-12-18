/**
 * Client-side input validation and URI sanitization mirroring backend K1 rules.
 *
 * - Display names: Unicode letters (including Indic combining marks), spaces,
 *   apostrophes, hyphens, and dots; 2..60 characters. Rejects URLs/domains
 *   (e.g. "evil.com"), "@", angle brackets, and markdown link syntax.
 * - Feedback contact: optional valid email address or phone number only.
 */

export const NAME_MIN_LENGTH = 2;
export const NAME_MAX_LENGTH = 60;
export const FEEDBACK_CONTACT_MAX_LENGTH = 120;

const URL_SCHEME_RE =
  /(?:https?:\/\/|ftp:\/\/|mailto:|javascript:|data:|vbscript:|file:\/\/|\/\/|\bwww\.)/i;
const ANGLE_BRACKET_RE = /[<>]/;
const BRACKET_CHARS_RE = /[[\]()]/;
const LETTER_RE = /\p{L}/u;
const MARK_RE = /\p{M}/u;
const STRICT_EMAIL_RE =
  /^[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}$/;
const STRICT_PHONE_RE = /^\+?[0-9][0-9\s-]{5,22}[0-9]$/;

const ALLOWED_PUNCT = new Set(["'", "\u2019", "-", "\u2010", "."]);
const ALLOWED_HYPHENS = new Set(["-", "\u2010"]);

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function looksLikeDomainInName(text: string): boolean {
  if (text.includes("..") || text.startsWith(".")) return true;
  const chars = Array.from(text);
  for (let i = 0; i < chars.length; i++) {
    if (chars[i] !== ".") continue;
    if (i === 0) return true;
    const prev = chars[i - 1];
    if (!LETTER_RE.test(prev) && !MARK_RE.test(prev)) return true;
    if (i === chars.length - 1) continue;
    const next = chars[i + 1];
    if (next === " ") continue;

    let j = i + 1;
    let letterRun = 0;
    while (j < chars.length && (LETTER_RE.test(chars[j]) || MARK_RE.test(chars[j]))) {
      if (LETTER_RE.test(chars[j])) letterRun += 1;
      j += 1;
    }
    if (letterRun !== 1 || j >= chars.length || chars[j] !== ".") {
      return true;
    }
  }
  return false;
}

/**
 * Validate a user display name. Returns null if valid, or a human-readable error message.
 */
export function validateDisplayName(raw: string): string | null {
  if (hasControlChars(raw)) {
    return "Name contains invalid control characters.";
  }
  const cleaned = raw.trim().replace(/ {2,}/g, " ");
  if (cleaned.length < NAME_MIN_LENGTH) {
    return `Name must be at least ${NAME_MIN_LENGTH} characters.`;
  }
  if (cleaned.length > NAME_MAX_LENGTH) {
    return `Name must be at most ${NAME_MAX_LENGTH} characters.`;
  }
  if (cleaned.includes("@")) {
    return "Name cannot contain '@'.";
  }
  if (ANGLE_BRACKET_RE.test(cleaned)) {
    return "Name cannot contain angle brackets.";
  }
  if (BRACKET_CHARS_RE.test(cleaned)) {
    return "Name cannot contain markdown links or brackets.";
  }
  if (URL_SCHEME_RE.test(cleaned) || looksLikeDomainInName(cleaned)) {
    return "Name cannot look like a URL or domain name.";
  }

  let letterCount = 0;
  let prevLetterOrMark = false;
  let prevPunct = false;
  const chars = Array.from(cleaned);

  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    if (LETTER_RE.test(ch)) {
      letterCount += 1;
      prevLetterOrMark = true;
      prevPunct = false;
    } else if (MARK_RE.test(ch) || ch === "\u200c" || ch === "\u200d") {
      if (!prevLetterOrMark) {
        return "Name may only contain letters, spaces, apostrophes, hyphens, and dots.";
      }
      prevPunct = false;
    } else if (ch === " ") {
      prevLetterOrMark = false;
      prevPunct = false;
    } else if (ALLOWED_PUNCT.has(ch)) {
      if (i === 0) return "Name must start with a letter.";
      if (ALLOWED_HYPHENS.has(ch) && i === chars.length - 1) {
        return "Name cannot end with a hyphen.";
      }
      if (prevPunct) return "Name cannot contain consecutive punctuation marks.";
      prevLetterOrMark = false;
      prevPunct = true;
    } else {
      return "Name may only contain letters, spaces, apostrophes, hyphens, and dots.";
    }
  }

  if (letterCount < 1) {
    return "Name must contain at least one letter.";
  }
  return null;
}

/**
 * Validate optional feedback contact field. Returns null if valid or blank, else an error message.
 */
export function validateFeedbackContact(raw: string): string | null {
  if (hasControlChars(raw)) {
    return "Contact contains invalid control characters.";
  }
  const cleaned = raw.trim();
  if (!cleaned) return null;
  if (cleaned.length > FEEDBACK_CONTACT_MAX_LENGTH) {
    return `Contact must be at most ${FEEDBACK_CONTACT_MAX_LENGTH} characters.`;
  }
  if (ANGLE_BRACKET_RE.test(cleaned)) {
    return "Contact cannot contain angle brackets.";
  }
  if (BRACKET_CHARS_RE.test(cleaned)) {
    return "Contact cannot contain markdown links or brackets.";
  }
  if (URL_SCHEME_RE.test(cleaned)) {
    return "Contact cannot contain a URL or web address.";
  }
  if (cleaned.includes("@")) {
    if (cleaned.includes("..") || /\s/.test(cleaned) || !STRICT_EMAIL_RE.test(cleaned)) {
      return "Enter a valid email address or phone number.";
    }
    return null;
  }
  if (STRICT_PHONE_RE.test(cleaned)) {
    const digits = cleaned.replace(/\D/g, "");
    if (digits.length >= 7 && digits.length <= 15) {
      return null;
    }
  }
  return "Contact must be a valid email address or phone number (no URLs, domains, or markup).";
}

/**
 * Sanitize a phone number for safe use in a `tel:` href. Returns null if no digits remain.
 */
export function sanitizeTelHref(phone: string | null | undefined): string | null {
  if (!phone) return null;
  const cleaned = phone.replace(/[^\d+\-\s()]/g, "").trim();
  return /\d{3,}/.test(cleaned) ? `tel:${cleaned}` : null;
}

/**
 * Check whether an external URL uses an explicit safe HTTP(S) protocol.
 */
export function isSafeExternalUrl(url: string | null | undefined): boolean {
  if (!url) return false;
  return /^https?:\/\/[^\s"'<>]+$/i.test(url.trim());
}

export const PASSWORD_MIN_LENGTH = 8;

const COMMON_WEAK_PASSWORDS = new Set([
  "12345678",
  "123456789",
  "1234567890",
  "0123456789",
  "9876543210",
  "987654321",
  "87654321",
  "00000000",
  "11111111",
  "12341234",
  "12344321",
  "12345678a",
  "1q2w3e4r",
  "1q2w3e4r5t",
  "1qaz2wsx",
  "zaq12wsx",
  "password",
  "password1",
  "password12",
  "password123",
  "password1234",
  "password!",
  "password@123",
  "p@ssword",
  "p@ssw0rd",
  "passw0rd",
  "pass1234",
  "qwerty123",
  "qwerty1234",
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm1",
  "abcdefgh",
  "abcd1234",
  "abc12345",
  "admin123",
  "admin1234",
  "admin@123",
  "administrator",
  "welcome1",
  "welcome123",
  "letmein1",
  "letmein123",
  "iloveyou",
  "changeme",
  "changeme123",
  "test1234",
  "testing123",
  "default123",
  "trustno1",
  "football",
  "baseball",
  "sunshine",
  "princess",
  "monkey123",
  "dragon123",
  "india123",
  "india@123",
  "india1234",
  "matsya123",
  "matsya@123",
  "matsya1234",
  "fisher123",
  "fisherman",
  "fisherman123",
  "ocean123",
  "coastal123",
]);

const KEYBOARD_ROWS = [
  "01234567890",
  "abcdefghijklmnopqrstuvwxyz",
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm",
];

function isTrivialSequenceOrRepeat(lower: string): boolean {
  if (!lower) return true;
  if (new Set(lower).size <= 2) return true;
  for (const row of KEYBOARD_ROWS) {
    const rev = row.split("").reverse().join("");
    if (row.includes(lower) || rev.includes(lower)) return true;
  }
  for (const period of [2, 3]) {
    if (lower.length >= period * 3) {
      const unit = lower.slice(0, period);
      const repeated = unit.repeat(Math.ceil(lower.length / period)).slice(0, lower.length);
      if (repeated === lower) return true;
    }
  }
  return false;
}

export interface PasswordStrengthSummary {
  score: 0 | 1 | 2 | 3 | 4;
  label: "Weak" | "Fair" | "Good" | "Strong";
  hasMinLength: boolean;
  hasLetter: boolean;
  hasDigit: boolean;
  classes: number;
  error: string | null;
}

export function validatePasswordStrength(
  raw: string,
  context?: { email?: string; name?: string },
): string | null {
  if (hasControlChars(raw)) {
    return "Password contains invalid control characters.";
  }
  if (!raw.trim()) {
    return "Password is required.";
  }
  if (raw.length < PASSWORD_MIN_LENGTH) {
    return `Password must be at least ${PASSWORD_MIN_LENGTH} characters long.`;
  }
  if (new TextEncoder().encode(raw).length > 72) {
    return "Password must be at most 72 bytes.";
  }
  const lower = raw.toLowerCase();
  if (COMMON_WEAK_PASSWORDS.has(lower) || isTrivialSequenceOrRepeat(lower)) {
    return "This password is too common or easy to guess. Choose a stronger, unique password.";
  }
  const hasLower = /[a-z]/.test(raw);
  const hasUpper = /[A-Z]/.test(raw);
  const hasDigit = /\d/.test(raw);
  const hasSymbol = /[^A-Za-z0-9\s]/.test(raw);
  const classes = Number(hasLower) + Number(hasUpper) + Number(hasDigit) + Number(hasSymbol);
  if (!(hasLower || hasUpper) || !hasDigit || classes < 3) {
    return "Use at least 8 characters with 3 of: uppercase, lowercase, number, and symbol (including a letter and a number).";
  }
  if (context?.email && context.email.includes("@")) {
    const localPart = context.email.split("@")[0].trim().toLowerCase();
    if (localPart.length >= 4 && lower.includes(localPart)) {
      return "Password cannot contain your email address.";
    }
  }
  if (context?.name) {
    const nameToken = context.name.trim().toLowerCase().replace(/[^a-z0-9]/g, "");
    if (nameToken.length >= 5 && lower.includes(nameToken)) {
      return "Password cannot contain your account name.";
    }
  }
  return null;
}

export function evaluatePasswordStrength(
  raw: string,
  context?: { email?: string; name?: string },
): PasswordStrengthSummary {
  const hasMinLength = raw.length >= PASSWORD_MIN_LENGTH;
  const hasLower = /[a-z]/.test(raw);
  const hasUpper = /[A-Z]/.test(raw);
  const hasDigit = /\d/.test(raw);
  const hasSymbol = /[^A-Za-z0-9\s]/.test(raw);
  const classes = Number(hasLower) + Number(hasUpper) + Number(hasDigit) + Number(hasSymbol);
  const error = validatePasswordStrength(raw, context);

  if (!raw) {
    return { score: 0, label: "Weak", hasMinLength, hasLetter: false, hasDigit, classes, error };
  }
  if (error) {
    const partialScore: 1 | 2 = hasMinLength && classes >= 2 ? 2 : 1;
    return {
      score: partialScore,
      label: partialScore === 2 ? "Fair" : "Weak",
      hasMinLength,
      hasLetter: hasLower || hasUpper,
      hasDigit,
      classes,
      error,
    };
  }
  const strong = raw.length >= 12 && classes >= 3;
  return {
    score: strong ? 4 : 3,
    label: strong ? "Strong" : "Good",
    hasMinLength,
    hasLetter: hasLower || hasUpper,
    hasDigit,
    classes,
    error: null,
  };
}
