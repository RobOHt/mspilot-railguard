import type {
  ActivityRow,
  DlpAction,
  DlpInspectionResult,
  DlpMatch,
  DlpPolicyConfig,
  GatewayMessage,
  GatewayScenario,
  RegionCode,
  SensitiveEntityType,
} from "./types.js";

const ACTIVE_STANDARD_REGIONS = new Set<RegionCode>(["us", "ca", "uk", "au"]);
const HIPAA_REGIONS = new Set<RegionCode>(["us", "ca"]);

const IBAN_COUNTRY_LENGTHS: Record<string, number> = {
  AD: 24,
  AT: 20,
  BE: 16,
  BG: 22,
  CH: 21,
  CY: 28,
  CZ: 24,
  DE: 22,
  DK: 18,
  EE: 20,
  ES: 24,
  FI: 18,
  FR: 27,
  GB: 22,
  GR: 27,
  HR: 21,
  HU: 28,
  IE: 22,
  IS: 26,
  IT: 27,
  LI: 21,
  LT: 20,
  LU: 20,
  LV: 21,
  MC: 27,
  MT: 31,
  NL: 18,
  NO: 15,
  PL: 28,
  PT: 25,
  RO: 24,
  SE: 24,
  SI: 19,
  SK: 24,
};

const BASELINE_STATIC_PLACEHOLDER: Record<
  Extract<SensitiveEntityType, "CREDIT_CARD" | "US_SSN" | "EMAIL_ADDRESS" | "IBAN_CODE" | "SECRET">,
  string
> = {
  CREDIT_CARD: "<CREDIT_CARD>",
  US_SSN: "<US_SSN>",
  EMAIL_ADDRESS: "<EMAIL_ADDRESS>",
  IBAN_CODE: "<IBAN_CODE>",
  SECRET: "<SECRET>",
};

const RAILGUARD_PLACEHOLDER_PREFIX: Record<SensitiveEntityType, string> = {
  CREDIT_CARD: "CREDIT_CARD",
  US_SSN: "US_SSN",
  CA_SIN: "CA_SIN",
  EMAIL_ADDRESS: "EMAIL",
  IBAN_CODE: "IBAN_CODE",
  SECRET: "SECRET",
  HIPAA_PHI: "HIPAA_PHI",
  MSPILOT_TOKEN: "MSPILOT_TOKEN",
};

const ENTITY_DISPLAY_LABELS: Record<SensitiveEntityType, string> = {
  CREDIT_CARD: "Credit card",
  US_SSN: "US SSN",
  CA_SIN: "CA SIN",
  EMAIL_ADDRESS: "Email address",
  IBAN_CODE: "IBAN",
  SECRET: "Secret",
  HIPAA_PHI: "HIPAA PHI",
  MSPILOT_TOKEN: "MSPilot token",
};

const ENTITY_PRIORITY: Record<SensitiveEntityType, number> = {
  MSPILOT_TOKEN: 10,
  SECRET: 9,
  HIPAA_PHI: 8,
  IBAN_CODE: 7,
  CREDIT_CARD: 6,
  US_SSN: 5,
  CA_SIN: 4,
  EMAIL_ADDRESS: 3,
};

interface RawCandidateMatch {
  type: SensitiveEntityType;
  subtype: string;
  raw: string;
  start: number;
  end: number;
  validChecksum?: boolean;
}

/**
 * Strict Luhn checksum validation (accepts digits with optional spaces or hyphens).
 */
export function isValidLuhn(digits: string): boolean {
  const cleaned = digits.replace(/[\s-]/g, "");
  if (!/^\d{2,}$/.test(cleaned) || /^0+$/.test(cleaned)) {
    return false;
  }

  let sum = 0;
  let shouldDouble = false;
  for (let i = cleaned.length - 1; i >= 0; i--) {
    let digit = cleaned.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }

  return sum % 10 === 0;
}

/**
 * Strict ISO 13616 IBAN format + mod-97 checksum validation.
 */
export function isValidIban(raw: string): boolean {
  const normalized = raw.replace(/[\s-]/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(normalized)) {
    return false;
  }

  const country = normalized.slice(0, 2);
  const expectedLen = IBAN_COUNTRY_LENGTHS[country];
  if (expectedLen !== undefined && normalized.length !== expectedLen) {
    return false;
  }

  const rearranged = normalized.slice(4) + normalized.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55; // A=10 .. Z=35
      remainder = (remainder * 10 + Math.floor(val / 10)) % 97;
      remainder = (remainder * 10 + (val % 10)) % 97;
    } else {
      return false;
    }
  }

  return remainder === 1;
}

/**
 * Validates Canadian Social Insurance Numbers (SIN):
 * - 9 digits formatted as XXX-XXX-XXX, XXX XXX XXX (or bare 9 digits when directly validated),
 *   explicitly rejecting US SSN 3-2-4 formatting.
 * - First digit must be 1-7 or 9 (0 and 8 are unassigned in Canada).
 * - Must pass the 1-2-1-2-1-2-1-2-1 (Luhn) checksum.
 */
export function isValidCanadianSin(raw: string): boolean {
  const trimmed = raw.trim();
  if (/^\d{3}-\d{2}-\d{4}$/.test(trimmed)) {
    return false;
  }
  const formatMatch = /^([1-79]\d{2})([- ]?)(\d{3})\2(\d{3})$/.exec(trimmed);
  if (!formatMatch) {
    return false;
  }
  const digits = `${formatMatch[1]}${formatMatch[3]}${formatMatch[4]}`;
  return isValidLuhn(digits);
}

/**
 * Validates regional gateway hostnames and HIPAA compliance routing rules
 * against MSPilot's live DNS surface and docs.mspilot.io/trust/compliance.md.
 */
export function validateGatewayHost(policy: DlpPolicyConfig): {
  ok: boolean;
  error?: string;
  expectedHost: string;
} {
  const normalizedHost = policy.gatewayHost.trim().replace(/\/+$/, "").toLowerCase();

  if (
    policy.region === "eu" ||
    normalizedHost.includes("eu.gateway.mspilot.io") ||
    normalizedHost.includes("eu.hipaa-gateway.mspilot.io")
  ) {
    const expectedHost = policy.hipaaEnabled
      ? "https://us.hipaa-gateway.mspilot.io"
      : "https://uk.gateway.mspilot.io";
    return {
      ok: false,
      expectedHost,
      error:
        "Gateway host eu.gateway.mspilot.io resolves only to the IPv6 discard address 100:: with no IPv4 A record (verified Dec 21, 2026) and is omitted from portal.mspilot.io/signin. Route to an active region (us, ca, uk, or au).",
    };
  }

  if (policy.hipaaEnabled) {
    if (!HIPAA_REGIONS.has(policy.region)) {
      return {
        ok: false,
        expectedHost: "https://us.hipaa-gateway.mspilot.io",
        error: `HIPAA mode requires a dedicated unproxied US or CA Azure Container Apps gateway (us.hipaa-gateway.mspilot.io or ca.hipaa-gateway.mspilot.io); region '${policy.region}' is not HIPAA-eligible per docs.mspilot.io/trust/compliance.md.`,
      };
    }

    const expectedHost = `https://${policy.region}.hipaa-gateway.mspilot.io`;

    if (!policy.baaSigned) {
      return {
        ok: false,
        expectedHost,
        error: `HIPAA mode blocked: signed Business Associate Agreement (BAA) is required before routing PHI to ${expectedHost} (per docs.mspilot.io/trust/compliance.md).`,
      };
    }

    if (normalizedHost !== expectedHost) {
      if (normalizedHost.includes(".gateway.mspilot.io")) {
        return {
          ok: false,
          expectedHost,
          error: `HIPAA traffic misrouted to proxied standard gateway (${policy.gatewayHost}). Per docs.mspilot.io/trust/compliance.md, HIPAA tenants must use the unproxied Azure Container Apps gateway ${expectedHost} with a signed BAA.`,
        };
      }
      return {
        ok: false,
        expectedHost,
        error: `HIPAA gateway host mismatch for region '${policy.region}': configured '${policy.gatewayHost}', expected unproxied '${expectedHost}' (per docs.mspilot.io/trust/compliance.md).`,
      };
    }

    return { ok: true, expectedHost };
  }

  if (!ACTIVE_STANDARD_REGIONS.has(policy.region)) {
    return {
      ok: false,
      expectedHost: "https://us.gateway.mspilot.io",
      error: `Unsupported gateway region '${policy.region}'. Active regions are us, ca, uk, and au.`,
    };
  }

  const expectedHost = `https://${policy.region}.gateway.mspilot.io`;
  if (normalizedHost !== expectedHost) {
    return {
      ok: false,
      expectedHost,
      error: `Gateway host mismatch for region '${policy.region}': configured '${policy.gatewayHost}', expected '${expectedHost}'.`,
    };
  }

  return { ok: true, expectedHost };
}

function maskSensitiveValue(type: SensitiveEntityType, raw: string): string {
  switch (type) {
    case "CREDIT_CARD": {
      const digits = raw.replace(/[\s-]/g, "");
      return `****-****-****-${digits.slice(-4)}`;
    }
    case "US_SSN": {
      const digits = raw.replace(/\D/g, "");
      return `***-**-${digits.slice(-4)}`;
    }
    case "CA_SIN": {
      const digits = raw.replace(/\D/g, "");
      return `***-***-${digits.slice(-3)}`;
    }
    case "EMAIL_ADDRESS": {
      const atIdx = raw.indexOf("@");
      if (atIdx <= 1) {
        return `***${raw.slice(atIdx)}`;
      }
      return `${raw.slice(0, 2)}***${raw.slice(atIdx)}`;
    }
    case "IBAN_CODE": {
      const clean = raw.replace(/[\s-]/g, "").toUpperCase();
      return `${clean.slice(0, 4)} **** ${clean.slice(-4)}`;
    }
    case "MSPILOT_TOKEN": {
      const prefix = raw.startsWith("mspilot_enr_")
        ? "mspilot_enr_"
        : raw.startsWith("mspilot_dev_")
          ? "mspilot_dev_"
          : "mspilot_";
      return `${prefix}***${raw.slice(-4)}`;
    }
    case "SECRET": {
      if (raw.startsWith("-----BEGIN")) {
        return "-----BEGIN *** PRIVATE KEY-----";
      }
      if (raw.includes("sig=")) {
        return `sas:sv=***&sig=***${raw.slice(-4)}`;
      }
      const dashOrUnderscore = raw.search(/[-_]/);
      const prefixLen = dashOrUnderscore > 0 && dashOrUnderscore <= 10 ? Math.min(raw.length - 4, 8) : 4;
      return `${raw.slice(0, Math.max(3, prefixLen))}***${raw.slice(-3)}`;
    }
    case "HIPAA_PHI": {
      if (/^MRN/i.test(raw)) {
        return `MRN-***${raw.slice(-3)}`;
      }
      if (/OHIP|\d{4}-\d{3}-\d{3}-[A-Z]{2}/i.test(raw)) {
        return `OHIP ****-***-***-${raw.slice(-2).toUpperCase()}`;
      }
      return "DOB: ****-**-**";
    }
  }
}

function normalizeVaultKey(type: SensitiveEntityType, raw: string): string {
  switch (type) {
    case "EMAIL_ADDRESS":
      return `${type}:${raw.trim().toLowerCase()}`;
    case "CREDIT_CARD":
    case "US_SSN":
    case "CA_SIN":
    case "IBAN_CODE":
      return `${type}:${raw.replace(/[\s-]/g, "").toUpperCase()}`;
    default:
      return `${type}:${raw.trim()}`;
  }
}

function resolveOverlaps(candidates: RawCandidateMatch[]): RawCandidateMatch[] {
  const ranked = [...candidates].sort((a, b) => {
    const prioDiff = ENTITY_PRIORITY[b.type] - ENTITY_PRIORITY[a.type];
    if (prioDiff !== 0) return prioDiff;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted: RawCandidateMatch[] = [];
  for (const cand of ranked) {
    const overlaps = accepted.some((existing) => cand.start < existing.end && cand.end > existing.start);
    if (!overlaps) {
      accepted.push(cand);
    }
  }

  return accepted.sort((a, b) => a.start - b.start);
}

function detectBaselineCandidates(text: string): RawCandidateMatch[] {
  const candidates: RawCandidateMatch[] = [];

  // 1. Legacy 4 secret prefixes per docs.mspilot.io/sensitive-data.md
  // OpenAI-style sk- without hyphens (misses sk-ant-api03- and sk_live_)
  const legacySecretPatterns: Array<{ regex: RegExp; subtype: string }> = [
    { regex: /(?<![A-Za-z0-9_-])sk-[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])/g, subtype: "OpenAI API Key" },
    { regex: /\bAKIA[0-9A-Z]{16}\b/g, subtype: "AWS Access Key" },
    { regex: /\bghp_[A-Za-z0-9]{20,}\b/g, subtype: "GitHub Classic PAT" },
    { regex: /\bxox[bp]-[A-Za-z0-9-]{10,}\b/g, subtype: "Slack Token" },
  ];
  for (const { regex, subtype } of legacySecretPatterns) {
    for (const m of text.matchAll(regex)) {
      if (m.index !== undefined) {
        candidates.push({
          type: "SECRET",
          subtype,
          raw: m[0],
          start: m.index,
          end: m.index + m[0].length,
        });
      }
    }
  }

  // 2. IBAN (ISO 13616 + mod-97)
  const ibanRegex = /\b[A-Z]{2}\d{2}(?:(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?|[A-Z0-9]{11,30})\b/g;
  for (const m of text.matchAll(ibanRegex)) {
    if (m.index === undefined) continue;
    let candidate = m[0];
    if (!isValidIban(candidate)) {
      const trimmed = candidate.replace(/ [A-Z0-9]{1,4}$/, "");
      if (trimmed !== candidate && isValidIban(trimmed)) {
        candidate = trimmed;
      } else {
        continue;
      }
    }
    candidates.push({
      type: "IBAN_CODE",
      subtype: "IBAN",
      raw: candidate,
      start: m.index,
      end: m.index + candidate.length,
      validChecksum: true,
    });
  }

  // 3. Luhn-valid Credit Card
  const ccRegex = /(?<![\dA-Za-z])(?:\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{1,7}|\d{4}[- ]\d{6}[- ]\d{5}|\d{13,19})(?![\dA-Za-z])/g;
  for (const m of text.matchAll(ccRegex)) {
    if (m.index === undefined) continue;
    const digits = m[0].replace(/[\s-]/g, "");
    if (digits.length >= 13 && digits.length <= 19 && /^[23456]/.test(digits) && isValidLuhn(digits)) {
      candidates.push({
        type: "CREDIT_CARD",
        subtype: "Payment Card",
        raw: m[0],
        start: m.index,
        end: m.index + m[0].length,
        validChecksum: true,
      });
    }
  }

  // 4. US SSN
  const ssnRegex = /(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])/g;
  for (const m of text.matchAll(ssnRegex)) {
    if (m.index === undefined) continue;
    if (m[0] === "000-00-0000") continue;
    candidates.push({
      type: "US_SSN",
      subtype: "US Social Security Number",
      raw: m[0],
      start: m.index,
      end: m.index + m[0].length,
    });
  }

  // 5. Email Address
  const emailRegex = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
  for (const m of text.matchAll(emailRegex)) {
    if (m.index === undefined) continue;
    candidates.push({
      type: "EMAIL_ADDRESS",
      subtype: "Email Address",
      raw: m[0],
      start: m.index,
      end: m.index + m[0].length,
    });
  }

  return resolveOverlaps(candidates);
}

function detectRailguardCandidates(text: string, hipaaContext: boolean): RawCandidateMatch[] {
  const candidates: RawCandidateMatch[] = [];

  // 1. MSPilot Enrollment Keys & Device Tokens
  const mspilotTokenPatterns: Array<{ regex: RegExp; subtype: string }> = [
    { regex: /\bmspilot_enr_[A-Za-z0-9_-]{8,}\b/g, subtype: "MSPilot Enrollment Key" },
    { regex: /\bmspilot_dev_[A-Za-z0-9_-]{8,}\b/g, subtype: "MSPilot Device Token" },
  ];
  for (const { regex, subtype } of mspilotTokenPatterns) {
    for (const m of text.matchAll(regex)) {
      if (m.index !== undefined) {
        candidates.push({
          type: "MSPILOT_TOKEN",
          subtype,
          raw: m[0],
          start: m.index,
          end: m.index + m[0].length,
        });
      }
    }
  }

  // 2. Full Secret Suite
  const secretPatterns: Array<{ regex: RegExp; subtype: string }> = [
    {
      regex:
        /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----(?:[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)?/g,
      subtype: "PEM Private Key",
    },
    { regex: /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g, subtype: "Anthropic API Key" },
    { regex: /(?<![A-Za-z0-9_-])(?:sk_live|rk_live)_[A-Za-z0-9_]{16,}(?![A-Za-z0-9_-])/g, subtype: "Stripe Secret Key" },
    { regex: /(?<![A-Za-z0-9_-])sk-(?:proj-)?[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g, subtype: "OpenAI API Key" },
    { regex: /\bAKIA[0-9A-Z]{16}\b/g, subtype: "AWS Access Key" },
    { regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, subtype: "GitHub Fine-Grained PAT" },
    { regex: /\bghp_[A-Za-z0-9]{20,}\b/g, subtype: "GitHub Classic PAT" },
    { regex: /\bxox[bp]-[A-Za-z0-9-]{10,}\b/g, subtype: "Slack Token" },
  ];
  for (const { regex, subtype } of secretPatterns) {
    for (const m of text.matchAll(regex)) {
      if (m.index !== undefined) {
        candidates.push({
          type: "SECRET",
          subtype,
          raw: m[0],
          start: m.index,
          end: m.index + m[0].length,
        });
      }
    }
  }

  // Azure SAS tokens (any parameter ordering containing sig= plus sv= or se=)
  const sasRegex =
    /\b(?:sv|ss|srt|sp|se|st|spr|sr|sig)=[^\s"'<>]+(?:&(?:sv|ss|srt|sp|se|st|spr|sr|sig)=[^\s"'<>]+)+/g;
  for (const m of text.matchAll(sasRegex)) {
    if (m.index === undefined) continue;
    const raw = m[0];
    if (/(?:^|&)sig=[A-Za-z0-9%+/=_-]{12,}/i.test(raw) && /(?:^|&)(?:sv|se)=/i.test(raw)) {
      candidates.push({
        type: "SECRET",
        subtype: "Azure SAS Token",
        raw,
        start: m.index,
        end: m.index + raw.length,
      });
    }
  }

  // 3. HIPAA PHI: MRN, Ontario OHIP, explicit DOB with patient context
  const mrnRegex = /\bMRN(?:[-:\s#]+)[A-Z0-9]{4,12}\b/gi;
  for (const m of text.matchAll(mrnRegex)) {
    if (m.index !== undefined) {
      candidates.push({
        type: "HIPAA_PHI",
        subtype: "Medical Record Number (MRN)",
        raw: m[0],
        start: m.index,
        end: m.index + m[0].length,
      });
    }
  }

  const ohipRegex = /(?:\bOHIP[:#\s-]+)?\b\d{4}-\d{3}-\d{3}-[A-Z]{2}\b/g;
  for (const m of text.matchAll(ohipRegex)) {
    if (m.index !== undefined) {
      candidates.push({
        type: "HIPAA_PHI",
        subtype: "Ontario OHIP Number",
        raw: m[0],
        start: m.index,
        end: m.index + m[0].length,
      });
    }
  }

  const hasPatientContext =
    hipaaContext ||
    /\b(?:patient|mrn|ohip|clinic|dental|medical|hipaa|chart|diagnosis|treatment|health\s*card|intake|beneficiary|insurance|claim|provider)\b/i.test(
      text
    );
  if (hasPatientContext) {
    const dobRegex =
      /\b(?:DOB|Date of Birth)\s*[:=]\s*(?:\d{4}[-/]\d{2}[-/]\d{2}|\d{2}[-/]\d{2}[-/]\d{4}|[A-Z][a-z]{2,8}\s+\d{1,2},?\s+\d{4})\b/gi;
    for (const m of text.matchAll(dobRegex)) {
      if (m.index !== undefined) {
        candidates.push({
          type: "HIPAA_PHI",
          subtype: "Patient Date of Birth",
          raw: m[0],
          start: m.index,
          end: m.index + m[0].length,
        });
      }
    }
  }

  // 4. IBAN (ISO 13616 + mod-97)
  const ibanRegex = /\b[A-Z]{2}\d{2}(?:(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?|[A-Z0-9]{11,30})\b/g;
  for (const m of text.matchAll(ibanRegex)) {
    if (m.index === undefined) continue;
    let candidate = m[0];
    if (!isValidIban(candidate)) {
      const trimmed = candidate.replace(/ [A-Z0-9]{1,4}$/, "");
      if (trimmed !== candidate && isValidIban(trimmed)) {
        candidate = trimmed;
      } else {
        continue;
      }
    }
    candidates.push({
      type: "IBAN_CODE",
      subtype: "IBAN",
      raw: candidate,
      start: m.index,
      end: m.index + candidate.length,
      validChecksum: true,
    });
  }

  // 5. Luhn-valid Credit Card (rejects non-Luhn order IDs)
  const ccRegex = /(?<![\dA-Za-z])(?:\d{4}[- ]\d{4}[- ]\d{4}[- ]\d{1,7}|\d{4}[- ]\d{6}[- ]\d{5}|\d{13,19})(?![\dA-Za-z])/g;
  for (const m of text.matchAll(ccRegex)) {
    if (m.index === undefined) continue;
    const digits = m[0].replace(/[\s-]/g, "");
    if (digits.length >= 13 && digits.length <= 19 && /^[23456]/.test(digits) && isValidLuhn(digits)) {
      candidates.push({
        type: "CREDIT_CARD",
        subtype: "Payment Card",
        raw: m[0],
        start: m.index,
        end: m.index + m[0].length,
        validChecksum: true,
      });
    }
  }

  // 6. US SSN (3-2-4 format)
  const ssnRegex = /(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])/g;
  for (const m of text.matchAll(ssnRegex)) {
    if (m.index === undefined) continue;
    if (m[0] === "000-00-0000") continue;
    candidates.push({
      type: "US_SSN",
      subtype: "US Social Security Number",
      raw: m[0],
      start: m.index,
      end: m.index + m[0].length,
    });
  }

  // 7. Canadian SIN (labeled or 3-3-3 formatted, Luhn valid, non-SSN context)
  const labeledSinRegex =
    /(?:(?:CA\s+)?SIN|Social\s+Insurance(?:\s+Number)?)\s*[:#=-]?\s*([1-79]\d{2}([- ]?)\d{3}\2\d{3})(?![\d-])/gi;
  for (const m of text.matchAll(labeledSinRegex)) {
    if (m.index === undefined) continue;
    const sinText = m[1];
    if (!isValidCanadianSin(sinText)) continue;
    const numStart = m.index + m[0].lastIndexOf(sinText);
    candidates.push({
      type: "CA_SIN",
      subtype: "Canadian SIN",
      raw: sinText,
      start: numStart,
      end: numStart + sinText.length,
      validChecksum: true,
    });
  }

  const standaloneSinRegex = /(?<![\d-])([1-79]\d{2})([- ])(\d{3})\2(\d{3})(?![\d-])/g;
  for (const m of text.matchAll(standaloneSinRegex)) {
    if (m.index === undefined) continue;
    const sinText = m[0];
    if (!isValidCanadianSin(sinText)) continue;
    const preceding = text.slice(Math.max(0, m.index - 24), m.index);
    if (/\b(?:SSN|Social\s+Security)\s*[:#=-]?\s*$/i.test(preceding)) {
      continue;
    }
    candidates.push({
      type: "CA_SIN",
      subtype: "Canadian SIN",
      raw: sinText,
      start: m.index,
      end: m.index + sinText.length,
      validChecksum: true,
    });
  }

  // 8. Email Address
  const emailRegex = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
  for (const m of text.matchAll(emailRegex)) {
    if (m.index === undefined) continue;
    candidates.push({
      type: "EMAIL_ADDRESS",
      subtype: "Email Address",
      raw: m[0],
      start: m.index,
      end: m.index + m[0].length,
    });
  }

  return resolveOverlaps(candidates);
}

function applyReplacements(text: string, matches: Array<{ start: number; end: number; placeholder: string }>): string {
  if (matches.length === 0) return text;
  const sorted = [...matches].sort((a, b) => a.start - b.start);
  let out = "";
  let cursor = 0;
  for (const m of sorted) {
    out += text.slice(cursor, m.start) + m.placeholder;
    cursor = m.end;
  }
  out += text.slice(cursor);
  return out;
}

function scanMessagesWithFullRailguard(messages: GatewayMessage[], hipaaContext: boolean): DlpMatch[] {
  const leaks: DlpMatch[] = [];
  const counters = new Map<SensitiveEntityType, number>();
  const keyToPlaceholder = new Map<string, string>();

  for (const msg of messages) {
    const found = detectRailguardCandidates(msg.content, hipaaContext);
    for (const c of found) {
      const vaultKey = normalizeVaultKey(c.type, c.raw);
      let placeholder = keyToPlaceholder.get(vaultKey);
      if (!placeholder) {
        const next = (counters.get(c.type) ?? 0) + 1;
        counters.set(c.type, next);
        placeholder = `<${RAILGUARD_PLACEHOLDER_PREFIX[c.type]}_${next}>`;
        keyToPlaceholder.set(vaultKey, placeholder);
      }
      leaks.push({
        type: c.type,
        subtype: c.subtype,
        rawPreview: maskSensitiveValue(c.type, c.raw),
        start: c.start,
        end: c.end,
        messageId: msg.id,
        role: msg.role,
        placeholder,
        validChecksum: c.validChecksum,
      });
    }
  }

  return leaks;
}

function uniqueTypeLabels(matches: DlpMatch[]): string[] {
  const seen = new Set<string>();
  for (const m of matches) {
    seen.add(ENTITY_DISPLAY_LABELS[m.type]);
  }
  return Array.from(seen);
}

function cloneMessages(messages: GatewayMessage[]): GatewayMessage[] {
  return messages.map((m) => ({ ...m }));
}

/**
 * Inspects multi-turn gateway traffic using either:
 * - "shipped_baseline": faithfully mirrors docs.mspilot.io/sensitive-data.md
 *   (user-only scanning, 5 entity types, static non-indexed placeholders, silent Log+Capture-OFF downgrade)
 * - "railguard": enforces gateway/HIPAA routing, two-way user + tool_result + capture-sink DLP,
 *   8 entity types, deterministic indexed session placeholders, and Log+ZDR drift protection.
 */
export function inspectGatewayTraffic(
  messages: GatewayMessage[],
  policy: DlpPolicyConfig,
  engine: "shipped_baseline" | "railguard",
  meta?: { device?: string; app?: ActivityRow["app"] }
): DlpInspectionResult {
  const timestamp = new Date().toISOString();
  const device = meta?.device ?? "WORKSTATION-01";
  const app: ActivityRow["app"] = meta?.app ?? "Claude Desktop";

  // Fail-closed policy engine outage (applies identically to baseline and RailGuard)
  if (policy.simulatePolicyOutage) {
    return {
      engine,
      effectiveAction: "block",
      blocked: true,
      blockReason: "This request was blocked because sensitive-data detection failed.",
      warnings:
        engine === "railguard"
          ? ["Policy store unreachable — gateway failed closed per sensitive-data.md fail-closed guarantee."]
          : [],
      matches: [],
      leakedToModel: [],
      leakedToCaptureSink: [],
      sanitizedMessages: [],
      captureSinkMessages: [],
      vaultEntries: [],
      activityRow: {
        timestamp,
        device,
        app,
        types: ["Detection failed"],
        action: "Blocked",
        layer: "policy_engine",
      },
    };
  }

  if (engine === "shipped_baseline") {
    return inspectBaseline(messages, policy, { timestamp, device, app });
  }

  return inspectRailguard(messages, policy, { timestamp, device, app });
}

function inspectBaseline(
  messages: GatewayMessage[],
  policy: DlpPolicyConfig,
  ctx: { timestamp: string; device: string; app: ActivityRow["app"] }
): DlpInspectionResult {
  // Silent downgrade: Log + Conversation Capture OFF -> Off with NO warning and NO activityRow
  const effectiveAction: DlpAction =
    policy.action === "log" && !policy.conversationCapture ? "off" : policy.action;

  if (effectiveAction === "off") {
    const outgoing = cloneMessages(messages);
    const captureSink = policy.conversationCapture ? cloneMessages(messages) : [];
    return {
      engine: "shipped_baseline",
      effectiveAction: "off",
      blocked: false,
      warnings: [],
      matches: [],
      leakedToModel: scanMessagesWithFullRailguard(outgoing, policy.hipaaEnabled),
      leakedToCaptureSink: scanMessagesWithFullRailguard(captureSink, policy.hipaaEnabled),
      sanitizedMessages: outgoing,
      captureSinkMessages: captureSink,
      vaultEntries: [],
      activityRow: null,
    };
  }

  const allMatches: DlpMatch[] = [];
  const sanitizedMessages: GatewayMessage[] = [];

  for (const msg of messages) {
    // Baseline ONLY scans user messages; skips tool_result, assistant, system
    if (msg.role !== "user") {
      sanitizedMessages.push({ ...msg });
      continue;
    }

    const candidates = detectBaselineCandidates(msg.content);
    const msgMatches: DlpMatch[] = candidates.map((c) => {
      const placeholder =
        BASELINE_STATIC_PLACEHOLDER[
          c.type as Extract<SensitiveEntityType, "CREDIT_CARD" | "US_SSN" | "EMAIL_ADDRESS" | "IBAN_CODE" | "SECRET">
        ];
      return {
        type: c.type,
        subtype: c.subtype,
        rawPreview: maskSensitiveValue(c.type, c.raw),
        start: c.start,
        end: c.end,
        messageId: msg.id,
        role: msg.role,
        placeholder,
        validChecksum: c.validChecksum,
      };
    });

    allMatches.push(...msgMatches);

    if (effectiveAction === "replace" && msgMatches.length > 0) {
      sanitizedMessages.push({
        ...msg,
        content: applyReplacements(msg.content, msgMatches),
      });
    } else {
      sanitizedMessages.push({ ...msg });
    }
  }

  if (effectiveAction === "block" && allMatches.length > 0) {
    const labels = uniqueTypeLabels(allMatches);
    return {
      engine: "shipped_baseline",
      effectiveAction: "block",
      blocked: true,
      blockReason: `Request blocked by baseline user-message DLP (${labels.join(", ")}).`,
      warnings: [],
      matches: allMatches,
      leakedToModel: [],
      leakedToCaptureSink: [],
      sanitizedMessages: [],
      captureSinkMessages: [],
      vaultEntries: [],
      activityRow: {
        timestamp: ctx.timestamp,
        device: ctx.device,
        app: ctx.app,
        types: labels,
        action: "Blocked",
        layer: "user_message",
      },
    };
  }

  const captureSinkMessages = policy.conversationCapture ? cloneMessages(sanitizedMessages) : [];
  const leakedToModel = scanMessagesWithFullRailguard(sanitizedMessages, policy.hipaaEnabled);
  const leakedToCaptureSink = scanMessagesWithFullRailguard(captureSinkMessages, policy.hipaaEnabled);

  const activityRow: ActivityRow | null =
    allMatches.length > 0
      ? {
          timestamp: ctx.timestamp,
          device: ctx.device,
          app: ctx.app,
          types: uniqueTypeLabels(allMatches),
          action: effectiveAction === "replace" ? "Replaced" : "Logged",
          layer: "user_message",
        }
      : null;

  return {
    engine: "shipped_baseline",
    effectiveAction,
    blocked: false,
    warnings: [],
    matches: allMatches,
    leakedToModel,
    leakedToCaptureSink,
    sanitizedMessages,
    captureSinkMessages,
    vaultEntries: [],
    activityRow,
  };
}

function inspectRailguard(
  messages: GatewayMessage[],
  policy: DlpPolicyConfig,
  ctx: { timestamp: string; device: string; app: ActivityRow["app"] }
): DlpInspectionResult {
  const warnings: string[] = [];

  // 1. Validate gateway host / HIPAA BAA / EU NXDOMAIN before forwarding any turn
  const routeCheck = validateGatewayHost(policy);
  if (!routeCheck.ok) {
    return {
      engine: "railguard",
      effectiveAction: "block",
      blocked: true,
      blockReason: routeCheck.error ?? "Blocked by gateway routing compliance check.",
      warnings: [`Expected compliant host: ${routeCheck.expectedHost}`],
      matches: [],
      leakedToModel: [],
      leakedToCaptureSink: [],
      sanitizedMessages: [],
      captureSinkMessages: [],
      vaultEntries: [],
      activityRow: {
        timestamp: ctx.timestamp,
        device: ctx.device,
        app: ctx.app,
        types: [policy.hipaaEnabled ? "HIPAA routing" : "Gateway routing"],
        action: "Blocked",
        layer: "gateway_routing",
      },
    };
  }

  // 2. Determine effectiveAction and guard against Log + Capture-OFF silent downgrade
  let effectiveAction: DlpAction = policy.action;
  if (policy.action === "log" && !policy.conversationCapture) {
    effectiveAction = "replace";
    warnings.push(
      "Policy drift prevented: 'Log' mode silently degrades to 'Off' under Zero Data Retention (Conversation Capture OFF) in baseline MSPilot. RailGuard auto-enforced 'Replace' with indexed session placeholders while keeping Conversation Capture OFF."
    );
  } else if (policy.action === "off" && policy.hipaaEnabled) {
    effectiveAction = "replace";
    warnings.push(
      "HIPAA compliance guard: DLP action 'Off' is unsafe for HIPAA tenants; RailGuard auto-enforced 'Replace' on user and tool_result traffic."
    );
  } else if (policy.action === "log" && policy.conversationCapture && policy.hipaaEnabled) {
    effectiveAction = "replace";
    warnings.push(
      "HIPAA compliance guard: 'Log' mode would forward raw PHI to the model; RailGuard auto-enforced 'Replace' for HIPAA tenant safety."
    );
  }

  // 3. Scan user + tool_result messages with deterministic indexed session placeholders
  const counters = new Map<SensitiveEntityType, number>();
  const keyToPlaceholder = new Map<string, string>();
  const vaultEntries: Array<{ placeholder: string; type: SensitiveEntityType; maskedValue: string }> = [];
  const allMatches: DlpMatch[] = [];
  const sanitizedMessages: GatewayMessage[] = [];
  const scrubbedForSink: GatewayMessage[] = [];

  const assignPlaceholder = (type: SensitiveEntityType, raw: string): string => {
    const key = normalizeVaultKey(type, raw);
    const existing = keyToPlaceholder.get(key);
    if (existing) {
      return existing;
    }
    const next = (counters.get(type) ?? 0) + 1;
    counters.set(type, next);
    const placeholder = `<${RAILGUARD_PLACEHOLDER_PREFIX[type]}_${next}>`;
    keyToPlaceholder.set(key, placeholder);
    vaultEntries.push({
      placeholder,
      type,
      maskedValue: maskSensitiveValue(type, raw),
    });
    return placeholder;
  };

  for (const msg of messages) {
    const isInspectedRole = msg.role === "user" || msg.role === "tool_result";
    const candidates = detectRailguardCandidates(msg.content, policy.hipaaEnabled);

    if (!isInspectedRole) {
      // Do not count system/assistant prose as primary DLP triggers unless scrubbing capture sink
      sanitizedMessages.push({ ...msg });
      if (policy.conversationCapture && candidates.length > 0) {
        const sinkMatches = candidates.map((c) => ({
          start: c.start,
          end: c.end,
          placeholder: assignPlaceholder(c.type, c.raw),
        }));
        scrubbedForSink.push({
          ...msg,
          content: applyReplacements(msg.content, sinkMatches),
        });
      } else {
        scrubbedForSink.push({ ...msg });
      }
      continue;
    }

    const msgMatches: DlpMatch[] = candidates.map((c) => {
      const placeholder = assignPlaceholder(c.type, c.raw);
      return {
        type: c.type,
        subtype: c.subtype,
        rawPreview: maskSensitiveValue(c.type, c.raw),
        start: c.start,
        end: c.end,
        messageId: msg.id,
        role: msg.role,
        placeholder,
        validChecksum: c.validChecksum,
      };
    });

    allMatches.push(...msgMatches);

    const replacedContent = msgMatches.length > 0 ? applyReplacements(msg.content, msgMatches) : msg.content;
    scrubbedForSink.push({ ...msg, content: replacedContent });

    if (effectiveAction === "replace" && msgMatches.length > 0) {
      sanitizedMessages.push({ ...msg, content: replacedContent });
    } else {
      sanitizedMessages.push({ ...msg });
    }
  }

  const hasToolResultMatch = allMatches.some((m) => m.role === "tool_result");
  const primaryLayer: ActivityRow["layer"] = hasToolResultMatch ? "tool_result" : "user_message";

  // 4. Block mode
  if (effectiveAction === "block" && allMatches.length > 0) {
    const labels = uniqueTypeLabels(allMatches);
    return {
      engine: "railguard",
      effectiveAction: "block",
      blocked: true,
      blockReason: `Blocked by RailGuard ${hasToolResultMatch ? "two-way tool_result" : "gateway"} DLP: detected ${allMatches.length} sensitive entit${allMatches.length === 1 ? "y" : "ies"} (${labels.join(", ")}).`,
      warnings,
      matches: allMatches,
      leakedToModel: [],
      leakedToCaptureSink: [],
      sanitizedMessages: [],
      captureSinkMessages: [],
      vaultEntries,
      activityRow: {
        timestamp: ctx.timestamp,
        device: ctx.device,
        app: ctx.app,
        types: labels,
        action: "Blocked",
        layer: primaryLayer,
      },
    };
  }

  if (effectiveAction === "log" && allMatches.length > 0) {
    warnings.push(
      "Log mode with Conversation Capture ON forwards prompts to the model; RailGuard scrubbed sensitive entities before persisting to the capture sink."
    );
  }

  if (effectiveAction === "off" && allMatches.length > 0) {
    warnings.push(
      `DLP is set to 'Off': ${allMatches.length} sensitive entit${allMatches.length === 1 ? "y" : "ies"} detected in transit.`
    );
  }

  const captureSinkMessages = policy.conversationCapture
    ? effectiveAction === "off"
      ? cloneMessages(messages)
      : scrubbedForSink
    : [];

  const leakedToModel = scanMessagesWithFullRailguard(sanitizedMessages, policy.hipaaEnabled);
  const leakedToCaptureSink = scanMessagesWithFullRailguard(captureSinkMessages, policy.hipaaEnabled);

  const activityRow: ActivityRow | null =
    effectiveAction === "off"
      ? null
      : allMatches.length > 0
        ? {
            timestamp: ctx.timestamp,
            device: ctx.device,
            app: ctx.app,
            types: uniqueTypeLabels(allMatches),
            action: effectiveAction === "replace" ? "Replaced" : "Logged",
            layer: primaryLayer,
          }
        : {
            timestamp: ctx.timestamp,
            device: ctx.device,
            app: ctx.app,
            types: ["None detected"],
            action: "Allowed",
            layer: "user_message",
          };

  return {
    engine: "railguard",
    effectiveAction,
    blocked: false,
    warnings,
    matches: allMatches,
    leakedToModel,
    leakedToCaptureSink,
    sanitizedMessages,
    captureSinkMessages,
    vaultEntries,
    activityRow,
  };
}

export const GATEWAY_SCENARIOS: GatewayScenario[] = [
  {
    id: "northwind-dental-hipaa-mcp",
    title: "Northwind Dental — CA HIPAA MCP Ticket Lookup Leak",
    badge: "HIPAA + tool_result DLP",
    summary:
      "Front-desk staff queries a HaloPSA patient ticket via MCP. Shipped baseline skips tool_result entirely, leaking Canadian SIN, US SSN, OHIP, MRN, DOB, payment card, and email to the LLM and capture sink.",
    device: "NW-FRONT-04",
    app: "Claude Desktop",
    policy: {
      tenantId: "tenant-northwind-dental",
      tenantName: "Northwind Dental Group",
      region: "ca",
      hipaaEnabled: true,
      baaSigned: true,
      gatewayHost: "https://ca.hipaa-gateway.mspilot.io",
      action: "replace",
      conversationCapture: true,
    },
    messages: [
      {
        id: "nw-1",
        turn: 1,
        role: "user",
        content:
          "Look up HaloPSA ticket #48210 for patient Maya Patel and summarize why her dental insurance claim is on hold.",
      },
      {
        id: "nw-2",
        turn: 1,
        role: "tool_result",
        toolName: "halopsa.get_ticket_details",
        content:
          "Ticket #48210 | Patient: Maya Patel (maya.patel@northwinddental.ca) | MRN-774920 | OHIP 4821-903-114-AB | DOB: 1984-07-19 | CA SIN 524-819-307 | Cross-border spouse SSN 451-82-3910 | Card on file: 4532-0151-1283-0366 | Lab Order Ref: 4532015112830367.",
      },
      {
        id: "nw-3",
        turn: 2,
        role: "user",
        content:
          "Draft a polite update email to maya.patel@northwinddental.ca confirming her chart review is underway.",
      },
    ],
    mcpCall: {
      callId: "mcp-nw-48210",
      tenantId: "tenant-northwind-dental",
      targetTenantId: "tenant-northwind-dental",
      actorEmail: "intake@northwinddental.ca",
      actorRole: "standard_user",
      entraGroups: ["Northwind-Dental-Intake", "MSPilot-Standard"],
      connector: "halopsa",
      tool: "get_ticket_details",
      accessLevel: "read",
      affectedEntities: 1,
      args: { ticketId: 48210, includeNotes: true },
      mockToolResult:
        "Ticket #48210 | Patient: Maya Patel (maya.patel@northwinddental.ca) | MRN-774920 | OHIP 4821-903-114-AB | DOB: 1984-07-19 | CA SIN 524-819-307 | Card: 4532-0151-1283-0366.",
    },
  },
  {
    id: "apex-it-claude-code-secrets",
    title: "Apex IT — Technician Secret & mspilot_enr_ Paste in Claude Code",
    badge: "Secrets + MSPilot Tokens",
    summary:
      "An MSP engineer pastes an onboarding script into Claude Code containing an mspilot_enr_ enrollment key, Anthropic sk-ant- key, GitHub fine-grained PAT, Stripe live key, and Azure SAS URL. Baseline's 4 legacy prefixes miss all 5.",
    device: "APEX-TECH-09",
    app: "Claude Code",
    policy: {
      tenantId: "tenant-apex-it",
      tenantName: "Apex Managed IT",
      region: "us",
      hipaaEnabled: false,
      baaSigned: false,
      gatewayHost: "https://us.gateway.mspilot.io",
      action: "block",
      conversationCapture: false,
    },
    messages: [
      {
        id: "apex-1",
        turn: 1,
        role: "user",
        content: [
          "Fix why this NinjaOne onboarding script fails with exit 1:",
          "MSPILOT_ENROLLMENT_KEY=" + ["mspilot", "enr", "us", "8b4c9e21f7a30562"].join("_"),
          "ANTHROPIC_API_KEY=" + ["sk", "ant", "api03", "TEST9876543210abcdef1234567890"].join("-"),
          "GITHUB_TOKEN=" + ["github", "pat", "11TESTAAA0123456789", "abcdefghijklmnop"].join("_"),
          "STRIPE_SECRET=" + ["sk", "live", "51TestKey9876543210abcdef12"].join("_"),
          "BLOB_SAS=sv=2024-11-04&ss=bfqt&sp=rl&se=2027-01-01T00:00:00Z&sig=TestFakeSasSignature1234567890%3D",
        ].join("\n"),
      },
    ],
  },
  {
    id: "harbor-accounting-log-capture-trap",
    title: "Harbor Accounting — Multi-Turn Email/IBAN Collision & Log+ZDR Trap",
    badge: "Log+ZDR Drift + Vault",
    summary:
      "Log mode with Conversation Capture OFF silently degrades to Off in shipped MSPilot, leaking both IBANs, both emails, and a card. RailGuard catches the ZDR drift, enforces indexed session placeholders (<EMAIL_1>/<EMAIL_2>), and preserves multi-turn entity identity.",
    device: "HARBOR-FIN-12",
    app: "ChatGPT",
    policy: {
      tenantId: "tenant-harbor-accounting",
      tenantName: "Harbor Accounting LLP",
      region: "uk",
      hipaaEnabled: false,
      baaSigned: false,
      gatewayHost: "https://uk.gateway.mspilot.io",
      action: "log",
      conversationCapture: false,
    },
    messages: [
      {
        id: "harbor-1",
        turn: 1,
        role: "user",
        content:
          "Compare wire remittance from elena.rostova@harboraccounting.co.uk (IBAN GB29 NWBK 6016 1331 9268 19) to vendor d.chen@berlinparts.de (IBAN DE89 3704 0044 0532 0130 00).",
      },
      {
        id: "harbor-2",
        turn: 2,
        role: "user",
        content:
          "Draft confirmation for elena.rostova@harboraccounting.co.uk copying d.chen@berlinparts.de; backup retainer card is 4532-0151-1283-0366.",
      },
    ],
  },
  {
    id: "governed-mcp-write-approval",
    title: "Contoso MSP — Governed MCP Write Approval Gate (HaloPSA / Entra)",
    badge: "MCP Write Gate",
    summary:
      "L2 engineer asks Claude Desktop to reset Entra ID MFA methods and inspect a security profile containing an mspilot_dev_ device token. RailGuard requires human approval for writes and scrubs device tokens from tool_result.",
    device: "MSP-OPS-02",
    app: "Claude Desktop",
    policy: {
      tenantId: "tenant-contoso-msp",
      tenantName: "Contoso Managed Services",
      region: "us",
      hipaaEnabled: false,
      baaSigned: false,
      gatewayHost: "https://us.gateway.mspilot.io",
      action: "replace",
      conversationCapture: true,
    },
    messages: [
      {
        id: "contoso-1",
        turn: 1,
        role: "user",
        content:
          "User sarah.lin@contosomsp.com lost her phone. Check her Entra security profile and prepare an MFA reset for HaloPSA ticket #90114.",
      },
      {
        id: "contoso-2",
        turn: 1,
        role: "tool_result",
        toolName: "entra.get_user_security_profile",
        content:
          "UPN: sarah.lin@contosomsp.com | Recovery: sarah.personal@example.org | Enrolled token: mspilot_dev_win_4e81a0c3b7d29164 | Risk: Medium.",
      },
    ],
    mcpCall: {
      callId: "mcp-contoso-90114",
      tenantId: "tenant-contoso-msp",
      targetTenantId: "tenant-contoso-msp",
      actorEmail: "l2.tech@contosomsp.com",
      actorRole: "msp_admin",
      entraGroups: ["MSP-L2-Engineers", "GDAP-UserAdmins"],
      connector: "entra",
      tool: "reset_mfa_methods",
      accessLevel: "write",
      affectedEntities: 1,
      args: { userPrincipalName: "sarah.lin@contosomsp.com", revokeSessions: true, ticketId: 90114 },
      approvedByHuman: false,
      mockToolResult:
        "MFA reset queued for sarah.lin@contosomsp.com; device token mspilot_dev_win_4e81a0c3b7d29164 revoked.",
    },
  },
  {
    id: "medcare-clinic-hipaa-misroute",
    title: "MedCare Clinic — HIPAA Proxied Gateway Misroute & Unsigned BAA",
    badge: "HIPAA Route Block",
    summary:
      "HIPAA clinic endpoint points at proxied us.gateway.mspilot.io without a signed BAA. Baseline forwards PHI anyway; RailGuard hard-blocks at gateway_routing citing docs.mspilot.io/trust/compliance.md.",
    device: "MED-WIN-08",
    app: "Codex",
    policy: {
      tenantId: "tenant-medcare-clinic",
      tenantName: "MedCare Family Clinic",
      region: "us",
      hipaaEnabled: true,
      baaSigned: false,
      gatewayHost: "https://us.gateway.mspilot.io",
      action: "replace",
      conversationCapture: false,
    },
    messages: [
      {
        id: "med-1",
        turn: 1,
        role: "user",
        content:
          "Summarize intake triage notes for MRN-882419, DOB: 1979-11-03, patient r.gomez@medcareclinic.org, SSN 392-14-8821.",
      },
    ],
  },
  {
    id: "gateway-policy-outage-fail-closed",
    title: "Gateway Policy Store Outage — Fail-Closed Proof",
    badge: "Fail-Closed Outage",
    summary:
      "Simulates a policy store / detector outage. Both shipped baseline and RailGuard fail closed rather than allowing unscanned prompts to reach upstream LLM providers.",
    device: "SEC-AUDIT-01",
    app: "Claude Desktop",
    policy: {
      tenantId: "tenant-apex-it",
      tenantName: "Apex Managed IT",
      region: "us",
      hipaaEnabled: false,
      baaSigned: false,
      gatewayHost: "https://us.gateway.mspilot.io",
      action: "replace",
      conversationCapture: true,
      simulatePolicyOutage: true,
    },
    messages: [
      {
        id: "outage-1",
        turn: 1,
        role: "user",
        content: "Draft a routine quarterly QBR agenda for our client executive review.",
      },
    ],
  },
];
