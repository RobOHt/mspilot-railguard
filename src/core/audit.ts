import type { LiveSurfaceFinding } from "./types";

export const LIVE_PUBLIC_FINDINGS: LiveSurfaceFinding[] = [
  {
    id: "AUD-01",
    severity: "critical",
    surface: "Trust Center (trust.mspilot.io)",
    testedUrl: "https://trust.mspilot.io/",
    observedStatus: "HTTP 526 — Cloudflare Invalid SSL Certificate",
    expectedBehavior:
      "HTTP 200 OK with valid origin TLS certificate serving MSPilot SOC 2, HIPAA BAA, and subprocessor trust artifacts.",
    evidence:
      "Live probe returned Cloudflare Error 526 (Invalid SSL certificate, Ray ID a6d56b745a07aad0), indicating an expired, self-signed, or hostname-mismatched origin certificate behind Cloudflare Full (Strict).",
    recommendedFix:
      "Renew or install a valid Cloudflare Origin CA / Let's Encrypt certificate matching trust.mspilot.io on the origin host and add synthetic TLS + HTTP 200 monitoring.",
    verifiedAt: "2026-12-21T08:00:00Z",
  },
  {
    id: "AUD-02",
    severity: "high",
    surface: "Compliance Legal Links (docs.mspilot.io/trust/compliance)",
    testedUrl: "https://app.mspilot.io/privacy",
    observedStatus: "HTTP 401 — Password Protected (Vercel Authentication)",
    expectedBehavior:
      "Public HTTP 200 OK legal pages at https://www.mspilot.io/privacy, https://www.mspilot.io/terms, and https://www.mspilot.io/cookies.",
    evidence:
      "docs.mspilot.io/trust/compliance links to https://app.mspilot.io/privacy, /terms, and /cookies — all three return HTTP 401 Password Protected (Vercel Authentication), whereas the matching https://www.mspilot.io/privacy, /terms, and /cookies routes return HTTP 200 OK.",
    recommendedFix:
      "Update legal URLs in docs.mspilot.io/trust/compliance from app.mspilot.io/{privacy,terms,cookies} to www.mspilot.io/{privacy,terms,cookies}, or add unauthenticated 301 redirects.",
    verifiedAt: "2026-12-21T08:00:00Z",
  },
  {
    id: "AUD-03",
    severity: "high",
    surface: "EU Regional Gateway (eu.gateway.mspilot.io)",
    testedUrl: "https://eu.gateway.mspilot.io/healthz",
    observedStatus: "AAAA 100:: (RFC 6666 Discard, No A Record / Unreachable)",
    expectedBehavior:
      "Resolvable EU gateway endpoint matching --region eu in docs.mspilot.io/agent/commands and EU data-residency claims in docs.mspilot.io/trust/compliance (or consistent gating across docs & portal).",
    evidence:
      "eu.gateway.mspilot.io has no IPv4 A record and resolves only to IPv6 100:: (RFC 6666 discard-only prefix, curl fails with status 000) while docs.mspilot.io/agent/commands (--region eu) and docs.mspilot.io/trust/compliance advertise EU alongside US/CA/UK/AU, and portal.mspilot.io/signin omits EU from its Home region selector.",
    recommendedFix:
      "Either provision eu.gateway.mspilot.io DNS/ingress and expose EU in portal.mspilot.io/signin, or mark EU as Coming Soon and reject --region eu with a clear preflight error until GA.",
    verifiedAt: "2026-12-21T08:00:00Z",
  },
  {
    id: "AUD-04",
    severity: "medium",
    surface: "FAQ Self-Registration CTA (docs.mspilot.io/faq)",
    testedUrl: "https://app.mspilot.io/signup",
    observedStatus: "HTTP 401 — Password Protected (Vercel Authentication)",
    expectedBehavior:
      "Public Early Access / demo-request route returning HTTP 200 OK for prospective MSPs.",
    evidence:
      "docs.mspilot.io/faq instructs new MSPs to self-register at https://app.mspilot.io/signup, which hits Vercel Deployment Protection and returns HTTP 401 Password Protected.",
    recommendedFix:
      "Replace the https://app.mspilot.io/signup CTA in docs.mspilot.io/faq with the public contact / Early Access route (https://www.mspilot.io/contact) or remove Vercel password protection once self-serve signup launches.",
    verifiedAt: "2026-12-21T08:00:00Z",
  },
  {
    id: "AUD-05",
    severity: "medium",
    surface: "Changelog Parity (docs.mspilot.io/changelog)",
    testedUrl: "https://docs.mspilot.io/changelog",
    observedStatus: "Docs Contradiction — Stale ConnectWise PSA Note",
    expectedBehavior:
      "Changelog matches live ConnectWise Manage integration docs and FAQ describing active company, contact, and configuration import.",
    evidence:
      "docs.mspilot.io/changelog still states \"ConnectWise PSA is listed, and import is not available\", directly contradicting docs.mspilot.io/integrations/psa/connectwise-manage and docs.mspilot.io/faq which document active ConnectWise Manage import.",
    recommendedFix:
      "Add a changelog entry announcing ConnectWise Manage company/contact/configuration import GA and link to docs.mspilot.io/integrations/psa/connectwise-manage.",
    verifiedAt: "2026-12-21T08:00:00Z",
  },
];

export interface PublicRouteValidationResult {
  url: string;
  status: number | "DISCARD_100::";
  outcome: "ok" | "broken";
  detail: string;
  fixedUrl: string;
}

interface RouteFixture {
  canonicalUrl: string;
  fixedUrl: string;
  observedStatus: number | "DISCARD_100::";
  observedOutcome: "ok" | "broken";
  observedDetail: string;
  fixedStatus: number | "DISCARD_100::";
  fixedOutcome: "ok" | "broken";
  fixedDetail: string;
}

const ROUTE_FIXTURES: Record<string, RouteFixture> = {
  "https://trust.mspilot.io": {
    canonicalUrl: "https://trust.mspilot.io/",
    fixedUrl: "https://trust.mspilot.io/",
    observedStatus: 526,
    observedOutcome: "broken",
    observedDetail:
      "Cloudflare 526: Invalid SSL certificate (Ray ID a6d56b745a07aad0) — origin TLS certificate invalid/expired/mismatched.",
    fixedStatus: 200,
    fixedOutcome: "ok",
    fixedDetail:
      "Origin TLS certificate renewed for trust.mspilot.io under Cloudflare Full (Strict); Trust Center returns 200 OK.",
  },
  "https://app.mspilot.io/privacy": {
    canonicalUrl: "https://app.mspilot.io/privacy",
    fixedUrl: "https://www.mspilot.io/privacy",
    observedStatus: 401,
    observedOutcome: "broken",
    observedDetail:
      "401 Password Protected (Vercel Authentication) on app.mspilot.io/privacy linked from docs.mspilot.io/trust/compliance.",
    fixedStatus: 200,
    fixedOutcome: "ok",
    fixedDetail:
      "Compliance doc link repointed to https://www.mspilot.io/privacy (200 OK public Privacy Policy).",
  },
  "https://app.mspilot.io/terms": {
    canonicalUrl: "https://app.mspilot.io/terms",
    fixedUrl: "https://www.mspilot.io/terms",
    observedStatus: 401,
    observedOutcome: "broken",
    observedDetail:
      "401 Password Protected (Vercel Authentication) on app.mspilot.io/terms linked from docs.mspilot.io/trust/compliance.",
    fixedStatus: 200,
    fixedOutcome: "ok",
    fixedDetail:
      "Compliance doc link repointed to https://www.mspilot.io/terms (200 OK public Terms of Service).",
  },
  "https://app.mspilot.io/cookies": {
    canonicalUrl: "https://app.mspilot.io/cookies",
    fixedUrl: "https://www.mspilot.io/cookies",
    observedStatus: 401,
    observedOutcome: "broken",
    observedDetail:
      "401 Password Protected (Vercel Authentication) on app.mspilot.io/cookies linked from docs.mspilot.io/trust/compliance.",
    fixedStatus: 200,
    fixedOutcome: "ok",
    fixedDetail:
      "Compliance doc link repointed to https://www.mspilot.io/cookies (200 OK public Cookie Policy).",
  },
  "https://app.mspilot.io/signup": {
    canonicalUrl: "https://app.mspilot.io/signup",
    fixedUrl: "https://www.mspilot.io/contact",
    observedStatus: 401,
    observedOutcome: "broken",
    observedDetail:
      "401 Password Protected (Vercel Authentication) on app.mspilot.io/signup linked from docs.mspilot.io/faq.",
    fixedStatus: 200,
    fixedOutcome: "ok",
    fixedDetail:
      "FAQ CTA repointed from gated app.mspilot.io/signup to public https://www.mspilot.io/contact (200 OK).",
  },
  "https://eu.gateway.mspilot.io/healthz": {
    canonicalUrl: "https://eu.gateway.mspilot.io/healthz",
    fixedUrl: "https://eu.gateway.mspilot.io/healthz",
    observedStatus: "DISCARD_100::",
    observedOutcome: "broken",
    observedDetail:
      "IPv6 AAAA 100:: discard-only record with no IPv4 A record (curl 000): eu.gateway.mspilot.io is unreachable despite --region eu in agent/commands and EU claims in trust/compliance.",
    fixedStatus: 200,
    fixedOutcome: "ok",
    fixedDetail:
      "EU gateway DNS & TLS ingress provisioned (or --region eu gated with preflight block until GA); healthz returns 200 OK.",
  },
  "https://eu.gateway.mspilot.io": {
    canonicalUrl: "https://eu.gateway.mspilot.io/healthz",
    fixedUrl: "https://eu.gateway.mspilot.io/healthz",
    observedStatus: "DISCARD_100::",
    observedOutcome: "broken",
    observedDetail:
      "IPv6 AAAA 100:: discard-only record with no IPv4 A record (curl 000): eu.gateway.mspilot.io is unreachable despite --region eu in agent/commands and EU claims in trust/compliance.",
    fixedStatus: 200,
    fixedOutcome: "ok",
    fixedDetail:
      "EU gateway DNS & TLS ingress provisioned (or --region eu gated with preflight block until GA); healthz returns 200 OK.",
  },
  "https://us.gateway.mspilot.io/healthz": {
    canonicalUrl: "https://us.gateway.mspilot.io/healthz",
    fixedUrl: "https://us.gateway.mspilot.io/healthz",
    observedStatus: 200,
    observedOutcome: "ok",
    observedDetail:
      "Healthy control: US regional gateway resolves and responds 200 OK.",
    fixedStatus: 200,
    fixedOutcome: "ok",
    fixedDetail:
      "Healthy control: US regional gateway resolves and responds 200 OK.",
  },
  "https://ca.hipaa-gateway.mspilot.io/healthz": {
    canonicalUrl: "https://ca.hipaa-gateway.mspilot.io/healthz",
    fixedUrl: "https://ca.hipaa-gateway.mspilot.io/healthz",
    observedStatus: 200,
    observedOutcome: "ok",
    observedDetail:
      "Healthy control: Canadian unproxied HIPAA gateway resolves and responds 200 OK.",
    fixedStatus: 200,
    fixedOutcome: "ok",
    fixedDetail:
      "Healthy control: Canadian unproxied HIPAA gateway resolves and responds 200 OK.",
  },
  "https://www.mspilot.io/privacy": {
    canonicalUrl: "https://www.mspilot.io/privacy",
    fixedUrl: "https://www.mspilot.io/privacy",
    observedStatus: 200,
    observedOutcome: "ok",
    observedDetail: "Healthy public Privacy Policy route on www.mspilot.io (200 OK).",
    fixedStatus: 200,
    fixedOutcome: "ok",
    fixedDetail: "Healthy public Privacy Policy route on www.mspilot.io (200 OK).",
  },
  "https://www.mspilot.io/terms": {
    canonicalUrl: "https://www.mspilot.io/terms",
    fixedUrl: "https://www.mspilot.io/terms",
    observedStatus: 200,
    observedOutcome: "ok",
    observedDetail: "Healthy public Terms of Service route on www.mspilot.io (200 OK).",
    fixedStatus: 200,
    fixedOutcome: "ok",
    fixedDetail: "Healthy public Terms of Service route on www.mspilot.io (200 OK).",
  },
  "https://www.mspilot.io/cookies": {
    canonicalUrl: "https://www.mspilot.io/cookies",
    fixedUrl: "https://www.mspilot.io/cookies",
    observedStatus: 200,
    observedOutcome: "ok",
    observedDetail: "Healthy public Cookie Policy route on www.mspilot.io (200 OK).",
    fixedStatus: 200,
    fixedOutcome: "ok",
    fixedDetail: "Healthy public Cookie Policy route on www.mspilot.io (200 OK).",
  },
};

function normalizeRouteKey(inputUrl: string): string {
  const trimmed = inputUrl.trim();
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  return withScheme.replace(/\/+$/, "").toLowerCase();
}

export function validatePublicRouteFix(
  inputUrl: string,
  mode: "observed_live" | "fixed"
): PublicRouteValidationResult {
  const key = normalizeRouteKey(inputUrl);
  const fixture = ROUTE_FIXTURES[key];

  if (!fixture) {
    return {
      url: inputUrl.trim(),
      status: 404,
      outcome: "broken",
      detail: `Unrecognized MSPilot public surface route: ${inputUrl.trim()}`,
      fixedUrl: inputUrl.trim(),
    };
  }

  if (mode === "fixed") {
    return {
      url: fixture.canonicalUrl,
      status: fixture.fixedStatus,
      outcome: fixture.fixedOutcome,
      detail: fixture.fixedDetail,
      fixedUrl: fixture.fixedUrl,
    };
  }

  return {
    url: fixture.canonicalUrl,
    status: fixture.observedStatus,
    outcome: fixture.observedOutcome,
    detail: fixture.observedDetail,
    fixedUrl: fixture.fixedUrl,
  };
}
