// Security headers (WP 1.7, ASVS-HDR-01 and HDR-02; CSP and Permissions-Policy added in WP 3.3).
//
// The same headers must reach two kinds of response:
// - API responses, sent by Express (the middleware below), and
// - the React page and its files, served by Vercel straight from frontend/dist, which never pass
//   through Express. Those get the headers from the "headers" block in vercel.json.
// One list here keeps the two in step: backend/headers.test.js fails if vercel.json drifts.

// Content-Security-Policy (WP 3.3): the browser only runs and loads what this list allows, so a
// script injected into a cup can't run even if escaping ever failed (XSS, threat T-4).
// - script-src 'self': only our own built JS files. No inline scripts, no eval.
// - style-src / font-src: our own CSS, plus Google Fonts while frontend/index.html still loads them
//   from Google. Once the fonts are self-hosted, drop the two Google domains.
// - img-src data: the favicon is an inline SVG (data: URL).
// - connect-src 'self': fetch() may only call our own /api.
// - object-src 'none', base-uri 'none': no plugins, and no <base> tag can redirect relative links.
// - frame-ancestors 'none': no other site can frame the page and trick a click (clickjacking).
// - form-action 'self': forms only submit to us.
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
].join('; ');

// Permissions-Policy (WP 3.3): switch off browser features the app never uses, so injected code
// can't ask for the camera, microphone or location either.
const PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()';

export const SECURITY_HEADERS = {
  // HSTS: browsers use HTTPS only, for 2 years, subdomains included (TLS in transit).
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
  // Stop browsers guessing a file's type, so an uploaded or injected file can't run as a script.
  'X-Content-Type-Options': 'nosniff',
  // Send no Referer at all: links from a cup never tell other sites which page a student read.
  // Stricter than the standard's strict-origin-when-cross-origin, and the stricter rule wins.
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': CSP,
  'Permissions-Policy': PERMISSIONS_POLICY,
};

// API answers can contain personal data, so browsers and proxies must not keep copies.
// Not used for the page: its build files are public and safe to cache.
export const API_ONLY_HEADERS = {
  'Cache-Control': 'no-store',
};

// Express middleware for API responses.
export function securityHeaders(req, res, next) {
  res.set({ ...SECURITY_HEADERS, ...API_ONLY_HEADERS });
  next();
}
