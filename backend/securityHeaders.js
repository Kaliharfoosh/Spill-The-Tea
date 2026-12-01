// Security headers (WP 1.7, ASVS-HDR-01 and HDR-02).
//
// The same headers must reach two kinds of response:
// - API responses, sent by Express (the middleware below), and
// - the React page and its files, served by Vercel straight from frontend/dist, which never pass
//   through Express. Those get the headers from the "headers" block in vercel.json.
// One list here keeps the two in step: backend/headers.test.js fails if vercel.json drifts.
// WP 3.3 adds Content-Security-Policy and Permissions-Policy to this list and to vercel.json.

export const SECURITY_HEADERS = {
  // HSTS: browsers use HTTPS only, for 2 years, subdomains included (TLS in transit).
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
  // Stop browsers guessing a file's type, so an uploaded or injected file can't run as a script.
  'X-Content-Type-Options': 'nosniff',
  // Send no Referer at all: links from a cup never tell other sites which page a student read.
  // Stricter than the standard's strict-origin-when-cross-origin, and the stricter rule wins.
  'Referrer-Policy': 'no-referrer',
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
