// Input validation middleware (WP 1.8). ASVS-VAL-01, ASVS-AC-04, ASVS-API-01.
//
// Usage on a route, with schemas from backend/schemas.js:
//
//   app.post('/api/cups', requirePerm('cups:create'), validate({ body: createCup }), (req, res) => {
//     const { content } = req.valid.body;   // only ever read the CHECKED copy
//   });
//
// - Each part you name (params, query, body) is checked against its schema. If any part fails, the
//   client gets 400 with only { error, requestId }, and nothing reaches the route.
// - The cleaned values (trimmed text, ids turned into numbers) go to req.valid. Routes read
//   req.valid, never req.body, so unchecked input can't slip through by accident.
// - Every refusal is logged as a validation anomaly (for the audit log in WP 2.6). We log WHERE it
//   failed and WHY (field path, error code, unknown field names), never the values sent, because a
//   value may be a password or the text of a cup (CLAUDE.md rule 6).

import { logSafe, publicMessage } from './log.js';

const PARTS = ['params', 'query', 'body'];

export function validate(schemas) {
  const unknown = Object.keys(schemas).filter((part) => !PARTS.includes(part));
  if (unknown.length > 0) {
    // A programming mistake (e.g. "bdoy"), caught when the app starts, not silently skipped.
    throw new Error(`validate(): unknown part(s) ${unknown.join(', ')}; use params, query or body`);
  }

  return function checkInput(req, res, next) {
    const valid = {};

    for (const part of PARTS) {
      const schema = schemas[part];
      if (!schema) continue;

      // Express leaves req.body undefined when no body was sent; treat that as an empty object
      // so "no body" is checked by the schema like anything else.
      const result = schema.safeParse(req[part] ?? {});
      if (!result.success) {
        logSafe(
          'validation.rejected',
          { requestId: req.id, method: req.method, route: req.path, part, issues: describe(result.error.issues) },
          'warn',
        );
        return res.status(400).json({ error: publicMessage(400), requestId: req.id });
      }
      valid[part] = result.data;
    }

    req.valid = valid;
    next();
  };
}

// Shape of a refusal for the log: field path and error code, plus the names of unknown fields
// (useful to spot mass-assignment attempts such as "status" or "role"). No input values.
// The error code goes under "problem", not "code": logSafe() redacts every field called "code",
// because elsewhere that name holds TOTP or recovery codes.
function describe(issues) {
  return issues.map((issue) => ({
    path: issue.path.join('.'),
    problem: issue.code,
    ...(issue.code === 'unrecognized_keys' ? { fields: issue.keys } : {}),
  }));
}

// Middleware: write requests that carry a body must send it as JSON, otherwise 415.
// Runs BEFORE express.json(), so a text/plain or form body is refused instead of being quietly
// ignored (express.json only reads JSON, which would leave req.body empty and confuse the route).
// Writes with no body at all (e.g. POST /api/cups/7/serve) are fine.
const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export function requireJson(req, res, next) {
  // We decide "is there a body?" ourselves: req.is() counts "Content-Length: 0" as a body, and
  // browsers send exactly that on a POST without one, which would wrongly get 415.
  const hasBody = req.headers['transfer-encoding'] !== undefined || Number(req.headers['content-length']) > 0;
  if (WRITE_METHODS.has(req.method) && hasBody && !req.is('application/json')) {
    logSafe(
      'request.rejected',
      { requestId: req.id, method: req.method, route: req.path, status: 415, type: 'not-json' },
      'warn',
    );
    return res.status(415).json({ error: publicMessage(415), requestId: req.id });
  }
  next();
}
