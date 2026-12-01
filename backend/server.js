// Local development server. On Vercel, api/index.js is used instead.
import app from './app.js';

// API_PORT, not PORT: tools (IDE runners, preview servers) often set PORT to the web port (5173),
// which would make the API miss the address Vite proxies /api to (see frontend/vite.config.js).
const port = process.env.API_PORT || 3001;
const server = app.listen(port, () => console.log(`API ready on http://localhost:${port}`));

// Timeouts (WP 1.7): drop clients that send a request too slowly, so a few slow connections can't
// tie up the server. Matches Vercel, which stops the function after 10 s (vercel.json maxDuration).
server.headersTimeout = 5_000; // time allowed to receive the request headers
server.requestTimeout = 10_000; // time allowed to receive the whole request
