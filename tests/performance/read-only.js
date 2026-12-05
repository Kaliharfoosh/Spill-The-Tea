import http from 'k6/http';
import { check, sleep } from 'k6';
import { test } from 'k6/execution';

const origin = __ENV.BASE_URL;
const local = /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/.test(origin);
const preview = /^https:\/\/spill-the-[a-z0-9]+-kaliharfooshs-projects\.vercel\.app$/.test(origin);
if (!local && !(preview && __ENV.APPROVED_PREVIEW_ORIGIN === origin)) {
  throw new Error('Use the isolated local runner or explicitly confirm the approved deployment origin.');
}

const vus = Number(__ENV.PERF_VUS || 5);
if (![5, 10, 25, 50].includes(vus)) throw new Error('Choose 5, 10, 25, or 50 VUs.');

const homepage = { path: '/', name: 'homepage', type: 'text/html' };
const feed = { path: '/api/posts', name: 'feed', type: 'application/json', uncached: true };
const health = { path: '/api/health', name: 'health', type: 'application/json', uncached: true };
const budget = { homepage: 500, feed: 800 };

export const options = {
  vus,
  duration: vus === 5 ? '10s' : '20s',
  maxRedirects: 0,
  summaryTrendStats: ['avg', 'med', 'p(95)', 'max'],
  thresholds: Object.fromEntries([homepage, feed].flatMap(({ name }) => [
    [`http_req_duration{name:${name}}`, [{ threshold: `p(95)<${budget[name]}`, abortOnFail: true, delayAbortEval: '5s' }]],
    [`http_req_failed{name:${name}}`, [{ threshold: 'rate<0.01', abortOnFail: true, delayAbortEval: '5s' }]],
    [`checks{name:${name}}`, ['rate==1']],
    [`http_reqs{name:${name}}`, ['count>0']],
  ])),
};

function json(response) {
  try {
    return response.json();
  } catch {
    return null;
  }
}

function get(endpoint, validBody, name = endpoint.name) {
  http.cookieJar().clear(origin);
  const response = http.get(origin + endpoint.path, {
    tags: { name },
    timeout: '5s',
    redirects: 0,
  });
  if ([429, 503, 504].includes(response.status)) {
    test.abort(`${endpoint.name} returned HTTP ${response.status}`);
  }
  const ok = check(response, {
    'HTTP 200': (r) => r.status === 200,
    'expected content type': (r) => (r.headers['Content-Type'] || '').startsWith(endpoint.type),
    'expected response body': (r) => r.status === 200 && validBody(r),
    'expected cache policy': (r) => !endpoint.uncached || /\bno-store\b/i.test(r.headers['Cache-Control'] || ''),
  }, { name });
  if (!ok) test.abort(`${endpoint.name} failed response checks (HTTP ${response.status})`);
  return response;
}

function getHome(name) {
  return get(homepage, (r) => typeof r.body === 'string' && r.body.includes('<div id="root"></div>'), name);
}

function getFeed(name) {
  return get(feed, (r) => {
    const posts = json(r);
    return Array.isArray(posts) && posts.length > 0 && posts.length <= 50
      && posts.every((post) => Number.isInteger(post.id) && typeof post.content === 'string');
  }, name);
}

export function setup() {
  get(health, (r) => {
    const body = json(r);
    return body?.ok === true && body.database === (local ? 'test' : 'neon');
  });
  const home = getHome('preflight_homepage');
  const posts = getFeed('preflight_feed');
  for (const [name, r] of [['homepage', home], ['feed', posts]]) {
    console.log(`${name}: cache-control=${r.headers['Cache-Control'] || 'absent'}; x-vercel-cache=${r.headers['X-Vercel-Cache'] || 'absent'}${name === 'feed' ? `; posts=${json(r).length}` : ''}`);
  }
}

export default function () {
  getHome();
  getFeed();
  sleep(1);
}
