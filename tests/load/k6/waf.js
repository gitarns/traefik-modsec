// Traffic mix through Traefik, with or without the WAF middleware.
//
//   HOST=app.localhost   (WAF)  or  HOST=nowaf.localhost  (baseline)
//   RATE=requests/s, DURATION=e.g. 30s
//
// Mix, roughly an LLM application's API: 55 % small GETs, 30 % chat
// completions (0.3 KiB JSON), 10 % long prompts (10 KiB JSON), 5 % attacks.
import http from 'k6/http';
import { check } from 'k6';
import { Trend } from 'k6/metrics';

const BASE = __ENV.BASE || 'http://traefik';
const HOST = __ENV.HOST || 'app.localhost';
const RATE = Number(__ENV.RATE || 500);
const DURATION = __ENV.DURATION || '30s';

const byKind = {
  get: new Trend('latency_get', true),
  chat: new Trend('latency_chat', true),
  long: new Trend('latency_long_prompt', true),
  attack: new Trend('latency_attack', true),
};

export const options = {
  discardResponseBodies: true,
  summaryTrendStats: ['avg', 'p(50)', 'p(95)', 'p(99)', 'max'],
  scenarios: {
    mix: {
      executor: 'constant-arrival-rate',
      rate: RATE,
      timeUnit: '1s',
      duration: DURATION,
      preAllocatedVUs: 50,
      maxVUs: 400,
    },
  },
  thresholds: {
    // Unexpected statuses (anything but 200, or 403 for attacks through the WAF).
    checks: ['rate>0.999'],
  },
};

const headers = { Host: HOST, 'User-Agent': 'Mozilla/5.0 (k6)', Accept: 'application/json' };
const json = Object.assign({ 'Content-Type': 'application/json' }, headers);
const chat = JSON.stringify({
  model: 'alfred-4',
  messages: [{ role: 'user', content: 'Summarise the attached meeting notes in five bullet points and list the action items with owners.' }],
});
const longPrompt = JSON.stringify({
  model: 'alfred-4',
  messages: [{ role: 'user', content: 'Please review the following text. ' + 'The quarterly report shows steady growth in all regions. '.repeat(175) }],
});

export default function () {
  const r = Math.random();
  let res, kind;
  if (r < 0.55) {
    kind = 'get';
    res = http.get(`${BASE}/api/v2/conversations?limit=20&offset=${__ITER % 100}`, { headers });
  } else if (r < 0.85) {
    kind = 'chat';
    res = http.post(`${BASE}/v1/chat/completions`, chat, { headers: json });
  } else if (r < 0.95) {
    kind = 'long';
    res = http.post(`${BASE}/v1/chat/completions`, longPrompt, { headers: json });
  } else {
    kind = 'attack';
    res = http.get(`${BASE}/items?id=1%27%20UNION%20SELECT%20password%20FROM%20users--`, { headers });
  }
  byKind[kind].add(res.timings.duration);
  const waf = HOST !== 'nowaf.localhost';
  check(res, { 'expected status': (x) => x.status === (kind === 'attack' && waf ? 403 : 200) });
}

export function handleSummary(data) {
  const m = data.metrics;
  const fmt = (t) => (t ? `p50 ${t.values['p(50)'].toFixed(2)}  p95 ${t.values['p(95)'].toFixed(2)}  p99 ${t.values['p(99)'].toFixed(2)} ms` : 'n/a');
  const lines = [
    `${HOST}: ${m.http_reqs.values.rate.toFixed(0)} req/s, checks ${(100 * m.checks.values.rate).toFixed(2)} %, dropped ${m.dropped_iterations ? m.dropped_iterations.values.count : 0}`,
    `  all          ${fmt(m.http_req_duration)}`,
    `  get          ${fmt(m.latency_get)}`,
    `  chat         ${fmt(m.latency_chat)}`,
    `  long prompt  ${fmt(m.latency_long_prompt)}`,
    `  attack       ${fmt(m.latency_attack)}`,
  ];
  return { stdout: lines.join('\n') + '\n' };
}
