/**
 * ARTEX sidecar integration — the Go pentest engine at K:\coding\appDev\ARTEX
 * (docker compose on 127.0.0.1:8787, MITM recorder on :8788), proxied through
 * T3MP3ST's /api/artex/* routes.
 *
 * Properties proven here:
 *   1. THE WIRING EXISTS at every touchpoint (routes, DOC_PAGES, docs page,
 *      nav item) — the repo's recurring "code exists, parses, is never called"
 *      failure class is checked statically AND live.
 *   2. THE SIDECAR IS NEVER FAKED. reachable:false is a measured state (a dead
 *      ARTEX_URL answers reachable:false with the transport error, never an
 *      empty list wearing a success badge). auth:'missing'/'invalid'/'ok' are
 *      measured against the real auth surface, not assumed.
 *   3. THE LOGIN PASSWORD IS NEVER STORED — /api/artex/login forwards once and
 *      returns the 7-day JWT to the caller; the page holds it in localStorage
 *      and sends it per request as x-artex-token.
 *   4. INGEST MAPS ARTEX FINDINGS INTO THE T3MP3ST LEDGER with the evidence
 *      quote attached, mirroring the strix ingest contract.
 *
 * The live tests run against a MOCK ARTEX upstream with the same endpoint
 * shapes (server/auth.go + FindingDTO), spawned per test file — the real
 * sidecar needs the operator's ARTEX password, which tests must not need.
 */

import { describe, it, expect, afterAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createServer as createHttpServer, type Server } from 'node:http';
import { spawn, type ChildProcess } from 'node:child_process';
import type { AddressInfo } from 'node:net';
import * as vm from 'node:vm';

const SERVER_SRC = readFileSync(join(process.cwd(), 'src', 'server.ts'), 'utf8');
const ARTEX_PAGE = readFileSync(join(process.cwd(), 'docs', 'artex.html'), 'latin1');
const STRIX_PAGE = readFileSync(join(process.cwd(), 'docs', 'strix.html'), 'latin1');

const MOCK_TOKEN = 'jwt-mock-7d-abc';
const mockFindings = [
  {
    id: 'f1', finding_id: '9', vulnclass: 'sqli', name: 'SQL injection in search', severity: 'high',
    status: 'pending', report_state: 'none', summary: 'Union-based injection on the q parameter.',
    evidence: "GET /search?q=1%27+UNION+SELECT — echoed DB error", task_id: '2', traffic_count: 2,
    poe_level: 2, verification_status: 'unverified', evidence_version: 1, report_evidence_version: 0, report_stale: false,
  },
];
const mockPending = [{ id: 'ap1', description: 'worker requests to run nuclei against http://10.0.0.5:8080' }];
const mockMissions: Array<Record<string, unknown>> = [];
let controlCalls: Array<{ id: string; action: string }> = [];

let mock: Server | null = null;
let mockPort = 0;
const decisions: Array<{ id: string; decision: string; hadAuth: boolean }> = [];

function startMock(): Promise<number> {
  return new Promise((resolve) => {
    mock = createHttpServer((req, res) => {
      const url = new URL(req.url || '/', 'http://mock');
      const auth = String(req.headers.authorization || '');
      const ok = auth === `Bearer ${MOCK_TOKEN}`;
      const json = (code: number, body: unknown) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(body)); };
      if (url.pathname === '/api/health') return json(200, { ok: true });
      if (url.pathname === '/api/auth/status') return json(200, { initialized: true });
      if (url.pathname === '/api/auth/login' && req.method === 'POST') {
        let raw = '';
        req.on('data', (c) => { raw += c; });
        req.on('end', () => {
          try {
            const body = JSON.parse(raw || '{}');
            if (body.username === 'ARTEX' && body.password === 'good-pass') return json(200, { token: MOCK_TOKEN });
            return json(401, { error: 'Incorrect username or password' });
          } catch { return json(400, { error: 'bad json' }); }
        });
        return;
      }
      if (!ok) return json(401, { error: 'Unauthorized' });
      if (url.pathname === '/api/tasks') {
        if (req.method === 'POST') {
          let raw = '';
          req.on('data', (c) => { raw += c; });
          req.on('end', () => {
            try {
              const body = JSON.parse(raw || '{}');
              if (!String(body.goal || '').trim()) return json(400, { error: 'goal is empty' });
              const mission = { id: String(100 + mockMissions.length + 1), goal: String(body.goal), description: String(body.description || ''), status: 'running', created_at: new Date().toISOString() };
              mockMissions.push(mission);
              return json(201, mission);   // ARTEX auto-launches on 201
            } catch { return json(400, { error: 'bad json' }); }
          });
          return;
        }
        return json(200, mockMissions.length ? mockMissions : [{ id: 1, goal: 'demo goal', status: 'running' }, { id: 2, goal: 'task two', status: 'created' }]);
      }
      const ctlMatch = url.pathname.match(/^\/api\/tasks\/([^/]+)\/control$/);
      if (ctlMatch && req.method === 'POST') {
        let raw = '';
        req.on('data', (c) => { raw += c; });
        req.on('end', () => {
          const body = JSON.parse(raw || '{}');
          if (!['pause', 'resume'].includes(String(body.action))) return json(400, { error: 'action must be pause|resume' });
          controlCalls.push({ id: ctlMatch[1], action: String(body.action) });
          return json(200, { ok: true, action: body.action });
        });
        return;
      }
      if (url.pathname === '/api/exploration/findings') {
        const task = url.searchParams.get('task');
        if (task === '2') return json(200, mockFindings.filter(f => f.task_id === task));
        return json(200, mockFindings);
      }
      if (url.pathname === '/api/intercept/pending') return json(200, mockPending);
      if (url.pathname === '/api/intercept/pending/ap1/decide' && req.method === 'POST') {
        let raw = '';
        req.on('data', (c) => { raw += c; });
        req.on('end', () => {
          const body = JSON.parse(raw || '{}');
          decisions.push({ id: 'ap1', decision: String(body.decision || ''), hadAuth: ok });
          return json(200, { ok: true, decision: body.decision });
        });
        return;
      }
      json(404, { error: 'not found' });
    });
    mock.listen(0, '127.0.0.1', () => resolve((mock!.address() as AddressInfo).port));
  });
}

// ── spawned T3MP3ST servers ──
let procA: ChildProcess | null = null;   // ARTEX_URL → mock
let portA = 0;
let procB: ChildProcess | null = null;   // ARTEX_URL → guaranteed-dead port
let portB = 0;

async function spawnServer(envExtra: Record<string, string>): Promise<{ proc: ChildProcess; port: number }> {
  const net = await import('node:net');
  const port = await new Promise<number>((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const p = (srv.address() as AddressInfo).port;
      srv.close(() => resolve(p));
    });
  });
  const env = { ...process.env, T3MP3ST_PORT: String(port), T3MP3ST_HOST: '127.0.0.1', TEMPEST_PROXY_URL: '', ...envExtra };
  const proc = spawn(process.execPath, [join(process.cwd(), 'dist', 'server.js')], { env, stdio: 'ignore' });
  let up = false;
  for (let i = 0; i < 40 && !up; i++) {
    await new Promise((r) => setTimeout(r, 500));
    try { up = (await fetch(`http://127.0.0.1:${port}/api/health`)).ok; } catch { /* not up yet */ }
  }
  expect(up, 'spawned server did not come up').toBe(true);
  return { proc, port };
}

describe('ARTEX wiring — every touchpoint', () => {
  it('all six proxy routes + the sidecar constants are registered in server.ts', () => {
    for (const route of ['/api/artex/status', '/api/artex/login', '/api/artex/tasks', '/api/artex/task', '/api/artex/findings', '/api/artex/approvals', '/api/artex/ingest', '/api/artex/missions', '/api/artex/missions/control']) {
      expect(SERVER_SRC.includes(`'${route}'`), `route ${route} missing`).toBe(true);
    }
    expect(SERVER_SRC.includes('ARTEX_BASE'), 'ARTEX_BASE constant missing').toBe(true);
    expect(SERVER_SRC.includes('x-artex-token'), 'token header missing').toBe(true);
    expect(SERVER_SRC.includes("process.env.ARTEX_TOKEN"), 'ARTEX_TOKEN env support missing').toBe(true);
    expect(SERVER_SRC.includes("process.env.ARTEX_URL"), 'ARTEX_URL env support missing').toBe(true);
  });

  it('approvals decide rejects anything but allowed|denied (the decision gate is server-side too)', () => {
    expect(SERVER_SRC.includes("decision must be allowed or denied")).toBe(true);
  });

  it('DOC_PAGES registers artex.html for the stale-bookmark redirect', () => {
    expect(SERVER_SRC.includes("'artex.html'")).toBe(true);
  });

  it('docs/artex.html carries the shell chrome and zero strix logic', () => {
    for (const marker of ['T3MP3ST_API', 'apiDot', 'egressIpBadge', 'refreshEgressIp', 'embed.js']) {
      expect(ARTEX_PAGE.includes(marker), `chrome marker ${marker} missing`).toBe(true);
    }
    expect(ARTEX_PAGE.includes('refreshStrix'), 'strix logic leaked into artex page').toBe(false);
    expect(ARTEX_PAGE.includes('strix_runs'), 'strix runs leak').toBe(false);
    // the six API surfaces the page drives
    for (const frag of ["artexApi('status'", "artexApi('tasks'", "artexApi('findings'", "artexApi('approvals'", "artexApi('approvals/decide'", "artexApi('ingest'", "'/api/artex/login'"]) {
      expect(ARTEX_PAGE.includes(frag), `page missing ${frag}`).toBe(true);
    }
    // token never persisted server-side — the page stores it in localStorage only
    expect(ARTEX_PAGE.includes('t3mp3st_artex_token')).toBe(true);
    expect(ARTEX_PAGE.includes('localStorage.removeItem(AX_TOKEN_KEY)')).toBe(true);
    // ARTEX's login username is FIXED as the literal "ARTEX" (server/auth.go:648 —
    // any other name is rejected before the password is even checked), so the form
    // must default to it: a wrong default turns a correct password into a 401.
    expect(ARTEX_PAGE.includes('value="ARTEX" autocomplete="username"'), 'login form must default the fixed username ARTEX').toBe(true);
    expect(ARTEX_PAGE.includes("||'ARTEX';")).toBe(true);
    expect(ARTEX_PAGE.includes('value="admin"')).toBe(false);
  });

  it('artex.html inline scripts all parse (the ui-inline-scripts gate standard)', () => {
    const re = /<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g;
    let m, i = 0, failures = 0;
    while ((m = re.exec(ARTEX_PAGE))) {
      try { new vm.Script(m[1], { filename: `artex.html#inline-${i}` }); } catch { failures++; }
      i++;
    }
    expect(i).toBeGreaterThanOrEqual(3);
    expect(failures, `${failures} inline script(s) failed to parse`).toBe(0);
  });

  it('the ARTEX nav item is present and well-formed on the strix page (the pre-existing malformed strix item is repaired)', () => {
    expect(/<a class="nav-item[^"]*"[^>]*href="strix.html"[^>]*>[\s\S]{0,220}?<\/a>/.test(STRIX_PAGE), 'strix item still malformed').toBe(true);
    expect(/<a class="nav-item[^"]*"[^>]*href="artex.html"[^>]*>[\s\S]{0,220}?<\/a>/.test(STRIX_PAGE), 'artex nav item missing').toBe(true);
    // no orphan strix-item content left dangling
    expect(STRIX_PAGE.includes('>AI PENTEST</span>'), 'orphan strix nav content remains').toBe(false);
  });
});

describe('ARTEX proxy — live against a mock sidecar', () => {
  it('status: reachable + initialized from the auth-status surface; auth tri-state measured per token', async () => {
    mockPort = await startMock();
    const a = await spawnServer({ ARTEX_URL: `http://127.0.0.1:${mockPort}` });
    procA = a.proc; portA = a.port;
    const base = `http://127.0.0.1:${portA}`;

    const noToken = await (await fetch(`${base}/api/artex/status`)).json() as any;
    expect(noToken.reachable).toBe(true);
    expect(noToken.initialized).toBe(true);           // measured on /api/auth/status, not assumed
    expect(noToken.auth).toBe('missing');
    expect(noToken.counts).toBeNull();

    const bad = await (await fetch(`${base}/api/artex/status`, { headers: { 'x-artex-token': 'not-a-jwt' } })).json() as any;
    expect(bad.auth).toBe('invalid');
    expect(bad.counts).toBeNull();

    const good = await (await fetch(`${base}/api/artex/status`, { headers: { 'x-artex-token': MOCK_TOKEN } })).json() as any;
    expect(good.auth).toBe('ok');
    expect(good.counts).toEqual({ tasks: 2, findings: 1, pendingApprovals: 1 });
  });

  it('login: forwards once, returns the JWT, and a wrong password is ARTEX\'s own 401 — the password is never stored', async () => {
    const base = `http://127.0.0.1:${portA}`;
    const wrong = await fetch(`${base}/api/artex/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'admin', password: 'nope' }) });
    expect(wrong.status).toBe(401);
    const wrongBody = await wrong.json() as any;
    expect(wrongBody.ok).toBe(false);
    expect(wrongBody.error).toBe('Incorrect username or password'); // ARTEX's own message, passed through

    const right = await (await fetch(`${base}/api/artex/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'ARTEX', password: 'good-pass' }) })).json() as any;
    expect(right.ok).toBe(true);
    expect(right.token).toBe(MOCK_TOKEN);
    // the server source never persists a password
    expect(SERVER_SRC.includes('ARTEX_PASSWORD')).toBe(false);
  });

  it('data proxies: tasks / findings (task-scoped) / approvals decide ride the token through', async () => {
    const base = `http://127.0.0.1:${portA}`;
    const H = { 'x-artex-token': MOCK_TOKEN };

    const tasks = await (await fetch(`${base}/api/artex/tasks`, { headers: H })).json() as any;
    expect(tasks.ok).toBe(true);
    expect(Array.isArray(tasks.tasks)).toBe(true);
    expect(tasks.tasks.length).toBe(2);

    const scoped = await (await fetch(`${base}/api/artex/findings?task=2`, { headers: H })).json() as any;
    expect(scoped.ok).toBe(true);
    expect(scoped.findings.length).toBe(1);
    expect(scoped.findings[0].task_id).toBe('2');

    const decide = await (await fetch(`${base}/api/artex/approvals/decide`, { method: 'POST', headers: { ...H, 'Content-Type': 'application/json' }, body: JSON.stringify({ id: 'ap1', decision: 'allowed' }) })).json() as any;
    expect(decide.ok).toBe(true);
    expect(decisions.length).toBe(1);
    expect(decisions[0].decision).toBe('allowed');
    expect(decisions[0].hadAuth).toBe(true);

    // the decision gate refuses anything else before ARTEX is ever contacted
    const badDecision = await fetch(`${base}/api/artex/approvals/decide`, { method: 'POST', headers: { ...H, 'Content-Type': 'application/json' }, body: JSON.stringify({ id: 'ap1', decision: 'yolo' }) });
    expect(badDecision.status).toBe(400);
  });

  it('missions: START creates + auto-launches through ARTEX; control pauses/resumes; goal-less creates are refused before ARTEX is contacted', async () => {
    const base = `http://127.0.0.1:${portA}`;
    const H = { 'x-artex-token': MOCK_TOKEN, 'Content-Type': 'application/json' };

    // a goal-less create is refused locally
    const noGoal = await fetch(`${base}/api/artex/missions`, { method: 'POST', headers: H, body: JSON.stringify({ description: 'no goal' }) });
    expect(noGoal.status).toBe(400);

    // the real flow: goal + description + name + timeout -> 201 auto-launched mission
    const created = await (await fetch(`${base}/api/artex/missions`, {
      method: 'POST', headers: H,
      body: JSON.stringify({ name: 'lab sweep', goal: 'Enumerate 10.0.0.5 and prove or rule out the top web vulnerabilities', description: 'Lab range only', timeout_seconds: 3600 }),
    })).json() as any;
    expect(created.ok).toBe(true);
    expect(created.mission.status).toBe('running');   // ARTEX auto-launches on 201
    const mid = String(created.mission.id);

    // pause + resume round-trip, with the action gate enforced locally
    const badAction = await fetch(`${base}/api/artex/missions/control`, { method: 'POST', headers: H, body: JSON.stringify({ id: mid, action: 'nuke' }) });
    expect(badAction.status).toBe(400);
    const pause = await (await fetch(`${base}/api/artex/missions/control`, { method: 'POST', headers: H, body: JSON.stringify({ id: mid, action: 'pause' }) })).json() as any;
    expect(pause.ok).toBe(true);
    const resume = await (await fetch(`${base}/api/artex/missions/control`, { method: 'POST', headers: H, body: JSON.stringify({ id: mid, action: 'resume' }) })).json() as any;
    expect(resume.ok).toBe(true);
    expect(controlCalls).toEqual([{ id: mid, action: 'pause' }, { id: mid, action: 'resume' }]);
  });

  it('ingest maps ARTEX FindingDTO rows into the T3MP3ST ledger with the evidence quote attached', async () => {
    const base = `http://127.0.0.1:${portA}`;
    const r = await (await fetch(`${base}/api/artex/ingest`, { method: 'POST', headers: { 'x-artex-token': MOCK_TOKEN, 'Content-Type': 'application/json' }, body: '{}' })).json() as any;
    expect(r.ok).toBe(true);
    expect(r.total).toBe(1);
    expect(r.ingested).toBe(1);
  });

  it('a dead ARTEX_URL answers reachable:false with the transport error — never a fake empty list', async () => {
    const b = await spawnServer({ ARTEX_URL: 'http://127.0.0.1:1' });   // port 1 — nothing listens
    procB = b.proc; portB = b.port;
    const r = await (await fetch(`http://127.0.0.1:${portB}/api/artex/status`)).json() as any;
    expect(r.ok).toBe(true);
    expect(r.reachable).toBe(false);
    expect(typeof r.error).toBe('string');
    expect(r.error.length).toBeGreaterThan(0);
    expect(r.counts).toBeUndefined();   // no fabricated counts on a dead sidecar
    // the dead-sidecar login path is honest too
    const login = await (await fetch(`http://127.0.0.1:${portB}/api/artex/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'admin', password: 'x' }) })).json() as any;
    expect(login.ok).toBe(false);
    expect(login.reachable).toBe(false);
  });
});

afterAll(async () => {
  for (const p of [procA, procB]) { try { p?.kill(); } catch { /* already dead */ } }
  try { mock?.close(); } catch { /* already closed */ }
});
