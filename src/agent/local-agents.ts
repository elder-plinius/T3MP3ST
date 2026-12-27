// =============================================================================
// LOCAL AGENT CONNECTORS — "bring your own already-authed agent"
// =============================================================================
// Detect + connect agent CLIs that already live, authenticated, on the operator's machine
// (Claude Code, Codex, Hermes, OpenCode, Oh My Pi, Antigravity) and drive them headlessly as t3mp3st operators.
//
// SECURITY POSTURE (important):
//   - We NEVER read, print, log, or transmit credential contents. Auth is detected purely by the
//     PRESENCE of the CLI's own auth artifact (a file path or a macOS keychain item) — never its bytes.
//   - We do NOT enter or store any key. The CLIs are already logged in by the user; we only invoke them.
//   - A "ping"/"dispatch" spawns the user's own CLI as a child process with a prompt and captures its
//     stdout (the model's reply to OUR prompt — not secrets). Everything is local + user-initiated.
// =============================================================================

import { execFile, execFileSync, spawn, type ChildProcess, type SpawnOptions } from 'child_process';
import { accessSync, constants, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'fs';
import { homedir, tmpdir, userInfo } from 'os';
import { join } from 'path';

// t3mp3st injects its OWN provider keys (from .env) into the server process. If we let those leak into
// a spawned CLI, the CLI uses t3mp3st's key instead of the user's native login → 401. The entire point
// of this feature is "use the agent you already authed", so we strip these before spawning so each CLI
// falls back to its own auth (keychain / ~/.codex/auth.json / ~/.hermes/.env).
const PROVIDER_ENV_TO_STRIP = [
  'ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_BASE_URL', 'ANTHROPIC_MODEL',
  'OPENAI_API_KEY', 'OPENAI_BASE_URL', 'OPENAI_API_BASE', 'OPENAI_ORGANIZATION',
  'GEMINI_API_KEY', 'GOOGLE_API_KEY', 'GOOGLE_GEMINI_BASE_URL',
  'OPENROUTER_API_KEY',
  'NANOGPT_API_KEY',
];

/**
 * The REAL user home where the agent CLIs keep their own auth artifacts
 * (~/.claude.json, ~/.codex/auth.json, ~/.hermes/.env, macOS keychain).
 *
 * DELIBERATELY separate from os.homedir()/$HOME: T3MP3ST may run with HOME redirected
 * (e.g. an isolated app-config dir), and os.homedir() returns that redirected path. Detecting
 * OR spawning the user's CLIs against a redirected HOME makes an installed-and-authed agent
 * look unavailable — the Settings checkboxes go dead and it reads like a UI bug. Resolution
 * order:
 *   1. T3MP3ST_AGENT_HOME    — explicit override (a launcher that redirects HOME sets this).
 *   2. os.userInfo().homedir — the real home from the OS user DB (getpwuid), NOT affected by a
 *                              $HOME redirect, so this AUTO-recovers the correct home with no config.
 *   3. os.homedir()          — last-resort fallback.
 * os.homedir()/$HOME is intentionally left untouched for app-config storage (src/config reads it).
 */
export function agentHome(): string {
  const override = (process.env.T3MP3ST_AGENT_HOME || '').trim();
  if (override) return override;
  try {
    const real = userInfo().homedir;
    if (real) return real;
  } catch { /* userInfo can throw in some sandboxes — fall through to homedir() */ }
  return homedir();
}
const expand = (p: string): string => (p.startsWith('~') ? agentHome() + p.slice(1) : p);

/**
 * Resolve a path under the OS-native per-user local app-data root, cross-platform:
 *   - Windows: %LOCALAPPDATA% (e.g. C:\Users\<u>\AppData\Local), where the Hermes desktop app
 *     stores its runtime auth under %LOCALAPPDATA%\hermes\ rather than ~/.hermes/.
 *   - POSIX:   <agentHome>/AppData/Local fallback (harmless: the artifact simply won't exist there).
 * PRESENCE-ONLY: callers pass the result to existsSync(); contents are never read.
 */
const localAppData = (rel: string): string =>
  join(process.env.LOCALAPPDATA || join(agentHome(), 'AppData', 'Local'), ...rel.split('/'));

/**
 * Env for a spawned agent CLI. Two adjustments to our own env:
 *   - strip the injected provider keys so the CLI falls back to its OWN native login (not t3mp3st's).
 *   - point HOME (and USERPROFILE on Windows) at the agentHome() so the CLI finds that login even
 *     when t3mp3st itself runs with HOME redirected for app-config storage. Same home the detector
 *     used, so "detected as authed" and "actually authenticates when spawned" stay consistent.
 */
function childEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of PROVIDER_ENV_TO_STRIP) delete env[k];
  const home = agentHome();
  env.HOME = home;
  if (process.platform === 'win32') env.USERPROFILE = home;
  return env;
}

export type LocalAgentId = 'claude' | 'codex' | 'hermes' | 'opencode' | 'omp' | 'antigravity';

// Ephemeral strict/deny-all policy file passed via `agy --settings <file>` so Antigravity stays a
// planning-only brain while T3MP3ST's Arsenal owns every executable tool action. Passed as a temp
// file (not inline JSON) to avoid Windows .cmd/.bat argument quote-stripping.
// Verified on `agy 1.6.4`: these rules deny `run_command`, `read_file`, `write_file`, `read_url`,
// `execute_url`, `run_workflow`, and `mcp_*`; however `search_web` still executes even under
// `toolPermission: "strict"` (`search_web(*)` and `*` deny rules are ignored by `agy 1.6.4`).
const ANTIGRAVITY_DENY_ALL_SETTINGS = JSON.stringify({
  agentMode: '',
  toolPermission: 'strict',
  disableSlashCommands: true,
  permissions: {
    deny: [
      'read_file(*)',
      'write_file(*)',
      'read_url(*)',
      'execute_url(*)',
      'command(*)',
      'unsandboxed(*)',
      'mcp(*)',
    ],
  },
});

function createAgySettingsFile(): { dir: string; file: string } {
  const dir = mkdtempSync(join(tmpdir(), 't3mp3st-agy-'));
  const file = join(dir, 'settings.json');
  writeFileSync(file, ANTIGRAVITY_DENY_ALL_SETTINGS, { mode: 0o600 });
  return { dir, file };
}

/**
 * Shared empty working directory for Antigravity spawns.
 * Kept separate from the per-call `t3mp3st-agy-*` settings dir so no process holds a `cwd` handle
 * on the directory we immediately delete in `close` (which causes `EPERM` leaks on Windows), and
 * so `agy` does not see a brand-new workspace path on every turn.
 */
function getAgyIsolatedCwd(): string {
  const dir = join(tmpdir(), 't3mp3st-agy-cwd');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

function agyStreamArgs(settingsFile: string, timeoutMs: number, model?: string): string[] {
  return [
    '--input-format', 'stream-json',
    '--output-format', 'stream-json',
    '--disable-slash-commands',
    '--settings', settingsFile,
    '--print-timeout', `${Math.max(1, Math.ceil(timeoutMs / 1000))}s`,
    ...(model ? ['--model', model] : []),
  ];
}

function agyUserPayload(prompt: string): string {
  return JSON.stringify({ event: 'user', message: { content: prompt } }) + '\n';
}

const AGY_DIAGNOSTIC_TAIL_MAX = 4000;
const AGY_MAX_PENDING_LINE = 8_000_000;

export interface AntigravityStreamParser {
  push(chunk: string): void;
  finish(): AntigravityStreamResult | null;
  diagnosticTail(): string;
}

/**
 * Incrementally parse Antigravity `stream-json` NDJSON chunks without retaining unbounded output.
 * Keeps `explicitResult` (`{"event":"result",...}`) separate from `standaloneResult` so a trailing
 * non-event JSON line can never clobber an explicit terminal result event, bounds any single
 * incomplete line buffer, and bounds retained diagnostic text so >8MB of `step_update` deltas never
 * drops the final `result` event.
 */
export function createAgyStreamParser(): AntigravityStreamParser {
  let pending = '';
  let droppingLine = false;
  let explicitResult: AntigravityStreamResult | null = null;
  let standaloneResult: AntigravityStreamResult | null = null;
  let tail = '';

  const recordTail = (text: string): void => {
    if (!text) return;
    if (text.length >= AGY_DIAGNOSTIC_TAIL_MAX) {
      tail = text.slice(-AGY_DIAGNOSTIC_TAIL_MAX);
    } else {
      tail = (tail ? `${tail}\n${text}` : text).slice(-AGY_DIAGNOSTIC_TAIL_MAX);
    }
  };

  const parseLine = (line: string): void => {
    const trimmed = line.trim();
    if (!trimmed) return;
    if (!trimmed.startsWith('{')) {
      recordTail(trimmed);
      return;
    }
    try {
      const obj = JSON.parse(trimmed) as Record<string, unknown>;
      if (obj.event === 'result' && obj.result && typeof obj.result === 'object') {
        explicitResult = obj.result as AntigravityStreamResult;
      } else if (!obj.event && (typeof obj.response === 'string' || typeof obj.status === 'string')) {
        standaloneResult = obj as unknown as AntigravityStreamResult;
      } else if (obj.event !== 'step_update' && obj.event !== 'init') {
        recordTail(trimmed);
      }
    } catch {
      recordTail(trimmed);
    }
  };

  return {
    push(chunk: string): void {
      if (!chunk) return;
      let offset = 0;
      while (offset < chunk.length) {
        if (droppingLine) {
          const nl = chunk.indexOf('\n', offset);
          if (nl < 0) {
            recordTail(chunk.slice(offset));
            return;
          }
          recordTail(chunk.slice(offset, nl));
          droppingLine = false;
          offset = nl + 1;
          continue;
        }
        const nl = chunk.indexOf('\n', offset);
        if (nl >= 0) {
          const segment = chunk.slice(offset, nl);
          if (pending.length + segment.length > AGY_MAX_PENDING_LINE) {
            recordTail(
              segment.length >= AGY_DIAGNOSTIC_TAIL_MAX
                ? segment
                : pending.slice(-(AGY_DIAGNOSTIC_TAIL_MAX - segment.length)) + segment,
            );
            pending = '';
          } else {
            parseLine(pending ? pending + segment : segment);
            pending = '';
          }
          offset = nl + 1;
          continue;
        }
        const rest = chunk.slice(offset);
        if (pending.length + rest.length > AGY_MAX_PENDING_LINE) {
          recordTail(
            rest.length >= AGY_DIAGNOSTIC_TAIL_MAX
              ? rest
              : pending.slice(-(AGY_DIAGNOSTIC_TAIL_MAX - rest.length)) + rest,
          );
          pending = '';
          droppingLine = true;
        } else {
          pending += rest;
        }
        return;
      }
    },
    finish(): AntigravityStreamResult | null {
      if (pending) {
        parseLine(pending);
        pending = '';
      }
      droppingLine = false;
      return explicitResult ?? standaloneResult;
    },
    diagnosticTail(): string {
      return tail;
    },
  };
}

export interface AntigravityStreamResult {
  status?: string;
  response?: string;
  error?: string;
  conversation_id?: string;
  usage?: {
    input_tokens?: number;
    output_tokens?: number;
    thinking_tokens?: number;
    cache_read_tokens?: number;
    total_tokens?: number;
  };
}

/** Extract the terminal result payload from Antigravity `stream-json` NDJSON (or standalone JSON). */
export function extractAntigravityStreamResult(raw: string): AntigravityStreamResult | null {
  const parser = createAgyStreamParser();
  parser.push(raw);
  return parser.finish();
}

/** Apply an authoritative bulk selection; single-agent connects remain additive. */
export function syncLocalAgentSelection<T>(
  connected: Map<string, T>,
  selectedIds: string[],
  replace: boolean,
): void {
  if (!replace) return;
  const selected = new Set(selectedIds);
  for (const id of connected.keys()) {
    if (!selected.has(id)) connected.delete(id);
  }
}

interface AgentSpec {
  id: LocalAgentId;
  label: string;
  vendor: string;
  bin: string;
  blurb: string;
  /** how we drive it as a one-shot, non-interactive operator */
  invokeHint: string;
  versionArgs: string[];
  parseVersion: (out: string) => string;
  /** any-of: presence ⇒ authed. PRESENCE ONLY — contents are never read. */
  authArtifacts: string[];
  /** macOS keychain fallback service name */
  keychainService?: string;
  /** exit-code-only auth probe args (stdout/stderr are never read or logged) */
  authCheckArgs?: string[];
  /** build the argv for a headless one-shot prompt */
  oneShot: (prompt: string, model?: string, settingsFile?: string) => string[];
}

const SPECS: AgentSpec[] = [
  {
    id: 'claude',
    label: 'Claude Code',
    vendor: 'Anthropic',
    bin: 'claude',
    blurb: 'Anthropic agentic CLI',
    invokeHint: 'claude -p "<prompt>"',
    versionArgs: ['--version'],
    parseVersion: (o) => (o.match(/[\d]+\.[\d]+(\.[\d]+)?/) || ['?'])[0],
    authArtifacts: ['~/.claude/.credentials.json', '~/.claude.json'],
    keychainService: 'Claude Code-credentials',
    oneShot: (p, m) => ['-p', p, '--output-format', 'text', ...(m ? ['--model', m] : [])],
  },
  {
    id: 'codex',
    label: 'Codex',
    vendor: 'OpenAI',
    bin: 'codex',
    blurb: 'OpenAI Codex CLI',
    invokeHint: 'codex exec "<prompt>"',
    versionArgs: ['--version'],
    parseVersion: (o) => (o.match(/[\d]+\.[\d]+(\.[\d]+)?/) || ['?'])[0],
    authArtifacts: ['~/.codex/auth.json', '~/.config/codex/auth.json'],
    oneShot: (p, m) => [
      'exec',
      '--ephemeral',
      '--skip-git-repo-check',
      '--sandbox',
      'read-only',
      '--color',
      'never',
      ...(m ? ['-m', m] : []),
      p,
    ],
  },
  {
    id: 'hermes',
    label: 'Hermes',
    vendor: 'Hermes Agent',
    bin: 'hermes',
    blurb: 'Hermes Agent — tool-calling AI',
    invokeHint: 'hermes -z "<prompt>"  (--yolo only if T3MP3ST_HERMES_YOLO=1)',
    versionArgs: ['--version'],
    parseVersion: (o) => (o.match(/v([\d]+\.[\d]+(\.[\d]+)?)/)?.[1]) || (o.match(/[\d]+\.[\d]+(\.[\d]+)?/) || ['?'])[0],
    // Hermes desktop on Windows stores its login under %LOCALAPPDATA%\hermes\ (NOT ~/.hermes/), so
    // checking only ~/.hermes/ made an authed Windows install read as NOT AUTHED. Presence-only check;
    // ~/.hermes/auth.json is upstream's POSIX/mac auth artifact, kept alongside the Windows paths.
    authArtifacts: ['~/.hermes/.env', "~/.hermes/auth.json", localAppData('hermes/.env'), localAppData('hermes/auth.json')],
    oneShot: (p, m) => ['-z', p, ...(hermesYoloEnabled() ? ['--yolo'] : []), ...(m ? ['-m', m] : [])],
  },
  {
    id: 'opencode',
    label: 'OpenCode',
    vendor: 'Anomaly',
    bin: 'opencode',
    blurb: 'Open-source coding agent CLI',
    invokeHint: 'opencode run "<prompt>" (internal tools denied by T3MP3ST)',
    versionArgs: ['--version'],
    parseVersion: (o) => (o.match(/[\d]+\.[\d]+(\.[\d]+)?/) || ['?'])[0],
    authArtifacts: ['~/.local/share/opencode/auth.json', '~/.config/opencode/auth.json'],
    oneShot: (p, m) => ['run', ...(m ? ['--model', m] : []), p],
  },
  {
    id: 'omp',
    label: 'Oh My Pi',
    vendor: 'Oh My Pi',
    bin: 'omp',
    blurb: 'Oh My Pi coding agent CLI',
    invokeHint: 'omp --no-tools -p "<prompt>"',
    versionArgs: ['--version'],
    parseVersion: (o) => (o.match(/[\d]+\.[\d]+(\.[\d]+)?/) || ['?'])[0],
    authArtifacts: ['~/.omp/agent/agent.db'],
    oneShot: (p, m) => ['--no-tools', '-p', ...(m ? ['--model', m] : []), p],
  },
  {
    id: 'antigravity',
    label: 'Antigravity',
    vendor: 'Google',
    bin: 'agy',
    blurb: 'Google Antigravity CLI',
    invokeHint: 'agy --input-format stream-json --output-format stream-json (internal tools denied by T3MP3ST)',
    versionArgs: ['--version'],
    parseVersion: (o) => (o.match(/[\d]+\.[\d]+(\.[\d]+)?/) || ['?'])[0],
    authArtifacts: [],
    authCheckArgs: ['login', '--status'],
    oneShot: (_p, m, settingsFile) => agyStreamArgs(settingsFile ?? '', 600000, m),
  },
];

export function getSpec(id: string): AgentSpec | undefined {
  return SPECS.find((s) => s.id === id);
}

/**
 * B-06 — Hermes '--yolo' auto-approves EVERY tool call with no confirmation:
 * powerful but dangerous (unattended command exec with no gate). It is OFF by
 * default; the operator must explicitly opt in with T3MP3ST_HERMES_YOLO=1. Safe
 * mode (the default) runs Hermes without the flag so it honors its own approval
 * prompts. Applies to both the one-shot backbone call and the chat path.
 */
export function hermesYoloEnabled(): boolean {
  return /^(1|true|yes|on)$/i.test((process.env.T3MP3ST_HERMES_YOLO || '').trim());
}

/** OpenCode remains a planning backbone; Arsenal owns every executable tool action. */
function agentChildEnv(id: string): NodeJS.ProcessEnv {
  const env = childEnv();
  if (id === 'opencode') env.OPENCODE_PERMISSION = JSON.stringify({ '*': 'deny' });
  return env;
}

export interface AgentDetection {
  id: LocalAgentId;
  label: string;
  vendor: string;
  bin: string;
  blurb: string;
  invokeHint: string;
  installed: boolean;
  path?: string;
  version?: string;
  authed: boolean;
  authMethod?: string; // e.g. "file" or "keychain" — never the secret itself
  ready: boolean;      // installed && authed
}

const isWin32 = (): boolean => process.platform === 'win32';
// Kept as a constructed RegExp so the source never embeds a raw CRLF inside a regex literal.
const NEWLINE_RE = new RegExp('\\r?\\n');

/**
 * Curated POSIX install dirs an agent CLI commonly lands in, under the REAL agent home (issue #78).
 *
 * The bug: a T3MP3ST server launched from Finder / the desktop app / any non-interactive shell
 * inherits launchd's minimal PATH (/usr/bin:/bin:/usr/sbin:/sbin). That omits every place a CLI
 * actually installs — so `execFile('claude', …)` throws ENOENT and a working, authed CLI reads as
 * `installed:false`. We recover it by ALSO scanning these dirs (they are where Claude Code's native
 * installer, Homebrew, npm-global, and the version managers put their bins). Anchored to agentHome()
 * — NOT os.homedir() — so a HOME redirect can't hide them (same rationale as `agentHome`).
 */
function wellKnownBinDirs(home: string): string[] {
  const dirs = [
    join(home, '.local', 'bin'),                       // Claude Code native installer, pipx, mise
    join(home, '.opencode', 'bin'),                    // OpenCode native installer
    join(home, '.local', 'share', 'mise', 'shims'),    // mise
    join(home, '.asdf', 'shims'),                      // asdf
    '/opt/homebrew/bin',                               // Homebrew (Apple Silicon)
    '/usr/local/bin',                                  // Homebrew (Intel) / manual installs
    join(home, '.bun', 'bin'),                         // bun
    join(home, '.deno', 'bin'),                        // deno
    join(home, '.volta', 'bin'),                       // volta
    join(home, '.npm-global', 'bin'),                  // npm prefix override
    join(home, '.yarn', 'bin'),                        // yarn global
    join(home, 'Library', 'pnpm'),                     // pnpm (macOS default)
    join(home, '.local', 'share', 'pnpm'),             // pnpm (XDG)
    '/opt/local/bin',                                  // MacPorts
  ];
  // Version managers keep a per-version bin dir — enumerate the installed versions so an
  // npm-global CLI (e.g. codex) under the active node still resolves under a minimal PATH.
  for (const nodeVersions of [join(home, '.nvm', 'versions', 'node')]) {
    try { for (const v of readdirSync(nodeVersions)) dirs.push(join(nodeVersions, v, 'bin')); } catch { /* not present */ }
  }
  for (const fnmDir of [join(home, '.local', 'share', 'fnm', 'node-versions'),
                        join(home, 'Library', 'Application Support', 'fnm', 'node-versions')]) {
    try { for (const v of readdirSync(fnmDir)) dirs.push(join(fnmDir, v, 'installation', 'bin')); } catch { /* not present */ }
  }
  return dirs;
}

/**
 * Absolute path to `bin`, resolved WITHOUT an operator-controlled shell:
 *   - Windows: where.exe honors PATHEXT, preferring .exe > .cmd > .bat > first hit.
 *   - POSIX: PATH plus well-known install dirs under agentHome() (issue #78).
 *
 * POSIX fail-open: an unresolved name is returned unchanged so `execFile`/`spawn` still throw the
 * same ENOENT (→ installed:false) they did before. Windows fail-closed: an unresolved npm shim must
 * not be spawned as a bare name because .cmd/.bat launches need explicit shell handling.
 */
export function resolveBin(bin: string): string | undefined {
  if (isWin32()) {
    try {
      const out = execFileSync('where.exe', [bin], {
        encoding: 'utf8',
        timeout: 5000,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      const hits = out.split(NEWLINE_RE).map((h) => h.trim()).filter(Boolean);
      const hit =
        hits.find((h) => /\.exe$/i.test(h)) ??
        hits.find((h) => /\.cmd$/i.test(h)) ??
        hits.find((h) => /\.bat$/i.test(h)) ??
        hits[0];
      if (hit) return hit;
    } catch { /* fall through to Antigravity's official installer path */ }
    if (bin === 'agy') {
      const fallback = localAppData('agy/bin/agy.exe');
      try {
        if (existsSync(fallback) && statSync(fallback).isFile()) return fallback;
      } catch { /* missing or inaccessible */ }
    }
    return undefined;
  }
  if (bin.includes('/')) return bin;
  const path = process.env.PATH || '';
  for (const dir of [...path.split(':'), ...wellKnownBinDirs(agentHome())]) {
    // Absolute dirs only: skips blank PATH segments (whose POSIX "= cwd" meaning is a known
    // CWD-execution vector) and relative segments (which would leak a non-absolute `path`).
    if (!dir.startsWith('/')) continue;
    const cand = join(dir, bin);
    try {
      // X_OK alone also passes for a DIRECTORY named `bin` (dirs carry the search bit); the OS's own
      // execvp skips such a directory and searches on, so require a regular file to match that and
      // avoid returning a dir that execFile would then reject with EACCES (a false installed:true).
      accessSync(cand, constants.X_OK);
      if (statSync(cand).isFile()) return cand;
    } catch { /* missing, not executable, or not a regular file — keep scanning */ }
  }
  return bin;
}

/**
 * Windows-safe launcher for a resolved agent binary.
 *
 * A `.cmd`/`.bat` shim can't be spawned with shell:false on Windows. It must run through cmd.exe, but
 * hand-rolling `spawn('cmd.exe', ['/d','/s','/c', shim, ...args])` is unsafe because cmd.exe re-parses
 * the command tail with its own quoting rules. Letting Node launch the resolved shim with shell:true
 * uses Node's patched argument escaping path, so adversarial prompt text stays a literal argument.
 */
function spawnAgent(resolvedBin: string, args: string[], options: SpawnOptions): ChildProcess {
  if (needsShell(resolvedBin)) return spawn(resolvedBin, args, { ...options, shell: true });
  return spawn(resolvedBin, args, { ...options, shell: false });
}

function killChildOnTimeout(child: ChildProcess): void {
  if (isWin32() && child.pid !== undefined) {
    try {
      // Do not call child.kill() synchronously ahead of taskkill: killing the cmd.exe shim first
      // orphans its child process tree before `taskkill /t /f` can walk and terminate it.
      execFile('taskkill', ['/pid', String(child.pid), '/t', '/f'], (err) => {
        if (err) {
          try { child.kill('SIGKILL'); } catch { /* noop */ }
        }
      });
      return;
    } catch { /* fall through to child.kill */ }
  }
  try { child.kill('SIGKILL'); } catch { /* noop */ }
}

function needsShell(resolvedBin: string): boolean {
  return isWin32() && /\.(cmd|bat)$/i.test(resolvedBin);
}

function authState(spec: AgentSpec): { authed: boolean; method?: string } {
  for (const a of spec.authArtifacts) {
    if (existsSync(expand(a))) return { authed: true, method: 'file' };
  }
  if (spec.keychainService) {
    try {
      // timeout: a headless/SSH/locked-keychain session (the same non-interactive launch context
      // as #78) can make `security` block on an ACL prompt; bound it so detection can't hang the
      // event loop. A timeout throws → treated as "not in keychain" (fail-open, same as absence).
      execFileSync('security', ['find-generic-password', '-s', spec.keychainService], { stdio: 'ignore', timeout: 2000 });
      return { authed: true, method: 'keychain' };
    } catch { /* not in keychain */ }
  }
  return { authed: false };
}

function checkAuth(spec: AgentSpec, exe: string): Promise<{ authed: boolean; method?: string }> {
  const staticAuth = authState(spec);
  if (staticAuth.authed || !spec.authCheckArgs?.length) return Promise.resolve(staticAuth);
  const args = spec.authCheckArgs;
  return new Promise((resolve) => {
    try {
      // Exit-code-only check: stdout/stderr are never read, stored, or logged.
      execFile(
        exe,
        args,
        { timeout: 15000, env: agentChildEnv(spec.id), shell: needsShell(exe) },
        (err) => resolve(err ? { authed: false } : { authed: true, method: 'cli-status' }),
      );
    } catch {
      resolve({ authed: false });
    }
  });
}

function detectOne(spec: AgentSpec): Promise<AgentDetection> {
  const base = {
    id: spec.id, label: spec.label, vendor: spec.vendor, bin: spec.bin,
    blurb: spec.blurb, invokeHint: spec.invokeHint,
  };
  // POSIX falls back to the bare name when unresolved; Windows keeps `resolved` authoritative because
  // bare npm .cmd/.bat shims require explicit shell handling after where.exe resolution.
  const exe = resolveBin(spec.bin) || (isWin32() ? undefined : spec.bin);
  return new Promise((resolve) => {
    if (!exe) {
      resolve({ ...base, installed: false, authed: false, ready: false });
      return;
    }
    const resolveInstalled = (version: string) => {
      checkAuth(spec, exe).then((auth) => {
        resolve({
          ...base,
          installed: true,
          path: exe !== spec.bin ? exe : undefined,
          version,
          authed: auth.authed,
          authMethod: auth.method,
          ready: auth.authed,
        });
      });
    };
    try {
      execFile(exe, spec.versionArgs, { timeout: 8000, shell: needsShell(exe) }, (err, stdout) => {
        if (err && (err as NodeJS.ErrnoException).code === 'ENOENT') {
          resolve({ ...base, installed: false, authed: false, ready: false });
          return;
        }
        // even a non-zero exit but no ENOENT means the binary exists
        const version = spec.parseVersion(String(stdout || ''));
        resolveInstalled(version);
      });
    } catch {
      // Synchronous spawn failures (for example restricted child-process creation) should not reject
      // the whole detection batch; the binary exists, but its version could not be probed.
      resolveInstalled('?');
    }
  });
}

/** Detect every known local agent CLI (installed? authed? ready?). No tokens spent. */
export async function detectLocalAgents(): Promise<AgentDetection[]> {
  // Test/CI hook: T3MP3ST_DISABLE_LOCAL_AGENTS=1 forces a backbone-less server (skip
  // local-agent auto-detection) so key-required / fail-closed paths can be exercised
  // deterministically — used by scripts/arsenal-smoke.mjs for a reproducible run.
  if (/^(1|true|yes|on)$/i.test((process.env.T3MP3ST_DISABLE_LOCAL_AGENTS || '').trim())) return [];
  const settled = await Promise.allSettled(SPECS.map(detectOne));
  return settled.map((r, i) => {
    if (r.status === 'fulfilled') return r.value;
    const s = SPECS[i];
    return {
      id: s.id, label: s.label, vendor: s.vendor, bin: s.bin, blurb: s.blurb,
      invokeHint: s.invokeHint, installed: false, authed: false, ready: false,
    };
  });
}

export interface AgentRunResult {
  ok: boolean;
  latencyMs: number;
  output: string;
  error?: string;
}

function agentFailureOutput(output: string): string | null {
  const text = output.trim();
  if (/^API call failed\b/i.test(text)) return text.slice(0, 300);
  if (/connection error/i.test(text) && /failed/i.test(text)) return text.slice(0, 300);
  return null;
}

function envTimeoutMs(name: string, fallback: number): number {
  const parsed = Number(process.env[name]);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function validateAgyResult(
  agyResult: AntigravityStreamResult | null,
  code: number | null,
  errOut: string,
  diagnosticTail: string,
  maxErrorLen: number,
): { ok: true; result: AntigravityStreamResult; response: string } | { ok: false; error: string; output?: string } {
  if (!agyResult) {
    const diag = errOut.trim() || diagnosticTail.trim();
    const msg = diag
      ? `antigravity exited without a terminal result event (${diag})`
      : 'antigravity exited without a terminal result event';
    return { ok: false, error: msg.slice(0, maxErrorLen) };
  }
  if (agyResult.status && agyResult.status !== 'SUCCESS') {
    return {
      ok: false,
      error: (agyResult.error?.trim() || `antigravity exited with status ${agyResult.status}`).slice(0, maxErrorLen),
    };
  }
  if (code !== 0) {
    return {
      ok: false,
      error: (agyResult.error?.trim() || errOut.trim() || `exited with code ${code}`).slice(0, maxErrorLen),
    };
  }
  if (typeof agyResult.response !== 'string' || !agyResult.response.trim()) {
    return {
      ok: false,
      error: (agyResult.error?.trim() || errOut.trim() || 'antigravity returned an empty response').slice(0, maxErrorLen),
    };
  }
  const semanticError = agentFailureOutput(agyResult.response);
  if (semanticError) {
    return { ok: false, error: semanticError, output: agyResult.response.trim() };
  }
  return { ok: true, result: agyResult, response: agyResult.response };
}

/**
 * Drive a connected agent with a one-shot headless prompt (real round-trip — SPENDS the agent's quota).
 * Used by /ping (liveness proof) and /dispatch (actually using the operator).
 */
export function runLocalAgent(
  id: string,
  prompt: string,
  opts: { model?: string; timeoutMs?: number; maxChars?: number } = {},
): Promise<AgentRunResult> {
  const spec = getSpec(id);
  const t0 = Date.now();
  if (!spec) return Promise.resolve({ ok: false, latencyMs: 0, output: '', error: `unknown agent: ${id}` });
  const isAgy = id === 'antigravity';
  const timeoutMs = opts.timeoutMs ?? envTimeoutMs('T3MP3ST_LOCAL_AGENT_TIMEOUT_MS', 600000);
  const maxChars = opts.maxChars ?? 4000;
  // child env: provider keys stripped + HOME pinned to the real agent home (see childEnv).
  const env = agentChildEnv(id);
  let agySettings: { dir: string; file: string } | null = null;
  const cleanupSettings = () => {
    if (agySettings) {
      try { rmSync(agySettings.dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch { /* noop */ }
    }
  };
  return new Promise((resolve) => {
    let child: ChildProcess;
    try {
      agySettings = isAgy ? createAgySettingsFile() : null;
      const agyCwd = isAgy ? getAgyIsolatedCwd() : undefined;
      const args = isAgy && agySettings
        ? agyStreamArgs(agySettings.file, timeoutMs, opts.model)
        : spec.oneShot(prompt, opts.model);
      const resolvedBin = resolveBin(spec.bin) || spec.bin;
      // stdin:'ignore' for non-agy agents so they don't stall waiting on piped input (e.g. `claude -p`'s 3s stdin wait).
      // Antigravity uses stream-json over stdin so arbitrary prompts never hit argv parsing/length limits.
      const spawnOpts: SpawnOptions = {
        env,
        stdio: [isAgy ? 'pipe' : 'ignore', 'pipe', 'pipe'],
        ...(agyCwd ? { cwd: agyCwd } : {}),
      };
      child = spawnAgent(resolvedBin, args, spawnOpts);
    } catch (e) {
      cleanupSettings();
      resolve({ ok: false, latencyMs: Date.now() - t0, output: '', error: (e as Error).message });
      return;
    }
    const agyParser = isAgy ? createAgyStreamParser() : null;
    let out = '';
    let errOut = '';
    let done = false;
    const finish = (r: AgentRunResult): void => { if (!done) { done = true; clearTimeout(timer); resolve(r); } };
    const timer = setTimeout(() => {
      killChildOnTimeout(child);
      const partial = agyParser ? '' : out.trim().slice(0, maxChars);
      finish({ ok: false, latencyMs: Date.now() - t0, output: partial, error: `timed out after ${timeoutMs}ms` });
    }, timeoutMs);
    child.stdout?.setEncoding('utf8');
    child.stderr?.setEncoding('utf8');
    child.stdout?.on('data', (d: string) => {
      if (agyParser) agyParser.push(d);
      else if (out.length < 1_000_000) out += d;
    });
    child.stderr?.on('data', (d: string) => { if (errOut.length < 100_000) errOut += d; });
    child.on('error', (e) => {
      cleanupSettings();
      finish({ ok: false, latencyMs: Date.now() - t0, output: '', error: (e as Error).message });
    });
    child.on('close', (code) => {
      // Clean up unconditionally (even after timeout already resolved `done = true`) so Windows
      // releases handles on `cwd` / `settings.json` before `rmSync` runs.
      cleanupSettings();
      const latencyMs = Date.now() - t0;
      if (agyParser) {
        const v = validateAgyResult(agyParser.finish(), code, errOut, agyParser.diagnosticTail(), 300);
        if (v.ok) finish({ ok: true, latencyMs, output: v.response.trim().slice(0, maxChars) });
        else finish({ ok: false, latencyMs, output: (v.output ?? '').slice(0, maxChars), error: v.error });
        return;
      }
      const output = out.trim().slice(0, maxChars);
      const semanticError = agentFailureOutput(output);
      if (code === 0 && !semanticError) finish({ ok: true, latencyMs, output });
      else if (semanticError) finish({ ok: false, latencyMs, output, error: semanticError });
      else finish({ ok: false, latencyMs, output, error: (errOut.trim() || `exited with code ${code}`).slice(0, 300) });
    });
    if (isAgy && child.stdin) {
      child.stdin.on('error', () => { /* child exited early; close/error handler reports failure */ });
      try {
        child.stdin.write(agyUserPayload(prompt));
        child.stdin.end();
      } catch { /* child exited early */ }
    }
  });
}

/** A cheap liveness probe — asks the agent to echo a token. SPENDS a tiny bit of the agent's quota. */
export function pingLocalAgent(id: string, prompt?: string, timeoutMs?: number): Promise<AgentRunResult> {
  return runLocalAgent(id, prompt || 'Reply with exactly the single word: PONG', {
    // A local reasoning model spends tens of seconds "thinking" even on this trivial probe
    // (and can hit finish_reason=length mid-think). A fixed 90s that ignores the env scaler
    // falsely marks a slow-but-alive agent not-live, with no config knob to raise it — while
    // real dispatches (runLocalAgent/localAgentChat) already scale up to 600s. Mirror them:
    // a dedicated PING knob, falling back to the shared dispatch timeout, then 90s.
    timeoutMs: timeoutMs ?? envTimeoutMs('T3MP3ST_LOCAL_AGENT_PING_TIMEOUT_MS', envTimeoutMs('T3MP3ST_LOCAL_AGENT_TIMEOUT_MS', 90000)),
    maxChars: 400,
  });
}

/**
 * Drive a connected agent as the LLM BACKEND for the mission/operator flow — a long-prompt one-shot
 * that returns ONLY the model's reply text (no CLI banner). Claude, Codex, OpenCode, and Oh My Pi feed
 * the prompt via STDIN (robust for long planning prompts); Antigravity feeds it via stream-json STDIN;
 * Codex uses --output-last-message for a clean reply, while Hermes takes the prompt as an arg. Provider
 * keys are stripped so each CLI uses its own login (no API key needed). Throws on non-zero exit / timeout
 * so the LLMBackbone retry/fallback fires.
 */
export function localAgentChat(id: string, prompt: string, opts: { model?: string; timeoutMs?: number; sessionId?: string; fallbackPrompt?: string } = {}): Promise<string> {
  const spec = getSpec(id);
  if (!spec) return Promise.reject(new Error(`unknown local agent: ${id}`));
  // child env: provider keys stripped + HOME pinned to the real agent home (see childEnv).
  const env = agentChildEnv(id);
  const model = opts.model && opts.model !== 'codex-default' && opts.model !== id ? opts.model : undefined;
  const timeoutMs = opts.timeoutMs ?? envTimeoutMs('T3MP3ST_LOCAL_AGENT_TIMEOUT_MS', 600000);

  let args: string[];
  let claudeArgsNoResume: string[] | null = null;
  let viaStdin = true;
  let outFile: string | null = null;
  let workDir: string | null = null;
  let agyCwd: string | undefined;
  const cleanup = () => { if (workDir) { try { rmSync(workDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch { /* noop */ } } };
  let resolvedBin: string;
  try {
    if (id === 'claude') {
      // json (not text): the envelope carries REAL per-call token usage (input/output tokens
      // plus prompt-cache creation/read) that LocalAgentAdapter.chat() parses to drive
      // AgentLoop's token budget check. text mode reports no usage at all.
      claudeArgsNoResume = ['-p', '--output-format', 'json', ...(model ? ['--model', model] : [])];
      // --resume continues a prior Claude Code session (LocalAgentAdapter tracks the id) so the CLI
      // carries the accumulated transcript itself instead of the caller resending it every turn.
      args = opts.sessionId
        ? ['-p', '--output-format', 'json', '--resume', opts.sessionId, ...(model ? ['--model', model] : [])]
        : claudeArgsNoResume;
    } else if (id === 'codex') {
      workDir = mkdtempSync(join(tmpdir(), 't3mp3st-codexllm-'));
      outFile = join(workDir, 'reply.txt');
      args = ['exec', '--ephemeral', '--skip-git-repo-check', '--color', 'never', '--sandbox', 'read-only', '--output-last-message', outFile, ...(model ? ['-m', model] : [])];
    } else if (id === 'opencode') {
      args = ['run', ...(model ? ['--model', model] : [])];
    } else if (id === 'omp') {
      // Piped stdin selects OMP's one-shot print mode. Its own tools stay disabled so the model may
      // request actions through T3MP3ST's text contract while Arsenal remains the execution boundary.
      args = ['--no-tools', ...(model ? ['--model', model] : [])];
    } else if (id === 'antigravity') {
      // stream-json stdin avoids OS argv length limits and returns per-turn usage; --settings denies
      // every executable tool so Arsenal stays the sole execution boundary.
      const agySettings = createAgySettingsFile();
      workDir = agySettings.dir;
      agyCwd = getAgyIsolatedCwd();
      args = agyStreamArgs(agySettings.file, timeoutMs, model);
    } else { // hermes — takes the prompt as an arg
      args = ['-z', prompt, ...(hermesYoloEnabled() ? ['--yolo'] : []), ...(model ? ['-m', model] : [])];
      viaStdin = false;
    }
    resolvedBin = resolveBin(spec.bin) || spec.bin;
  } catch (e) {
    cleanup();
    return Promise.reject(e);
  }

  const runOnce = (argv: string[], promptToSend: string): Promise<string> => new Promise((resolve, reject) => {
    let child: ChildProcess;
    try {
      const spawnOpts: SpawnOptions = {
        env,
        stdio: [viaStdin ? 'pipe' : 'ignore', 'pipe', 'pipe'],
        ...(agyCwd ? { cwd: agyCwd } : {}),
      };
      child = spawnAgent(resolvedBin, argv, spawnOpts);
    } catch (e) {
      cleanup();
      reject(e);
      return;
    }
    const agyParser = id === 'antigravity' ? createAgyStreamParser() : null;
    let out = '';
    let errOut = '';
    let done = false;
    const finish = (fn: () => void) => { if (!done) { done = true; clearTimeout(timer); fn(); } };
    const timer = setTimeout(() => {
      killChildOnTimeout(child);
      finish(() => reject(new Error(`${id} timed out after ${timeoutMs}ms`)));
    }, timeoutMs);
    child.stdout?.setEncoding('utf8');
    child.stderr?.setEncoding('utf8');
    child.stdout?.on('data', (d: string) => {
      if (agyParser) agyParser.push(d);
      else if (out.length < 8_000_000) out += d;
    });
    child.stderr?.on('data', (d: string) => { if (errOut.length < 200_000) errOut += d; });
    child.on('error', (e) => {
      cleanup();
      finish(() => reject(e));
    });
    child.on('close', (code) => {
      if (agyParser) {
        cleanup();
        const v = validateAgyResult(agyParser.finish(), code, errOut, agyParser.diagnosticTail(), 800);
        finish(() => {
          if (v.ok) resolve(JSON.stringify(v.result));
          else reject(new Error(v.error));
        });
        return;
      }
      let content = out.trim();
      if (outFile) { try { content = (readFileSync(outFile, 'utf8').trim() || content); } catch { /* fall back to stdout */ } }
      cleanup();
      finish(() => {
        const semanticError = agentFailureOutput(content);
        if (code === 0 && content && !semanticError) resolve(content);
        else if (semanticError) reject(new Error(semanticError));
        else reject(new Error((errOut.trim() || content || `exited with code ${code}`).slice(0, 800)));
      });
    });
    if (viaStdin && child.stdin) {
      child.stdin.on('error', () => { /* child exited early; close/error handler rejects */ });
      const payload = id === 'antigravity'
        ? agyUserPayload(promptToSend)
        : promptToSend;
      try {
        child.stdin.write(payload);
        child.stdin.end();
      } catch { /* child exited early */ }
    }
  });

  const first = runOnce(args, prompt);
  if (!claudeArgsNoResume || args === claudeArgsNoResume) return first;
  // A resumed Claude session can go stale (CLI storage pruned, different session dir, expired).
  // Confirmed empirically: an unknown/invalid --resume id is a hard, fast failure (nonzero exit,
  // "No conversation found with session ID: ..." on stderr, no JSON on stdout) — the CLI never
  // falls back to a fresh session on its own. Do that fallback here, once, rather than failing
  // the whole task over a stale id. The fresh session has no history, so it MUST get the full
  // transcript (fallbackPrompt), never the delta `prompt` that was sized for the resumed attempt.
  //
  // Only retry for a CONFIRMED stale session (the exact empirical error text above). Any other
  // failure — a network blip, a real auth error, a timeout — propagates as-is instead of silently
  // doubling latency and cost on a retry that would not fix the actual problem (PR #149 review).
  return first.catch((err) => {
    const message = err instanceof Error ? err.message : String(err);
    if (!/no conversation found/i.test(message)) throw err;
    return runOnce(claudeArgsNoResume as string[], opts.fallbackPrompt ?? prompt);
  });
}
