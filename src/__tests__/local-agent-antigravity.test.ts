/**
 * Cross-platform tests for Google Antigravity CLI (`agy`) local-agent integration.
 * Runs on both Windows and POSIX using a fake `agy` shim driven by Node so the real CLI binary
 * and auth state never interfere.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { dirname, join } from 'path';
import {
  detectLocalAgents,
  extractAntigravityStreamResult,
  localAgentChat,
  resolveBin,
  runLocalAgent,
} from '../agent/local-agents.js';

const EXPECTED_DENY_RULES = [
  'read_file(*)',
  'write_file(*)',
  'read_url(*)',
  'execute_url(*)',
  'command(*)',
  'unsandboxed(*)',
  'mcp(*)',
];

const MOCK_AGY_SCRIPT = `
import { readFileSync } from 'fs';

const args = process.argv.slice(2);
if (args[0] === '--version') {
  console.log('1.6.4');
  process.exit(0);
}
if (args[0] === 'login' && args[1] === '--status') {
  process.exit(process.env.FAKE_AGY_AUTHED === '1' ? 0 : 1);
}

const settingsIdx = args.indexOf('--settings');
const settingsFile = settingsIdx >= 0 ? args[settingsIdx + 1] : '';
const settings = settingsFile ? JSON.parse(readFileSync(settingsFile, 'utf8')) : null;

if (args.includes('--input-format') && args.includes('stream-json')) {
  let stdin = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => { stdin += chunk; });
  process.stdin.on('end', () => {
    const mode = process.env.FAKE_AGY_MODE || 'ok';
    if (mode === 'error') {
      console.log(JSON.stringify({
        event: 'result',
        result: { status: 'ERROR', response: '', error: 'unknown model slug' },
      }));
      process.exit(1);
    }
    if (mode === 'semantic-error') {
      console.log(JSON.stringify({
        event: 'result',
        result: { status: 'SUCCESS', response: 'API call failed: quota exceeded' },
      }));
      process.exit(0);
    }
    const parsedInput = JSON.parse(stdin.trim());
    console.log(JSON.stringify({
      event: 'init',
      conversation_id: 'conv-test-1',
      init: { permission_mode: 'strict' },
    }));
    console.log(JSON.stringify({
      event: 'step_update',
      step_update: { step_index: 1, state: 'DONE', step_type: 'agent_response', text_delta: 'PONG' },
    }));
    console.log(JSON.stringify({
      event: 'result',
      result: {
        status: 'SUCCESS',
        conversation_id: 'conv-test-1',
        response: JSON.stringify({ args, settingsFile, settings, parsedInput }),
        usage: {
          input_tokens: 120,
          output_tokens: 8,
          thinking_tokens: 3,
          cache_read_tokens: 40,
          total_tokens: 128,
        },
      },
    }));
  });
} else {
  console.log(JSON.stringify({ args, settingsFile, settings }));
}
`;

const tmpDirs: string[] = [];
const savedEnv = {
  PATH: process.env.PATH,
  LOCALAPPDATA: process.env.LOCALAPPDATA,
  T3MP3ST_AGENT_HOME: process.env.T3MP3ST_AGENT_HOME,
  T3MP3ST_DISABLE_LOCAL_AGENTS: process.env.T3MP3ST_DISABLE_LOCAL_AGENTS,
  FAKE_AGY_AUTHED: process.env.FAKE_AGY_AUTHED,
  FAKE_AGY_MODE: process.env.FAKE_AGY_MODE,
};

function restoreEnvVar(name: keyof typeof savedEnv): void {
  const value = savedEnv[name];
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}

function setupFakeAgy(): { home: string; binDir: string } {
  const root = mkdtempSync(join(tmpdir(), 't3mp3st-agy-test-'));
  tmpDirs.push(root);
  const home = join(root, 'home');
  const localData = join(root, 'localappdata');
  const binDir = join(root, 'bin');
  mkdirSync(home, { recursive: true });
  mkdirSync(localData, { recursive: true });
  mkdirSync(binDir, { recursive: true });

  const mockScript = join(root, 'agy-mock.mjs');
  writeFileSync(mockScript, MOCK_AGY_SCRIPT, 'utf8');

  if (process.platform === 'win32') {
    const cmdPath = join(binDir, 'agy.cmd');
    writeFileSync(cmdPath, `@echo off\r\n"${process.execPath}" "${mockScript}" %*\r\n`, 'utf8');
    const sysRoot = process.env.SystemRoot || 'C:\\Windows';
    process.env.PATH = `${binDir};${join(sysRoot, 'System32')}`;
  } else {
    const shPath = join(binDir, 'agy');
    writeFileSync(shPath, `#!/bin/sh\nexec "${process.execPath}" "${mockScript}" "$@"\n`, { mode: 0o755 });
    process.env.PATH = `${binDir}:/usr/bin:/bin`;
  }

  process.env.LOCALAPPDATA = localData;
  process.env.T3MP3ST_AGENT_HOME = home;
  delete process.env.T3MP3ST_DISABLE_LOCAL_AGENTS;
  return { home, binDir };
}

afterEach(() => {
  restoreEnvVar('PATH');
  restoreEnvVar('LOCALAPPDATA');
  restoreEnvVar('T3MP3ST_AGENT_HOME');
  restoreEnvVar('T3MP3ST_DISABLE_LOCAL_AGENTS');
  restoreEnvVar('FAKE_AGY_AUTHED');
  restoreEnvVar('FAKE_AGY_MODE');
  for (const d of tmpDirs.splice(0)) {
    try { rmSync(d, { recursive: true, force: true }); } catch { /* noop */ }
  }
});

describe('extractAntigravityStreamResult', () => {
  it('extracts the terminal result event from multi-line NDJSON', () => {
    const ndjson = [
      'warning: harmless diagnostic line',
      JSON.stringify({ event: 'init', conversation_id: 'c1', init: { permission_mode: 'strict' } }),
      JSON.stringify({ event: 'step_update', step_update: { step_index: 0, state: 'DONE' } }),
      JSON.stringify({
        event: 'result',
        result: {
          status: 'SUCCESS',
          response: 'PONG\n',
          conversation_id: 'c1',
          usage: { input_tokens: 10, output_tokens: 2, total_tokens: 12 },
        },
      }),
    ].join('\n');

    expect(extractAntigravityStreamResult(ndjson)).toEqual({
      status: 'SUCCESS',
      response: 'PONG\n',
      conversation_id: 'c1',
      usage: { input_tokens: 10, output_tokens: 2, total_tokens: 12 },
    });
  });

  it('extracts ERROR status results', () => {
    const ndjson = JSON.stringify({
      event: 'result',
      result: { status: 'ERROR', response: '', error: 'model not found' },
    });
    expect(extractAntigravityStreamResult(ndjson)).toEqual({
      status: 'ERROR',
      response: '',
      error: 'model not found',
    });
  });

  it('falls back to standalone JSON result envelopes', () => {
    const json = JSON.stringify({ status: 'SUCCESS', response: 'standalone ok' });
    expect(extractAntigravityStreamResult(json)).toEqual({
      status: 'SUCCESS',
      response: 'standalone ok',
    });
  });

  it('returns null for non-JSON plain text', () => {
    expect(extractAntigravityStreamResult('plain text without envelope')).toBeNull();
  });
});

describe('Antigravity CLI local-agent connector', () => {
  it('reports authed/ready only when `agy login --status` exits 0', async () => {
    setupFakeAgy();

    process.env.FAKE_AGY_AUTHED = '1';
    const authed = (await detectLocalAgents()).find((a) => a.id === 'antigravity');
    expect(authed).toMatchObject({
      id: 'antigravity',
      label: 'Antigravity',
      vendor: 'Google',
      bin: 'agy',
      installed: true,
      authed: true,
      authMethod: 'cli-status',
      ready: true,
      version: '1.6.4',
    });

    process.env.FAKE_AGY_AUTHED = '0';
    const unauthed = (await detectLocalAgents()).find((a) => a.id === 'antigravity');
    expect(unauthed).toMatchObject({
      id: 'antigravity',
      installed: true,
      authed: false,
      ready: false,
      version: '1.6.4',
    });
  });

  it('runs one-shot dispatch with strict deny-all settings and cleans up temp dir', async () => {
    setupFakeAgy();

    // Use a whitespace-free prompt so the Windows `.cmd` test shim (spawned with shell:true)
    // preserves it as one argv token; the real `agy.exe` runs with shell:false.
    const res = await runLocalAgent('antigravity', 'hello', {
      model: 'gemini-4-neon-high',
      timeoutMs: 8000,
    });
    expect(res.ok).toBe(true);
    const payload = JSON.parse(res.output) as {
      args: string[];
      settingsFile: string;
      settings: { agentMode: string; toolPermission: string; disableSlashCommands: boolean; permissions: { deny: string[] } };
    };
    expect(payload.args).toContain('-p');
    expect(payload.args).toContain('hello');
    expect(payload.args).toContain('--output-format');
    expect(payload.args).toContain('text');
    expect(payload.args).toContain('--disable-slash-commands');
    expect(payload.args).toContain('--model');
    expect(payload.args).toContain('gemini-4-neon-high');
    expect(payload.settings).toEqual({
      agentMode: '',
      toolPermission: 'strict',
      disableSlashCommands: true,
      permissions: { deny: EXPECTED_DENY_RULES },
    });
    expect(existsSync(dirname(payload.settingsFile))).toBe(false);
  });

  it('streams NDJSON prompts in localAgentChat with strict deny-all settings and cleans up temp dir', async () => {
    setupFakeAgy();
    process.env.FAKE_AGY_MODE = 'ok';

    const raw = await localAgentChat('antigravity', 'long planning prompt', {
      model: 'gemini-4-neon-high',
      timeoutMs: 8000,
    });
    const result = JSON.parse(raw) as {
      status: string;
      response: string;
      usage: { input_tokens: number; output_tokens: number; total_tokens: number };
    };
    expect(result.status).toBe('SUCCESS');
    expect(result.usage).toMatchObject({ input_tokens: 120, output_tokens: 8, total_tokens: 128 });

    const payload = JSON.parse(result.response) as {
      args: string[];
      settingsFile: string;
      settings: { toolPermission: string; disableSlashCommands: boolean; permissions: { deny: string[] } };
      parsedInput: { event: string; message: { content: string } };
    };
    expect(payload.args).toEqual(expect.arrayContaining([
      '--input-format', 'stream-json',
      '--output-format', 'stream-json',
      '--disable-slash-commands',
      '--settings', payload.settingsFile,
      '--model', 'gemini-4-neon-high',
    ]));
    expect(payload.settings.toolPermission).toBe('strict');
    expect(payload.settings.disableSlashCommands).toBe(true);
    expect(payload.settings.permissions.deny).toEqual(EXPECTED_DENY_RULES);
    expect(payload.parsedInput).toEqual({
      event: 'user',
      message: { content: 'long planning prompt' },
    });
    expect(existsSync(dirname(payload.settingsFile))).toBe(false);
  });

  it('rejects cleanly when Antigravity returns status ERROR', async () => {
    setupFakeAgy();
    process.env.FAKE_AGY_MODE = 'error';

    await expect(localAgentChat('antigravity', 'prompt', {
      model: 'bad-model',
      timeoutMs: 8000,
    })).rejects.toThrow(/unknown model slug/);
  });

  it('rejects cleanly on semantic failure output inside SUCCESS response', async () => {
    setupFakeAgy();
    process.env.FAKE_AGY_MODE = 'semantic-error';

    await expect(localAgentChat('antigravity', 'prompt', {
      timeoutMs: 8000,
    })).rejects.toThrow(/API call failed/i);
  });

  it.runIf(process.platform === 'win32')('resolves agy.exe from LOCALAPPDATA fallback on Windows when absent from PATH', () => {
    const root = mkdtempSync(join(tmpdir(), 't3mp3st-agy-win-'));
    tmpDirs.push(root);
    const agyDir = join(root, 'agy', 'bin');
    mkdirSync(agyDir, { recursive: true });
    const exePath = join(agyDir, 'agy.exe');
    writeFileSync(exePath, 'placeholder', 'utf8');

    const sysRoot = process.env.SystemRoot || 'C:\\Windows';
    process.env.PATH = join(sysRoot, 'System32');
    process.env.LOCALAPPDATA = root;

    expect(resolveBin('agy')).toBe(exePath);
  });
});
