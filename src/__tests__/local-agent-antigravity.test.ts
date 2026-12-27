/**
 * Cross-platform tests for Google Antigravity CLI (`agy`) local-agent integration.
 * Runs on both Windows and POSIX using a fake `agy` shim driven by Node so the real CLI binary
 * and auth state never interfere.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { dirname, join } from 'path';
import {
  createAgyStreamParser,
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
import { readFileSync, writeFileSync } from 'fs';

const args = process.argv.slice(2);
if (args[0] === '--version') {
  console.log('1.6.4');
  process.exit(0);
}
if (args[0] === 'login' && args[1] === '--status') {
  process.exit(process.env.FAKE_AGY_AUTHED === '1' ? 0 : 1);
}

const mode = process.env.FAKE_AGY_MODE || 'ok';
if (mode === 'early-exit-no-stdin') {
  process.stderr.write('invalid startup config');
  process.exit(1);
}

const settingsIdx = args.indexOf('--settings');
const settingsFile = settingsIdx >= 0 ? args[settingsIdx + 1] : '';
if (mode === 'hang' && process.env.FAKE_AGY_MARKER && settingsFile) {
  writeFileSync(process.env.FAKE_AGY_MARKER, settingsFile, 'utf8');
  setTimeout(() => {}, 30000);
} else {
  const settings = settingsFile ? JSON.parse(readFileSync(settingsFile, 'utf8')) : null;
  if (args.includes('--input-format') && args.includes('stream-json')) {
    let stdin = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => { stdin += chunk; });
    process.stdin.on('end', () => {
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
      if (mode === 'no-result') {
        console.log(JSON.stringify({ event: 'init', conversation_id: 'conv-no-result' }));
        console.log(JSON.stringify({ event: 'step_update', step_update: { step_index: 1, text_delta: 'partial' } }));
        process.exit(0);
      }
      if (mode === 'missing-response') {
        console.log(JSON.stringify({ event: 'result', result: { status: 'SUCCESS' } }));
        process.exit(0);
      }
      if (mode === 'whitespace-response') {
        console.log(JSON.stringify({ event: 'result', result: { status: 'SUCCESS', response: '   ' } }));
        process.exit(0);
      }
      if (mode === 'large-stream') {
        console.log(JSON.stringify({ event: 'init', conversation_id: 'conv-large' }));
        const chunkLine = JSON.stringify({
          event: 'step_update',
          step_update: { step_index: 1, state: 'RUNNING', text_delta: 'x'.repeat(2000) },
        }) + '\\n';
        const writeChunks = (remaining) => {
          while (remaining > 0) {
            remaining--;
            if (!process.stdout.write(chunkLine)) {
              process.stdout.once('drain', () => writeChunks(remaining));
              return;
            }
          }
          process.stdout.write(JSON.stringify({
            event: 'result',
            result: { status: 'SUCCESS', conversation_id: 'conv-large', response: 'LARGE_STREAM_OK' },
          }) + '\\n');
        };
        writeChunks(4300); // > 8.6 MB of step_update lines before terminal result
        return;
      }
      const parsedInput = JSON.parse(stdin.trim());
      const leakedEnv = {
        GEMINI_API_KEY: process.env.GEMINI_API_KEY,
        GOOGLE_API_KEY: process.env.GOOGLE_API_KEY,
        GOOGLE_GEMINI_BASE_URL: process.env.GOOGLE_GEMINI_BASE_URL,
      };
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
          response: JSON.stringify({ args, cwd: process.cwd(), settingsFile, settings, parsedInput, leakedEnv }),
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
    console.error('unexpected non-stream-json invocation:', args);
    process.exit(2);
  }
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
  FAKE_AGY_MARKER: process.env.FAKE_AGY_MARKER,
  GEMINI_API_KEY: process.env.GEMINI_API_KEY,
  GOOGLE_API_KEY: process.env.GOOGLE_API_KEY,
  GOOGLE_GEMINI_BASE_URL: process.env.GOOGLE_GEMINI_BASE_URL,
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
  restoreEnvVar('FAKE_AGY_MARKER');
  restoreEnvVar('GEMINI_API_KEY');
  restoreEnvVar('GOOGLE_API_KEY');
  restoreEnvVar('GOOGLE_GEMINI_BASE_URL');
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

  it('does not let a trailing standalone JSON line overwrite an explicit result event', () => {
    const ndjson = [
      JSON.stringify({
        event: 'result',
        result: { status: 'SUCCESS', response: 'real answer', conversation_id: 'c1' },
      }),
      JSON.stringify({ status: 'ok' }),
    ].join('\n');

    expect(extractAntigravityStreamResult(ndjson)).toEqual({
      status: 'SUCCESS',
      response: 'real answer',
      conversation_id: 'c1',
    });
  });

  it('drops an oversized newline-free line (>8MB) and still extracts a subsequent result event', () => {
    const parser = createAgyStreamParser();
    parser.push('x'.repeat(8_500_000));
    parser.push('tail-fragment\n');
    parser.push(JSON.stringify({
      event: 'result',
      result: { status: 'SUCCESS', response: 'AFTER_OVERSIZED_LINE', conversation_id: 'c-cap' },
    }) + '\n');

    expect(parser.finish()).toEqual({
      status: 'SUCCESS',
      response: 'AFTER_OVERSIZED_LINE',
      conversation_id: 'c-cap',
    });
    expect(parser.diagnosticTail().length).toBeLessThanOrEqual(4000);
    expect(parser.diagnosticTail()).toContain('tail-fragment');

    const singleChunkParser = createAgyStreamParser();
    singleChunkParser.push(
      'y'.repeat(8_200_000) + '\n' +
      JSON.stringify({
        event: 'result',
        result: { status: 'SUCCESS', response: 'SINGLE_CHUNK_OK' },
      }) + '\n',
    );
    expect(singleChunkParser.finish()).toEqual({
      status: 'SUCCESS',
      response: 'SINGLE_CHUNK_OK',
    });
    expect(singleChunkParser.diagnosticTail().length).toBeLessThanOrEqual(4000);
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

  it('runs one-shot dispatch via stream-json stdin with isolated cwd, stripped Gemini env, strict deny-all settings, and temp-dir cleanup', async () => {
    setupFakeAgy();
    process.env.GEMINI_API_KEY = 'should-be-stripped';
    process.env.GOOGLE_API_KEY = 'should-be-stripped';
    process.env.GOOGLE_GEMINI_BASE_URL = 'https://example.invalid';

    const res = await runLocalAgent('antigravity', 'Reply with: "OK HELLO"', {
      model: 'gemini-4-neon-high',
      timeoutMs: 8000,
      maxChars: 10_000,
    });
    expect(res.ok).toBe(true);
    const payload = JSON.parse(res.output) as {
      args: string[];
      cwd: string;
      settingsFile: string;
      settings: { agentMode: string; toolPermission: string; disableSlashCommands: boolean; permissions: { deny: string[] } };
      parsedInput: { event: string; message: { content: string } };
      leakedEnv: Record<string, string | undefined>;
    };
    expect(payload.args).toEqual(expect.arrayContaining([
      '--input-format', 'stream-json',
      '--output-format', 'stream-json',
      '--disable-slash-commands',
      '--settings', payload.settingsFile,
      '--print-timeout', '8s',
      '--model', 'gemini-4-neon-high',
    ]));
    expect(payload.args).not.toContain('-p');
    expect(payload.cwd).toBe(join(tmpdir(), 't3mp3st-agy-cwd'));
    expect(payload.cwd).not.toBe(dirname(payload.settingsFile));
    expect(payload.cwd).not.toBe(process.cwd());
    expect(payload.parsedInput).toEqual({
      event: 'user',
      message: { content: 'Reply with: "OK HELLO"' },
    });
    expect(payload.leakedEnv).toEqual({});
    expect(payload.settings).toEqual({
      agentMode: '',
      toolPermission: 'strict',
      disableSlashCommands: true,
      permissions: { deny: EXPECTED_DENY_RULES },
    });
    expect(existsSync(dirname(payload.settingsFile))).toBe(false);
  });

  it('passes flag-like and >35KB prompts safely over stdin in runLocalAgent', async () => {
    setupFakeAgy();
    const cases = [
      '--help',
      '--dangerously-skip-permissions',
      'a'.repeat(40_000),
    ];
    for (const prompt of cases) {
      const res = await runLocalAgent('antigravity', prompt, { timeoutMs: 8000, maxChars: 100_000 });
      expect(res.ok).toBe(true);
      const payload = JSON.parse(res.output) as {
        args: string[];
        parsedInput: { event: string; message: { content: string } };
        settingsFile: string;
      };
      expect(payload.parsedInput).toEqual({ event: 'user', message: { content: prompt } });
      expect(payload.args).not.toContain(prompt);
      expect(existsSync(dirname(payload.settingsFile))).toBe(false);
    }
  });

  it('does not expose <prompt> HTML tags in antigravity invokeHint', async () => {
    setupFakeAgy();
    process.env.FAKE_AGY_AUTHED = '1';
    const agent = (await detectLocalAgents()).find((a) => a.id === 'antigravity');
    expect(agent?.invokeHint).toBe('agy --input-format stream-json --output-format stream-json (internal tools denied by T3MP3ST)');
  });

  it('streams NDJSON prompts in localAgentChat with isolated cwd, --print-timeout, strict deny-all settings, and cleans up temp dir', async () => {
    setupFakeAgy();
    process.env.FAKE_AGY_MODE = 'ok';
    process.env.GEMINI_API_KEY = 'should-be-stripped';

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
      cwd: string;
      settingsFile: string;
      settings: { toolPermission: string; disableSlashCommands: boolean; permissions: { deny: string[] } };
      parsedInput: { event: string; message: { content: string } };
      leakedEnv: Record<string, string | undefined>;
    };
    expect(payload.args).toEqual(expect.arrayContaining([
      '--input-format', 'stream-json',
      '--output-format', 'stream-json',
      '--disable-slash-commands',
      '--settings', payload.settingsFile,
      '--print-timeout', '8s',
      '--model', 'gemini-4-neon-high',
    ]));
    expect(payload.cwd).toBe(join(tmpdir(), 't3mp3st-agy-cwd'));
    expect(payload.cwd).not.toBe(dirname(payload.settingsFile));
    expect(payload.cwd).not.toBe(process.cwd());
    expect(payload.leakedEnv).toEqual({});
    expect(payload.settings.toolPermission).toBe('strict');
    expect(payload.settings.disableSlashCommands).toBe(true);
    expect(payload.settings.permissions.deny).toEqual(EXPECTED_DENY_RULES);
    expect(payload.parsedInput).toEqual({
      event: 'user',
      message: { content: 'long planning prompt' },
    });
    expect(existsSync(dirname(payload.settingsFile))).toBe(false);
  });

  it('handles early exit without draining stdin on a ~512KB prompt without crashing', async () => {
    setupFakeAgy();
    process.env.FAKE_AGY_MODE = 'early-exit-no-stdin';
    const bigPrompt = 'Z'.repeat(512 * 1024);

    const runRes = await runLocalAgent('antigravity', bigPrompt, { timeoutMs: 8000 });
    expect(runRes.ok).toBe(false);
    expect(runRes.error).toMatch(/invalid startup config|without a terminal result event/i);

    await expect(localAgentChat('antigravity', bigPrompt, {
      timeoutMs: 8000,
    })).rejects.toThrow(/invalid startup config|without a terminal result event/i);
  });

  it('extracts the terminal result event even after >8MB of step_update lines', async () => {
    setupFakeAgy();
    process.env.FAKE_AGY_MODE = 'large-stream';

    const raw = await localAgentChat('antigravity', 'stream a lot', { timeoutMs: 15000 });
    expect(JSON.parse(raw)).toMatchObject({
      status: 'SUCCESS',
      response: 'LARGE_STREAM_OK',
    });
  });

  it('fails cleanly when agy exits 0 without a terminal result event', async () => {
    setupFakeAgy();
    process.env.FAKE_AGY_MODE = 'no-result';

    const runRes = await runLocalAgent('antigravity', 'prompt', { timeoutMs: 8000 });
    expect(runRes.ok).toBe(false);
    expect(runRes.error).toMatch(/antigravity exited without a terminal result event/i);

    await expect(localAgentChat('antigravity', 'prompt', {
      timeoutMs: 8000,
    })).rejects.toThrow(/antigravity exited without a terminal result event/i);
  });

  it('fails cleanly when status SUCCESS has missing or whitespace-only response', async () => {
    setupFakeAgy();

    for (const mode of ['missing-response', 'whitespace-response']) {
      process.env.FAKE_AGY_MODE = mode;
      const runRes = await runLocalAgent('antigravity', 'prompt', { timeoutMs: 8000 });
      expect(runRes.ok).toBe(false);
      expect(runRes.error).toMatch(/empty response/i);

      await expect(localAgentChat('antigravity', 'prompt', {
        timeoutMs: 8000,
      })).rejects.toThrow(/empty response/i);
    }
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

  it('cleans up the temp settings dir after timeout once child exits', async () => {
    setupFakeAgy();
    const markerDir = mkdtempSync(join(tmpdir(), 't3mp3st-agy-marker-'));
    tmpDirs.push(markerDir);
    const markerFile = join(markerDir, 'settings-path.txt');
    process.env.FAKE_AGY_MODE = 'hang';
    process.env.FAKE_AGY_MARKER = markerFile;

    await expect(localAgentChat('antigravity', 'wait forever', {
      timeoutMs: 600,
    })).rejects.toThrow(/timed out after 600ms/i);

    const settingsFile = existsSync(markerFile) ? readFileSync(markerFile, 'utf8').trim() : '';
    if (settingsFile) {
      const settingsDir = dirname(settingsFile);
      const deadline = Date.now() + 5000;
      while (existsSync(settingsDir) && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 50));
      }
      expect(existsSync(settingsDir)).toBe(false);
    }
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
