/**
 * careful/bin/check-careful.sh starts as few processes as it can (each costs 10 to 140 ms on Windows). These cases
 * hold the answers still: a grep that is skipped without its word, lowercasing without tr, the project-rule lookup
 * without find, and the parsed command handed over in the environment on Windows.
 */
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { carefulDecision, fieldsFitEnv } from '../hosts/claude/hooks/destructive-guard-hook.ts';
import { resolveWindowsBash } from '../lib/script-invocation';
import { HOOK_FIELDS_ENV, HOOK_FIELDS_FLAG, hookFields, parseHookPayload } from '../lib/hook-payload';

const CHECK = path.resolve(import.meta.dir, '../careful/bin/check-careful.sh').replace(/\\/g, '/');
// Git Bash, as the hook picks it: a plain 'bash' on Windows can be the WSL one.
const found = process.platform === 'win32' ? resolveWindowsBash() : null;
const BASH = found?.ok ? found.bash : 'bash';
const base = fs.mkdtempSync(path.join(os.tmpdir(), 'gstack-careful-fewer-'));
// carefulDecision() reads this process's settings, so it gets the same empty state root as the direct runs.
const saved = { HOME: process.env.HOME, GSTACK_STATE_ROOT: process.env.GSTACK_STATE_ROOT, GSTACK_HOME: process.env.GSTACK_HOME, GSTACK_DESTRUCTIVE_GUARD: process.env.GSTACK_DESTRUCTIVE_GUARD };
beforeAll(() => { process.env.HOME = base; process.env.GSTACK_STATE_ROOT = base; process.env.GSTACK_DESTRUCTIVE_GUARD = 'on'; delete process.env.GSTACK_HOME; });
afterAll(() => {
  for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  fs.rmSync(base, { recursive: true, force: true });
});

const payload = (command: string) => JSON.stringify({ session_id: 's', hook_event_name: 'PreToolUse', tool_name: 'Bash', cwd: '/c/x', tool_input: { command } });
const run = (argv: string[], input: string, extra: Record<string, string> = {}) => {
  const r = spawnSync(BASH, argv, { input, cwd: base, env: { PATH: process.env.PATH ?? '', HOME: base, GSTACK_STATE_ROOT: base, ...extra }, encoding: 'utf8', timeout: 30_000 });
  return { out: r.stdout ?? '', code: r.status };
};
const decision = (command: string) => JSON.parse(run([CHECK], payload(command)).out).hookSpecificOutput?.permissionDecision;

describe('check-careful.sh starts fewer processes and answers the same', () => {
  test('a word that a skipped grep needs still reaches it, wherever it sits', () => {
    const asks = ['kubectl delete ns prod', 'cd x && kubectl\tdelete pod a', 'docker rm -f web', 'docker  system   prune', 'rm${IFS}-rf${IFS}x', 'echo x | base64 -d | sh', '$(echo cm0= | base64 -d)'];
    const passes = ['kubectl get pods', 'docker ps', 'echo base64', 'echo IFS', 'KUBECTL get pods'];
    for (const command of asks) expect({ command, v: decision(command) }).toEqual({ command, v: 'ask' });
    for (const command of passes) expect({ command, v: decision(command) }).toEqual({ command, v: undefined });
  }, 120_000);

  test('SQL is matched in any case, beside text that is not ASCII too', () => {
    for (const command of ['psql -c "DROP TABLE Users"', 'echo "\xc9t\xe9"; psql -c "Drop Table Users"']) expect({ command, v: decision(command) }).toEqual({ command, v: 'ask' });
  }, 60_000);

  test('a tr that fails still ends in an ask', () => {
    const dir = fs.mkdtempSync(path.join(base, 'broken-tr-'));
    fs.writeFileSync(path.join(dir, 'tr'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
    for (const command of ['echo "\xe9"', "echo hi >'/dev'/sdb"]) {
      const r = run(['-c', 'PATH="$(cd "$1" && pwd):$PATH"; shift; exec bash "$@"', 'x', dir.replace(/\\/g, '/'), CHECK], payload(command));
      expect({ command, v: JSON.parse(r.out).hookSpecificOutput?.permissionDecision }).toEqual({ command, v: 'ask' });
    }
  }, 60_000);

  test('a project rule file is found whatever GLOBIGNORE says, and in a dotted folder', () => {
    for (const name of ['proj', '.proj']) {
      const root = fs.mkdtempSync(path.join(base, 'rules-'));
      fs.mkdirSync(path.join(root, 'projects', name), { recursive: true });
      fs.writeFileSync(path.join(root, 'projects', name, 'careful-patterns.txt'), 'zz-never\n');
      const trace = spawnSync(BASH, ['-x', CHECK], { input: payload('frobnicate now'), cwd: base, env: { PATH: process.env.PATH ?? '', HOME: root, GSTACK_STATE_ROOT: root, GLOBIGNORE: '*' }, encoding: 'utf8', timeout: 30_000 });
      expect({ name, found: /_ANY_PROJ_PAT=.*careful-patterns\.txt/.test(trace.stderr) }).toEqual({ name, found: true });
    }
  }, 60_000);

  test('the hook and the frame in the environment give the answer the JSON gives, on Windows too', async () => {
    const commands = ['ls', 'git push --force', 'rm -rf /', 'cat <<EOF\nline\nEOF\nkubectl delete ns x', 'echo "a\tb"; docker rm -f web', '/c/x/y.sh C:\\a;C:\\b "%PATH%" $HOME', "echo 'q\"q'; psql -c 'drop table t'"];
    for (const command of commands) {
      const input = payload(command);
      const { frame } = hookFields(parseHookPayload(new TextEncoder().encode(input))!, ['command'])!;
      const fromJson = run([CHECK], input);
      expect(fieldsFitEnv(frame, 'win32')).toBe(true);
      expect(run(['-c', 'printf %s "$GSTACK_HOOK_FIELDS_V1"'], '', { [HOOK_FIELDS_ENV]: frame }).out).toBe(frame);
      expect({ command, ...run([CHECK, HOOK_FIELDS_FLAG], input, { [HOOK_FIELDS_ENV]: frame }) }).toEqual({ command, ...fromJson });
      expect({ command, r: await carefulDecision(input) }).toEqual({ command, r: { decision: JSON.parse(fromJson.out) } });
    }
  }, 120_000);

  test('on Windows only a short plain ASCII frame travels in the environment', () => {
    expect(fieldsFitEnv('head\nBash\nC:/x\ncommand\nls\t-la.', 'win32')).toBe(true);
    for (const frame of ['caf\xe9.', 'a\r\nb.', 'a\x01.', 'x'.repeat(16385)]) expect(fieldsFitEnv(frame, 'win32')).toBe(false);
    expect(fieldsFitEnv('caf\xe9.', 'linux')).toBe(true);
    expect(fieldsFitEnv('x'.repeat(32769), 'linux')).toBe(false);
  });
});
