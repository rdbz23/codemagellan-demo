/** What git knows: hotspots, files that change together, owners, blame. Repo config that could run commands is disabled on every call. */
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import ignoreFactory from 'ignore';
import { resolveExecutable, safeReadFile } from './safety.js';

/**
 * Git intelligence. Every call uses execFileSync with an argument array (no shell),
 * so repo content can never be interpreted as a command.
 */
const GIT_OPTS = (root: string, maxBuffer: number) =>
  ({ cwd: root, encoding: 'utf8' as const, maxBuffer, stdio: ['ignore', 'pipe', 'ignore'] as ['ignore', 'pipe', 'ignore'], windowsHide: true });

/** Fixed settings that make git run commands, always overridden. */
const FIXED_OVERRIDES = ['-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false', '-c', 'core.hooksPath=',
  '-c', 'diff.external=', '-c', 'core.pager=cat', '-c', 'log.showSignature=false'];

/** A partial clone fetches missing files by itself, with a program its config names: allow no transport at all. */
const NO_FETCH = { GIT_NO_LAZY_FETCH: '1', GIT_ALLOW_PROTOCOL: 'none' };

/** Keys a repo can point at any command: drivers (through .gitattributes) and, from git 2.54, hooks. */
const DRIVER_KEY = /^(filter\.[^\n]*\.(clean|smudge|process)|diff\.[^\n]*\.(command|textconv)|hook\.[^\n]*\.event)$/i;
const driverOverrides = new Map<string, string[]>();

/**
 * A repository's .git/config + .gitattributes can declare filter drivers (clean/smudge/process,
 * run by `git blame`/`git diff` on working-tree files) and diff drivers (command/textconv). Their
 * names are arbitrary, so they are discovered by READING the config (`git config` never runs them)
 * and each one is overridden with an empty value, which disables it.
 */
function discoverDriverOverrides(root: string): string[] {
  const cached = driverOverrides.get(root);
  if (cached) return cached;
  // Listed in full and sorted here: on macOS, `--get-regexp` skips a name that is not UTF-8. A config that can't be read in full throws.
  const listing = execFileSync(resolveExecutable('git'), [...FIXED_OVERRIDES, 'config', '--null', '--list'], GIT_OPTS(root, 4 * 1024 * 1024));
  const out: string[] = [];
  for (const entry of listing.split('\0')) {
    const key = entry.split('\n')[0];
    if (!DRIVER_KEY.test(key)) continue;
    // `-c` cuts at the first "=", and bytes that are not UTF-8 are lost: such a name can't be overridden, so git is not used on this repo.
    if (/[=\uFFFD]/.test(key)) throw new Error('unsafe driver name in the git config');
    out.push('-c', `${key}=`);
    const filter = key.match(/^filter\.(.*)\.(clean|smudge|process)$/i);
    if (filter) out.push('-c', `filter.${filter[1]}.required=false`);
  }
  driverOverrides.set(root, out);
  return out;
}

function git(root: string, args: string[], maxBuffer = 64 * 1024 * 1024, env?: Record<string, string>): string {
  // Absolute path from PATH: a repo can never plant its own git.exe (see safety.ts).
  // A repo may also ship its own .git/config: neutralise every setting that executes commands.
  const hardened = [...FIXED_OVERRIDES, ...discoverDriverOverrides(root), ...args];
  return execFileSync(resolveExecutable('git'), hardened, { ...GIT_OPTS(root, maxBuffer), env: { ...process.env, ...NO_FETCH, ...env } });
}

function isGitRepo(root: string): boolean {
  try { return git(root, ['rev-parse', '--is-inside-work-tree']).trim() === 'true'; } catch { return false; }
}

export interface Commit { hash: string; author: string; date: string; subject: string; files: string[] }

export function gitLog(root: string, opts: { max?: number; since?: string; paths?: string[] } = {}): Commit[] {
  if (!isGitRepo(root)) return [];
  // --no-renames: rename detection reads file contents, which a partial clone would fetch over the network.
  const args = ['log', '--no-merges', '--no-renames', '--name-only', '--format=%x1e%H%x1f%an%x1f%aI%x1f%s', '-n', String(opts.max ?? 2000)];
  if (opts.since) args.push(`--since=${opts.since}`);
  if (opts.paths?.length) args.push('--', ...opts.paths);
  let out: string;
  try { out = git(root, args); } catch { return []; }
  const commits: Commit[] = [];
  for (const chunk of out.split('\x1e')) {
    if (!chunk.trim()) continue;
    const [head, ...rest] = chunk.split('\n');
    const [hash, author, date, subject] = head.split('\x1f');
    commits.push({ hash, author, date, subject, files: rest.map((l) => l.trim()).filter(Boolean) });
  }
  return commits;
}

export interface Hotspot { path: string; changes: number; authors: number; lastChange: string }

/** Files that change most often — where bugs and complexity concentrate. */
export function hotspots(commits: Commit[], known: Set<string>, limit = 15): Hotspot[] {
  const m = new Map<string, { changes: number; authors: Set<string>; last: string }>();
  for (const c of commits) {
    for (const f of c.files) {
      if (!known.has(f)) continue;
      const e = m.get(f) ?? { changes: 0, authors: new Set(), last: c.date };
      e.changes++; e.authors.add(c.author);
      if (c.date > e.last) e.last = c.date;
      m.set(f, e);
    }
  }
  // Files touched once are noise, not hotspots.
  return [...m.entries()].map(([path, e]) => ({ path, changes: e.changes, authors: e.authors.size, lastChange: e.last.slice(0, 10) }))
    .filter((h) => h.changes >= 2).sort((a, b) => b.changes - a.changes || a.path.localeCompare(b.path)).slice(0, limit);
}

export interface CoChange { a: string; b: string; together: number; confidence: number }

/**
 * Temporal coupling: "when A changes, B changes X% of the time".
 * Large commits (> maxFiles) are skipped as noise (formatting, renames).
 */
export function coChanges(commits: Commit[], known: Set<string>, opts: { minTogether?: number; maxFiles?: number } = {}): CoChange[] {
  const minTogether = opts.minTogether ?? 3;
  const maxFiles = opts.maxFiles ?? 25;
  const count = new Map<string, number>();
  const pair = new Map<string, number>();
  for (const c of commits) {
    const fs = [...new Set(c.files.filter((f) => known.has(f)))].sort();
    if (fs.length < 1 || fs.length > maxFiles) continue;
    for (const f of fs) count.set(f, (count.get(f) ?? 0) + 1);
    for (let i = 0; i < fs.length; i++) for (let j = i + 1; j < fs.length; j++) {
      const k = fs[i] + '\0' + fs[j];
      pair.set(k, (pair.get(k) ?? 0) + 1);
    }
  }
  const out: CoChange[] = [];
  for (const [k, n] of pair) {
    if (n < minTogether) continue;
    const [a, b] = k.split('\0');
    out.push({ a, b, together: n, confidence: n / count.get(a)! });
    out.push({ a: b, b: a, together: n, confidence: n / count.get(b)! });
  }
  return out.sort((x, y) => y.confidence - x.confidence || y.together - x.together);
}

/** CODEOWNERS rules, last match wins (GitHub semantics). */
export function codeOwners(root: string): (path: string) => string[] {
  const candidates = ['CODEOWNERS', '.github/CODEOWNERS', 'docs/CODEOWNERS'];
  const text = candidates.map((c) => safeReadFile(root, c)).find((t) => t !== undefined);
  if (!text) return () => [];
  const rules = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'))
    .map((l) => { const [pattern, ...owners] = l.split(/\s+/); return { ig: ignoreFactory().add(pattern), owners }; });
  return (path: string) => {
    let owners: string[] = [];
    for (const r of rules) if (r.ig.ignores(path)) owners = r.owners;
    return owners;
  };
}

/** Top authors of a path from history (fallback ownership). */
export function topAuthors(commits: Commit[], path: string, limit = 3): Array<{ author: string; commits: number }> {
  const m = new Map<string, number>();
  for (const c of commits) if (c.files.some((f) => f === path || f.startsWith(path.endsWith('/') ? path : path + '/'))) {
    m.set(c.author, (m.get(c.author) ?? 0) + 1);
  }
  return [...m.entries()].map(([author, commits]) => ({ author, commits })).sort((a, b) => b.commits - a.commits).slice(0, limit);
}

export interface WhyResult {
  path: string; line: number; commit: string; author: string; date: string; summary: string;
  message: string; references: string[]; url?: string;
}

/** "Why does this line exist?" — blame → commit → PR/issue references. */
export function why(root: string, path: string, line: number): WhyResult | null {
  if (!isGitRepo(root)) return null;
  if (path.startsWith('-') || path.includes('\0')) return null;
  let porcelain: string;
  try { porcelain = git(root, ['blame', '--no-textconv', '--porcelain', '-L', `${line},${line}`, '--', path]); } catch { return null; }
  const hash = porcelain.split(' ')[0];
  if (!/^[0-9a-f]{40}$/.test(hash) || /^0+$/.test(hash)) {
    return { path, line, commit: 'uncommitted', author: '', date: '', summary: 'Not committed yet', message: '', references: [] };
  }
  const get = (k: string) => porcelain.match(new RegExp(`^${k} (.*)$`, 'm'))?.[1] ?? '';
  const message = (() => { try { return git(root, ['log', '-1', '--format=%B', hash]).trim(); } catch { return ''; } })();
  const refs = new Set<string>();
  for (const m of message.matchAll(/(?:^|[\s(])(#\d+)\b/g)) refs.add(m[1]);
  for (const m of message.matchAll(/\b([A-Z][A-Z0-9]+-\d+)\b/g)) refs.add(m[1]);
  for (const m of message.matchAll(/https?:\/\/\S+/g)) refs.add(m[0]);
  const remote = remoteWebUrl(root);
  const time = Number(get('author-time'));
  return {
    path, line, commit: hash, author: get('author'), date: time ? new Date(time * 1000).toISOString().slice(0, 10) : '',
    summary: get('summary'), message, references: [...refs], url: remote ? `${remote}/commit/${hash}` : undefined,
  };
}

/** https URL of the origin remote, without credentials. */
export function remoteWebUrl(root: string): string | undefined {
  let url: string;
  try { url = git(root, ['remote', 'get-url', 'origin']).trim(); } catch { return undefined; }
  url = url.replace(/^git@([^:]+):/, 'https://$1/').replace(/\.git$/, '').replace(/\/\/[^@/]+@/, '//');
  return /^https:\/\//.test(url) ? url : undefined;
}

/** Who is running this, as git knows them; empty when git has no name. */
export function userName(root: string): string {
  try { return git(root, ['config', 'user.name']).trim(); } catch { return ''; }
}

/** Whether `ref` names a commit in this repo (false for a branch that was never fetched). */
export function hasRef(root: string, ref: string): boolean {
  if (!isGitRepo(root) || ref.startsWith('-')) return false;
  try { git(root, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`]); return true; } catch { return false; }
}

/** A file as it is at `ref`, or undefined when the ref or the file doesn't exist. */
export function fileAt(root: string, ref: string, path: string): string | undefined {
  if (!isGitRepo(root) || ref.startsWith('-')) return undefined;
  try { return git(root, ['show', `${ref}:./${path}`], 4 * 1024 * 1024); } catch { return undefined; }
}

/** Where the current branch left `ref`: what changed on `ref` since then is not this branch's doing. */
export function mergeBase(root: string, ref: string): string {
  if (!hasRef(root, ref)) throw new Error(`base ref "${ref}" not found (fetch it first, e.g. actions/checkout with fetch-depth: 0)`);
  try { return git(root, ['merge-base', ref, 'HEAD']).trim(); } catch { throw new Error(`no common history with "${ref}" (use actions/checkout with fetch-depth: 0)`); }
}

/** Writes the tree of `commit` into the empty folder `dir`, without touching the repo's index; returns the folder that matches `root`. */
export function checkoutTo(root: string, commit: string, dir: string): string {
  const env = { GIT_INDEX_FILE: join(dir, '.index') };
  const top = git(root, ['rev-parse', '--show-toplevel']).trim();
  git(top, ['read-tree', commit], undefined, env);
  git(top, ['checkout-index', '--all', `--prefix=${join(dir, 'tree').replace(/\\/g, '/')}/`], undefined, env);
  return join(dir, 'tree', git(root, ['rev-parse', '--show-prefix']).trim());
}

/** Files changed in the working tree, or since the branch left `base` (for affected tests / PR diffs). A repo with no commit yet has only new files. */
export function changedFiles(root: string, base?: string): string[] {
  if (!isGitRepo(root)) return [];
  const list = (...args: string[]) => git(root, args).split('\0').filter(Boolean);
  const from = base ? mergeBase(root, base) : hasRef(root, 'HEAD') && 'HEAD';
  const out = new Set([...(from ? list('diff', '--no-ext-diff', '--no-textconv', '--ignore-submodules=dirty', '--relative', '--name-only', '-z', from, '--') : []), ...list('ls-files', '--others', '--exclude-standard', '-z')]);
  return [...out].filter((p) => !p.startsWith('.codemagellan/'));
}
