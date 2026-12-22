/** Defences for running inside an untrusted repository: executable lookup, confined writes, text sanitising. */
import { existsSync, lstatSync, readFileSync, realpathSync, renameSync, statSync, writeFileSync, mkdirSync } from 'node:fs';
import { delimiter, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { redact } from './secrets.js';

/**
 * Defensive helpers for running inside untrusted repositories.
 * Threat model: the repository being mapped may be hostile (cloned from the internet).
 */

/** Windows: never let CreateProcess pick up `git.exe`/`node.exe` from the current directory. */
export function hardenProcess(): void {
  if (process.platform === 'win32') process.env.NoDefaultCurrentDirectoryInExePath = '1';
}

const resolved = new Map<string, string>();

/**
 * Resolves an executable to an absolute path using PATH only — never the current
 * directory or a relative PATH entry (which would let a repo plant `git.exe`).
 */
export function resolveExecutable(name: string): string {
  const hit = resolved.get(name);
  if (hit) return hit;
  const exts = process.platform === 'win32'
    ? (process.env.PATHEXT ?? '.EXE;.CMD;.BAT;.COM').split(';').map((e) => e.toLowerCase()).filter(Boolean)
    : [''];
  for (const dir of (process.env.PATH ?? process.env.Path ?? '').split(delimiter)) {
    if (!dir || !isAbsolute(dir)) continue;
    for (const ext of process.platform === 'win32' && /\.[a-z0-9]+$/i.test(name) ? [''] : exts) {
      const p = join(dir, name + ext);
      try { if (statSync(p).isFile()) { resolved.set(name, p); return p; } } catch { /* next */ }
    }
  }
  throw new Error(`${name} not found on PATH`);
}

function isLink(p: string): boolean {
  try { return lstatSync(p).isSymbolicLink(); } catch { return false; }
}

/** True when `p` (after resolving links/junctions of existing parents) stays inside `root`. */
export function insideRoot(root: string, p: string): boolean {
  const realRoot = realpathSync(root);
  let probe = resolve(p);
  while (!existsSync(probe)) probe = dirname(probe);
  const real = realpathSync(probe);
  const rel = relative(realRoot, real);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

/**
 * Writes a file inside the repository, refusing symlinks/junctions or anything that
 * resolves outside `root`; writes atomically (temp file + rename).
 */
export function safeWriteFile(root: string, path: string, content: string): void {
  const abs = resolve(root, path);
  mkdirSync(dirname(abs), { recursive: true });
  if (!insideRoot(root, dirname(abs)) || isLink(abs) || isLink(dirname(abs))) {
    throw new Error(`refusing to write ${relative(root, abs)}: it is a link or resolves outside the repository`);
  }
  const tmp = `${abs}.codemagellan-tmp-${process.pid}`;
  writeFileSync(tmp, content, { flag: 'wx' });
  renameSync(tmp, abs);
}

/** Reads a repo file only if it is a regular file (not a link) inside root. */
export function safeReadFile(root: string, path: string): string | undefined {
  const abs = resolve(root, path);
  try {
    const st = lstatSync(abs);
    if (!st.isFile() || st.size > 1_000_000 || !insideRoot(root, abs)) return undefined;
    return readFileSync(abs, 'utf8');
  } catch { return undefined; }
}

/**
 * Neutralises repository text before it is placed into Markdown that agents read
 * (AGENTS.md / CLAUDE.md are auto-loaded instructions): one line, bounded length,
 * no HTML comments (our block markers), no headings/quotes at line start, no fences.
 */
// Zero-width and bidirectional characters too: they make a line read differently from what it says.
const CONTROL_CHARS = new RegExp('[\\u0000-\\u001f\\u007f\\u200b-\\u200f\\u2028-\\u202e\\u2066-\\u2069\\ufeff]+', 'g');

export function sanitizeText(s: string, max = 200): string {
  // Control chars and Unicode line/paragraph separators (written as escapes on purpose).
  let t = String(s ?? '').replace(CONTROL_CHARS, ' ').replace(/\s+/g, ' ').trim();
  t = t.replace(/<!--|-->/g, ' ').replace(/```+/g, ' ').replace(/^[#>\s]+/, '').replace(/\s+/g, ' ').trim();
  return t.length > max ? t.slice(0, max - 1) + '…' : t;
}

/** Every repo-derived string shown to a user or agent. Redact before truncating so a secret is never cut in half. */
export function cleanText(s: string, max = 120): string {
  return redact(sanitizeText(redact(s), max));
}

/** Byte-order comparison: deterministic output whatever the locale. */
export const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** Path characters that are safe to pass to a command line, even through cmd.exe. */
export function isShellSafePath(p: string): boolean {
  return /^[A-Za-z0-9_./\\@+=,:-]+$/.test(p) && !p.startsWith('-');
}
