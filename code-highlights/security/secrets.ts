/**
 * Secret redaction. Applied at extraction time (nothing raw is stored in the index)
 * and again at every output boundary (map, treemap, CLI, MCP). Pattern-based: it
 * reduces, but cannot guarantee the absence of, secrets committed in source code.
 *
 * All quantifiers are bounded to keep matching linear on hostile input.
 */
const R = '[REDACTED]';

const PATTERNS: RegExp[] = [
  // PEM private keys, single- or multi-line, terminated by END, a closing quote, or end of input.
  /-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[\s\S]{0,12000}?(?:-----END [A-Z ]{0,40}PRIVATE KEY-----|(?=["'`])|$)/g,
  /\bsk-ant-[A-Za-z0-9_-]{10,200}/g,                                    // Anthropic
  /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,200}/g,              // OpenAI
  /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,200}/g,                  // Stripe
  /\bwhsec_[A-Za-z0-9]{16,200}/g,                                       // Stripe webhook
  /\bgh[pousr]_[A-Za-z0-9]{20,200}/g,                                   // GitHub
  /\bgithub_pat_[A-Za-z0-9_]{20,200}/g,
  /\bglpat-[A-Za-z0-9_-]{16,200}/g,                                     // GitLab
  /\bnpm_[A-Za-z0-9]{30,200}/g,                                         // npm
  /\bhf_[A-Za-z0-9]{30,200}/g,                                          // Hugging Face
  /\bshp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}\b/g,                            // Shopify
  /\bdop_v1_[a-f0-9]{64}\b/g,                                           // DigitalOcean
  /\bSG\.[A-Za-z0-9_-]{16,100}\.[A-Za-z0-9_-]{16,100}/g,                // SendGrid
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,                                     // AWS access key id
  /\bAIza[0-9A-Za-z_-]{35}\b/g,                                         // Google API key
  /\bxox[abprs]-[A-Za-z0-9-]{10,200}/g,                                 // Slack token
  /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]{10,200}/g,       // Slack webhook
  /\bSK[0-9a-f]{32}\b/g,                                                // Twilio
  /\bAccountKey=[A-Za-z0-9+/=]{20,200}/g,                               // Azure storage
  /\beyJ[A-Za-z0-9_-]{5,2000}\.[A-Za-z0-9_-]{5,2000}\.[A-Za-z0-9_-]{5,2000}/g, // JWT
  /\b(?:Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{16,2000}/g,           // Authorization headers
  /\b[a-z][a-z0-9+.-]{0,20}:\/\/[^\s:@/]{0,200}:[^\s@]{1,200}@/gi,      // credentials in URLs
];

/** Identifier names that hold secrets. "auth" alone is excluded: author, authService… */
const NAME = '[\\w.-]{0,40}(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|credentials?|authorization|auth[_-]?token|auth[_-]?key)[\\w.-]{0,40}';
const ASSIGN_QUOTED = new RegExp(`(\\b${NAME}["']?\\s{0,5}[:=]\\s{0,5})(["'\`])([^"'\`\\n]{4,500})\\2`, 'gi');
const ASSIGN_BARE = new RegExp(`(\\b${NAME}\\s{0,5}[:=]\\s{0,5})([^\\s"'\`,;)}\\]]{4,500})`, 'gi');

/** Values that are clearly not literals: types, identifiers, calls, env lookups, placeholders. */
function isNotALiteral(v: string): boolean {
  return v.startsWith('[REDACTED')
    || /^(true|false|null|none|undefined|string|number|boolean|any|unknown|\*+|x+|<[^>]*>|\$\{[^}]*\}|%\(?\w*\)?s?)$/i.test(v)
    || /^(process\.env|os\.environ|env\(|getenv|import\.meta\.env|config\.|settings\.|self\.|this\.)/i.test(v)
    || /^[A-Z][A-Za-z0-9_]*(<[^>]*>)?(\[\]?)?[,;|]?$/.test(v)               // type annotation: Token[], AuthService
    || /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+[,;]?$/.test(v)              // member access: form.passwordInput
    || /^[A-Za-z_$][\w$.]*\(.*\)?[,;]?$/.test(v)                           // call: getToken(
    || /^[a-z_]+$/.test(v) && v.length < 24;                                // plain identifier (no digits)
}

/** Long high-entropy literal (base64/hex) — last-resort catch for unknown providers. */
const HIGH_ENTROPY = /(["'`])([A-Za-z0-9+/_=-]{32,500})\1/g;

function entropy(s: string): number {
  const f = new Map<string, number>();
  for (const c of s) f.set(c, (f.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of f.values()) { const p = n / s.length; h -= p * Math.log2(p); }
  return h;
}

export function redact(s: string): string {
  if (!s) return s;
  let out = s;
  for (const p of PATTERNS) out = out.replace(p, R);
  out = out.replace(ASSIGN_QUOTED, (m, pre: string, q: string, val: string) => (isNotALiteral(val) ? m : `${pre}${q}${R}${q}`));
  out = out.replace(ASSIGN_BARE, (m, pre: string, val: string) => (isNotALiteral(val) ? m : `${pre}${R}`));
  out = out.replace(HIGH_ENTROPY, (m, q: string, val: string) =>
    entropy(val) > 3.8 && /\d/.test(val) && /[a-z]/i.test(val) && !/^[a-z]+(?:[-_/.][a-z]+)*$/.test(val) ? `${q}${R}${q}` : m);
  return out;
}

/** Deep-redacts every string inside a JSON-like value (output boundary for CLI/MCP). */
export function redactDeep<T>(v: T): T {
  if (typeof v === 'string') return redact(v) as T;
  if (Array.isArray(v)) return v.map(redactDeep) as T;
  if (v && typeof v === 'object') {
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) o[k] = redactDeep(x);
    return o as T;
  }
  return v;
}

/** True if the file name itself is something we must never read or list. */
export function isSensitiveFile(path: string): boolean {
  const name = path.split('/').pop()!.toLowerCase();
  return (/^\.env(\..*)?$/.test(name) && !/\.(example|sample|template|dist)$/.test(name))
    || /\.(pem|key|p12|pfx|jks|keystore|ppk|asc|gpg|kdbx)$/.test(name)
    || /^id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$/.test(name)
    || ['.npmrc', '.pypirc', '.netrc', '.git-credentials', '.htpasswd'].includes(name)
    || /\.(tfvars(\.json)?|tfstate(\.backup)?)$/.test(name)
    || /credentials?(\.[a-z]+)?$/.test(name) || /^secrets?\.(json|ya?ml|toml|env)$/.test(name)
    || /service[-_]?account.*\.json$/.test(name) || /^firebase-adminsdk.*\.json$/.test(name);
}
