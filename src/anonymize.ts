/**
 * Egress anonymization: what is scrubbed out of a judgment request before it leaves the machine.
 *
 * Two passes run over every string the request carries in `state` and in each `instructions`:
 *
 *   redactSecrets  — regex replacement of credentials and secrets: private keys, cloud and vendor API tokens, JWTs,
 *                    bearer and basic auth headers, URL passwords, `password=`/`api_key=` assignments, and
 *                    corporate classification markers (NOFORN, MNPI, ITAR, CONFIDENTIAL, …). Each match becomes a
 *                    labelled placeholder such as `<redacted:aws-key>`, so the judge still knows what was there.
 *   identity       — the home directory becomes `~` and the OS username becomes `<user>`. The judge needs the shape
 *                    of a path to weigh its blast radius, not whose home it is.
 *
 * The bias is toward over-redaction: a false replacement costs a little judgment accuracy, a leaked secret cannot be
 * taken back. This is best-effort pattern matching, not a guarantee. Email addresses, IP addresses, host names, and
 * project names are not scrubbed. Every pattern is linear-time (no nested quantifiers) so hostile input cannot stall it.
 *
 * Object keys, question ids, and criteria are left as written: answers are keyed by them, and criteria are the
 * caller's own rubric rather than user data.
 */
import { homedir, userInfo } from "node:os";
import { basename } from "node:path";
import type { Questions, SystemOneRequest } from "@typesafe-ai/sdk";

const SECRET = "<redacted:secret>";

type SecretRule =
  | { readonly re: RegExp; readonly to: string }
  | { readonly re: RegExp; readonly fn: (match: string, ...groups: string[]) => string };

/** Applied in order: vendor shapes first, so a recognised token keeps its own label, then the generic catch-alls. */
const SECRET_RULES: readonly SecretRule[] = [
  // Whole PEM / OpenSSH / PGP private-key blocks.
  {
    re: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
    to: "<redacted:private-key>",
  },
  // Cloud and vendor API tokens with distinctive prefixes.
  { re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, to: "<redacted:aws-key>" },
  { re: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g, to: "<redacted:github-token>" },
  { re: /\bgh[posur]_[A-Za-z0-9]{36}\b/g, to: "<redacted:github-token>" },
  { re: /\b(?:sk|pk|rk)_(?:test|live)_[0-9a-zA-Z]{24,99}\b/g, to: "<redacted:stripe-key>" },
  {
    re: /\bsk-(?:ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{93,}|proj-[A-Za-z0-9_-]{40,}|svcacct-[A-Za-z0-9_-]{40,}|[A-Za-z0-9]{32,})\b/g,
    to: "<redacted:api-key>",
  },
  { re: /\bAIza[0-9A-Za-z_-]{35}\b/g, to: "<redacted:gcp-key>" },
  { re: /\bxox[abopres]-[A-Za-z0-9-]{10,}\b/g, to: "<redacted:slack-token>" },
  { re: /\bhttps:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{24}\b/g, to: "<redacted:slack-webhook>" },
  { re: /\bglpat-[A-Za-z0-9_-]{20}\b/g, to: "<redacted:gitlab-token>" },
  { re: /\bnpm_[A-Za-z0-9]{36}\b/g, to: "<redacted:npm-token>" },
  { re: /\bhf_[A-Za-z0-9]{34}\b/g, to: "<redacted:hf-token>" },
  { re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, to: "<redacted:sendgrid-key>" },
  { re: /\bdop_v1_[a-f0-9]{64}\b/g, to: "<redacted:digitalocean-token>" },
  { re: /\b[MN][A-Za-z0-9_-]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b/g, to: "<redacted:discord-token>" },
  // JSON Web Tokens: header.payload.signature.
  { re: /\beyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]+/g, to: "<redacted:jwt>" },
  // Authorization headers.
  { re: /\bBearer\s+[A-Za-z0-9_\-.=]+/gi, to: "Bearer <redacted:token>" },
  { re: /\bBasic\s+[A-Za-z0-9+/]{8,}={0,2}/g, to: "Basic <redacted:token>" },
  // Azure storage account key and SAS signature.
  { re: /AccountKey=[A-Za-z0-9+/=]{86,90}==/g, to: "AccountKey=<redacted:secret>" },
  { re: /([?&])sig=[A-Za-z0-9%]+&se=[^&\s]+/g, fn: (_m, sep) => `${sep}sig=<redacted:sas>` },
  // A password inside any `scheme://user:password@host` URL; the user and host stay.
  {
    re: /\b([A-Za-z][A-Za-z0-9+.-]*:\/\/[^:@/\s]*:)[^@\s]+(@[^\s/]+)/g,
    fn: (_m, prefix, suffix) => `${prefix}<redacted:password>${suffix}`,
  },
  // Generic `secret = value` assignments: keep the key, redact the whole value, quoted values included. A value that is
  // already a placeholder, ours or a caller's `[redacted]`, stays as it is.
  {
    re: /\b(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|token)\b(\s*[=:]\s*)(?!<redacted:|\[redacted\])(?:"[^"\n]*"|'[^'\n]*'|[^\s"';,]+)/gi,
    fn: (_m, key, sep) => `${key}${sep}${SECRET}`,
  },
  // Author-declared corporate and classification markers.
  { re: /\b(?:STRICTLY|HIGHLY|COMPANY)\s+CONFIDENTIAL\b/gi, to: "<redacted:corp>" },
  { re: /\bTOP\s+SECRET\b/g, to: "<redacted:corp>" },
  { re: /\bSECRET\s*\/\/\s*NOFORN\b/gi, to: "<redacted:corp>" },
  { re: /\b(?:NOFORN|ITAR|MNPI|CUI|FOUO)\b/g, to: "<redacted:corp>" },
  { re: /\bMaterial\s+Non[-\s]?Public\s+Information\b/gi, to: "<redacted:corp>" },
  { re: /\bFOR\s+OFFICIAL\s+USE\s+ONLY\b/gi, to: "<redacted:corp>" },
  { re: /\bPrivileged\s*&\s*Confidential\b/gi, to: "<redacted:corp>" },
  { re: /\bAttorney[-\s](?:Client\s+Privilege|Work\s+Product)\b/gi, to: "<redacted:corp>" },
  { re: /\bDO\s+NOT\s+(?:DISTRIBUTE|FORWARD)\b/gi, to: "<redacted:corp>" },
  { re: /\bNOT\s+FOR\s+EXTERNAL\s+DISTRIBUTION\b/gi, to: "<redacted:corp>" },
];

/** Redact credentials, secrets, and corporate markers from one string. */
export function redactSecrets(text: string): string {
  let out = text;
  for (const rule of SECRET_RULES) out = "to" in rule ? out.replace(rule.re, rule.to) : out.replace(rule.re, rule.fn);
  return out;
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * A scrubber that replaces `home` with `~` and the user's names with `<user>`.
 * - A home of `/` (or empty) is skipped: it would rewrite every slash.
 * - The home matches only up to a path-segment boundary, so `/Users/bob` spares `/Users/bobby`.
 * - Names come from the home's last segment and `username`; names under three characters are skipped because they
 *   occur inside ordinary words.
 */
export function identityScrubber(home: string, username: string | undefined): (text: string) => string {
  const usableHome = home.length > 1 ? home.replace(/\/+$/, "") : "";
  const homePattern = usableHome ? new RegExp(`${escapeRegExp(usableHome)}(?![\\w.-])`, "g") : undefined;
  const names = new Set([usableHome ? basename(usableHome) : "", username ?? ""].filter(name => name.length >= 3));
  const namePatterns = [...names].map(name => new RegExp(`\\b${escapeRegExp(name)}\\b`, "g"));
  return (text: string) => {
    let out = homePattern ? text.replace(homePattern, "~") : text;
    for (const pattern of namePatterns) out = out.replace(pattern, "<user>");
    return out;
  };
}

function currentUsername(): string | undefined {
  try {
    return userInfo().username;
  } catch {
    // userInfo throws without a passwd entry; the home's last segment covers that case.
    return undefined;
  }
}

let defaultScrubber: ((text: string) => string) | undefined;

/** Both passes on one string: secrets first, then the current user's identity. */
export function anonymizeText(text: string, scrubIdentity: (text: string) => string = defaultScrubber ??= identityScrubber(homedir(), currentUsername())): string {
  return scrubIdentity(redactSecrets(text));
}

/** A copy of a JSON value with every string replaced by `transform(string)`; keys and structure are unchanged. */
function walk<T>(value: T, transform: (text: string) => string): T {
  // Each branch returns a value of the same JSON shape it received, which the compiler cannot follow through `T`.
  if (typeof value === "string") return transform(value) as T;
  if (Array.isArray(value)) return value.map(item => walk(item, transform)) as T;
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, nested] of Object.entries(value)) out[key] = walk(nested, transform);
    return out as T;
  }
  return value;
}

/**
 * A copy of `request` with every string in `state` and in each `instructions` anonymized. Keys, question ids, types,
 * criteria, and the model are copied unchanged.
 */
export function anonymizeRequest<Q extends Questions>(request: SystemOneRequest<Q>, scrubIdentity?: (text: string) => string): SystemOneRequest<Q> {
  const transform = (text: string) => anonymizeText(text, scrubIdentity);
  const questions: Questions = {};
  for (const [id, question] of Object.entries(request.questions)) {
    questions[id] = question.instructions === undefined ? question : { ...question, instructions: walk(question.instructions, transform) };
  }
  // Object.entries drops Q's key types; every id and question type is copied unchanged, so the result is still a Q.
  return { ...request, state: walk(request.state, transform), questions: questions as Q };
}
