import type { AuthResults, AuthStatus, Config, Header } from '../types';
import { findEntryIndex } from './received';

const KNOWN_STATUS: AuthStatus[] = [
  'pass', 'fail', 'softfail', 'neutral', 'none', 'temperror', 'permerror', 'policy',
];

function toStatus(s: string | undefined): AuthStatus {
  const v = (s ?? '').toLowerCase() as AuthStatus;
  return KNOWN_STATUS.includes(v) ? v : 'unknown';
}

/** Remove RFC 5322 comments, e.g. "(sender IP is 1.2.3.4)" */
function stripComments(value: string): string {
  const out: string[] = [];
  let depth = 0;
  let quoted = false;
  let escaped = false;
  for (const char of value) {
    if (escaped) {
      if (!depth) out.push(char);
      escaped = false;
    } else if (char === '\\') {
      if (!depth) out.push(char);
      escaped = true;
    } else if (depth) {
      if (char === '(') depth++;
      else if (char === ')') depth--;
    } else if (char === '"') {
      quoted = !quoted;
      out.push(char);
    } else if (char === '(' && !quoted) {
      depth = 1;
      out.push(' ');
    } else {
      out.push(char);
    }
  }
  return out.join('');
}

interface MethodResult {
  status: AuthStatus;
  /** The rest of the result, e.g. "smtp.mailfrom=a@b.c header.d=b.c" */
  props: string;
}

/** Parse a single Authentication-Results header value (RFC 8601) */
export function parseAuthResultsValue(value: string): AuthResults {
  const parts = stripComments(value).split(';').map((p) => p.trim());
  const authservId = (parts[0] ?? '').split(/\s+/)[0]?.toLowerCase() ?? '';

  const results = new Map<string, MethodResult[]>();
  const dkimDomains: string[] = [];

  for (const part of parts.slice(1)) {
    const m = /^([a-z][a-z0-9-]*)\s*=\s*([a-z]+)(.*)$/is.exec(part);
    if (!m) continue;
    const method = m[1]!.toLowerCase();
    const status = toStatus(m[2]); // case-insensitive: NTU's gateway writes "Pass" / "None"
    const props = m[3] ?? '';
    const list = results.get(method) ?? [];
    list.push({ status, props });
    results.set(method, list);

    if (method === 'dkim' && status === 'pass') {
      const d = /header\.d\s*=\s*([^\s;]+)/i.exec(props);
      const i = /header\.i\s*=\s*@?([^\s;]+)/i.exec(props);
      const domain = (d?.[1] ?? i?.[1]?.split('@').pop() ?? '').toLowerCase();
      if (domain) dkimDomains.push(domain);
    }
  }

  // When a method appears more than once (e.g. several DKIM signatures), any pass counts as pass
  const anyPass = (method: string): AuthStatus => {
    const list = results.get(method);
    if (!list || list.length === 0) return 'none';
    return list.some((r) => r.status === 'pass') ? 'pass' : list[0]!.status;
  };

  // SPF can be reported several times for different identities (NTU's gateway reports
  // smtp.pra, smtp.mailfrom and smtp.helo). Only the envelope sender (smtp.mailfrom) counts.
  const spfList = results.get('spf') ?? [];
  const spf = (spfList.find((r) => /smtp\.mailfrom\s*=/i.test(r.props)) ?? spfList[0])?.status ?? 'none';

  return {
    authservId,
    spf,
    dkim: anyPass('dkim'),
    dmarc: anyPass('dmarc'),
    smtpAuth: anyPass('auth'),
    dkimDomains,
    raw: value,
  };
}

/**
 * Whether an authserv-id matches a trusted pattern:
 * - ".ntu.edu.tw"         → ntu.edu.tw or any subdomain of it (mailgw2.ntu.edu.tw, mx1.cool.ntu.edu.tw)
 * - "mailgw*.ntu.edu.tw"  → "*" matches letters, digits and hyphens inside one label
 * - "mx1.cool.ntu.edu.tw" → exact match
 */
export function matchesAuthservId(id: string, pattern: string): boolean {
  const lid = id.toLowerCase();
  const p = pattern.toLowerCase();
  if (p.startsWith('.')) return lid === p.slice(1) || lid.endsWith(p);
  const re = p
    .split('*')
    .map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join('[a-z0-9-]*');
  return new RegExp(`^${re}$`).test(lid);
}

/**
 * Pick the trusted authentication results from the headers.
 *
 * 1. Find where the mail entered NTU from outside (the Received line whose sending IP is not
 *    in config.internalNetworks). Only headers above that line were written by NTU servers;
 *    anything below it may have been written by the attacker.
 * 2. Among the headers above that line, take the topmost Authentication-Results whose
 *    authserv-id matches config.trustedAuthservIds.
 *
 * External mail: the gateway (mailgw*.ntu.edu.tw) adds its result above the entry line.
 * Internal mail (e.g. NTU COOL): every hop is inside NTU, so the sending server's result counts.
 * Rationale: docs/SPEC.md Q3.
 */
export function pickTrustedAuthResults(
  headers: Header[],
  config: Pick<Config, 'trustedAuthservIds' | 'internalNetworks'>,
): AuthResults | null {
  const trustedZone = headers.slice(0, findEntryIndex(headers, config.internalNetworks));
  for (const h of trustedZone) {
    if (h.key !== 'authentication-results') continue;
    const parsed = parseAuthResultsValue(h.value);
    if (config.trustedAuthservIds.some((p) => matchesAuthservId(parsed.authservId, p))) return parsed;
  }
  return null;
}
