import type { Header } from '../types';

/**
 * Received headers record each server hop, newest on top. Each server adds its own line,
 * so a Received line can be trusted only if every server above it is trusted too.
 *
 * Real NTU examples (2026-12-17):
 *   from msa.ntu.edu.tw by msa.ntu.edu.tw with LMTP ...                        (mailbox delivery)
 *   from mailgw2.ntu.edu.tw (mailgw2.ntu.edu.tw [140.112.254.34]) by msa.ntu.edu.tw (Postfix) ...
 *   from mail-pg1-f177.google.com ([209.85.215.177]) by mailgw2.ntu.edu.tw with ESMTP/TLS ...
 *   from mx1.cool.ntu.edu.tw ([140.112.168.82]) by mailgw1.ntu.edu.tw with ESMTP ...
 */
export interface ReceivedHop {
  /** Name the sending server gave (HELO) or the reverse DNS name; not verified */
  fromHost: string;
  /** IP address the receiving server saw on the connection; null if not recorded */
  fromIp: string | null;
  /** The receiving server that wrote this line */
  byHost: string;
}

export function parseReceived(value: string): ReceivedHop | null {
  const m = /^\s*from\s+(\S+)(.*?)\s+by\s+(\S+)/is.exec(value);
  if (!m) return null;
  const fromPart = m[2] ?? '';
  // The IP recorded by the receiving server is in the last parenthesized group, e.g.
  // "from HELO (rdns [1.2.3.4])". Anything before it (the HELO name) is chosen by the sender,
  // so the last group is used rather than the first.
  const groups = [...fromPart.matchAll(/\(([^()]*)\)/g)]
    .map((g) => /\[(?:IPv6:)?([0-9a-f:.]+)\]/i.exec(g[1] ?? '')?.[1])
    .filter((ip): ip is string => Boolean(ip));
  return {
    fromHost: m[1]!.toLowerCase(),
    fromIp: groups.at(-1)?.toLowerCase() ?? null,
    byHost: m[3]!.toLowerCase().replace(/[;)]+$/, ''),
  };
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    n = n * 256 + Number(p);
  }
  return n;
}

/**
 * Whether an IP is inside one of the networks, e.g. isInNetworks("140.112.254.34", ["140.112.0.0/16"]).
 * Only IPv4 is supported for now; an IPv6 address is never considered inside (the safe answer).
 */
export function isInNetworks(ip: string, networks: string[]): boolean {
  const n = ipv4ToInt(ip);
  if (n === null) return false;
  return networks.some((cidr) => {
    const [base, bitsText] = cidr.split('/');
    const b = ipv4ToInt(base ?? '');
    const bits = Number(bitsText ?? 32);
    if (b === null || !(bits >= 0 && bits <= 32)) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return ((n & mask) >>> 0) === ((b & mask) >>> 0);
  });
}

/**
 * Index (in the header list) of the Received line where the mail entered NTU from outside,
 * i.e. the topmost Received whose sending IP is not inside `internalNetworks`.
 * Returns headers.length when every hop is internal (the mail never came from outside),
 * and 0 when there is no Received line at all (nothing shows the mail passed through NTU).
 *
 * Headers above this index were added by NTU servers; headers below it may have been
 * written by anyone, including the attacker.
 */
export function findEntryIndex(headers: Header[], internalNetworks: string[]): number {
  let sawReceived = false;
  for (let i = 0; i < headers.length; i++) {
    const h = headers[i]!;
    if (h.key !== 'received') continue;
    sawReceived = true;
    const hop = parseReceived(h.value);
    if (!hop) return i; // unreadable hop: stop trusting here
    const internal = hop.fromIp
      ? isInNetworks(hop.fromIp, internalNetworks)
      : // No IP recorded (e.g. local LMTP delivery "from msa.ntu.edu.tw by msa.ntu.edu.tw"):
        // accept only a local hand-off inside the same NTU server.
        hop.fromHost === hop.byHost && hop.byHost.endsWith('.ntu.edu.tw');
    if (!internal) return i;
  }
  return sawReceived ? headers.length : 0;
}
