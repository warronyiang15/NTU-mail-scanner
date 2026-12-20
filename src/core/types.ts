/**
 * Shared types: modules talk to each other only through the types in this file.
 * Discuss in the team chat before changing anything here, since it affects everyone.
 * Docs: docs/DEVELOPER-GUIDE.md
 */

// ───────────────────────── Input: the parsed mail ─────────────────────────

/** An email address */
export interface Address {
  /** Display name, e.g. "臺大計算機中心"; empty string if none */
  name: string;
  /** Full address, always lowercase, e.g. "noreply@cc.ntu.edu.tw" */
  address: string;
  /** Domain after the @, always lowercase, e.g. "cc.ntu.edu.tw" */
  domain: string;
}

/** A mail header. Original order is kept: the topmost one was added by the last server that handled the mail. */
export interface Header {
  /** Header name, always lowercase, e.g. "authentication-results" */
  key: string;
  value: string;
}

/** A link in the mail */
export interface Link {
  /** The URL the link actually goes to */
  href: string;
  /** The visible text (for a bare URL in plain text, text equals href) */
  text: string;
  /** Hostname of href, always lowercase; empty string if it cannot be parsed */
  host: string;
}

/** An attachment */
export interface Attachment {
  /** File name; empty string if none */
  filename: string;
  /** MIME type, always lowercase, e.g. "application/pdf" */
  mimeType: string;
  /** Size in bytes */
  size: number;
  /** File content; null when read from the page, where it is not available */
  content: Uint8Array | null;
}

export type AuthStatus =
  | 'pass'
  | 'fail'
  | 'softfail'
  | 'neutral'
  | 'none'
  | 'temperror'
  | 'permerror'
  | 'policy'
  | 'unknown';

/**
 * Trusted authentication results: taken only from the Authentication-Results header
 * added by NTU's own receiving server. Any other Authentication-Results header in the
 * mail (possibly written by an attacker) never ends up here.
 */
export interface AuthResults {
  /** Identifier of the server that added this result */
  authservId: string;
  spf: AuthStatus;
  dkim: AuthStatus;
  dmarc: AuthStatus;
  /**
   * SMTP AUTH result ("auth=pass"): the sender logged in to the sending server.
   * Internal NTU mail (e.g. from NTU COOL) carries only this, with no spf/dkim/dmarc.
   */
  smtpAuth: AuthStatus;
  /** Signing domains (header.d) of the passing DKIM signatures, e.g. ["ntu.edu.tw"] */
  dkimDomains: string[];
  /** Raw header value, for debugging or display */
  raw: string;
}

/** A parsed mail. This is what every check receives. */
export interface ParsedMail {
  /** Data source: 'eml' = the full raw mail; 'dom' = partial data read from the page */
  source: 'eml' | 'dom';
  from: Address | null;
  replyTo: Address[];
  to: Address[];
  /** Return-Path (envelope sender); null if none */
  returnPath: string | null;
  subject: string;
  /** ISO 8601 string; null if none */
  date: string | null;
  /** All headers; empty when source is 'dom' */
  headers: Header[];
  /** Plain-text body (HTML-only mails are converted to plain text) */
  text: string;
  /** HTML body; null if none */
  html: string | null;
  links: Link[];
  attachments: Attachment[];
  /** Trusted authentication results; null if unavailable (e.g. source is 'dom') */
  auth: AuthResults | null;
}

// ───────────────────────── Output: signals and verdict ─────────────────────────

/** Signal category; each one maps to a check module owned by a team member */
export type Category = 'auth' | 'sender' | 'content' | 'link' | 'attachment';

/** One finding from a check (either suspicious or reassuring) */
export interface Signal {
  /** Unique id in the form "category.short-name", e.g. "sender.display-name-impersonation" */
  id: string;
  category: Category;
  /**
   * Risk points. Positive = suspicious, negative = reassuring.
   * Guide: +1 minor, +2 clear, +3 serious, +5 almost certainly phishing.
   */
  points: number;
  /** Short Chinese sentence shown to the user, e.g. "寄件者自稱臺大單位，但不是從臺大網域寄出" */
  title: string;
  /** Evidence that triggered the signal, e.g. a suspicious URL or keyword (shown as plain text, never as HTML) */
  evidence?: string;
}

export type Level = 'safe' | 'caution' | 'danger';

/** Final verdict for the whole mail; the UI only reads this */
export interface Verdict {
  /** Integer from 0 to 10 */
  score: number;
  level: Level;
  /** All signals, sorted by |points| in descending order */
  signals: Signal[];
  /** Whether trusted authentication results were available; if false the UI shows "sender not verified" */
  authChecked: boolean;
}

// ───────────────────────── Checks ─────────────────────────

/** Adjustable settings (may later become an options page for users) */
export interface Config {
  /**
   * Servers whose Authentication-Results we trust (authserv-id patterns, see
   * matchesAuthservId in parse/auth-results.ts). Only results added inside NTU count.
   */
  trustedAuthservIds: string[];
  /** NTU's own IPv4 networks (CIDR); used to find where a mail entered NTU from outside */
  internalNetworks: string[];
  /** Domains the user marked as trusted */
  userAllowDomains: string[];
  /** Domains the user marked as blocked */
  userBlockDomains: string[];
}

/** Extra context passed to every check */
export interface CheckContext {
  config: Config;
  linkScan?: boolean;
}

/**
 * A check is a pure function: one mail in, zero or more signals out.
 * Rules: no network, no DOM, no chrome.* APIs, so that it can be tested directly in Node.
 */
export type Check = (mail: ParsedMail, ctx: CheckContext) => Signal[];
