import type { Address, ParsedMail } from '../types';

/** Address parts → Address (lowercased, with the domain split out) */
export function toAddress(name: string | undefined, address: string | undefined): Address {
  const addr = (address ?? '').trim().toLowerCase();
  return {
    name: (name ?? '').trim(),
    address: addr,
    domain: addr.includes('@') ? addr.split('@').pop()! : '',
  };
}

/**
 * Create an empty mail and apply the overrides on top.
 * Used when reading data from the page (source = 'dom'), and to build mails quickly in tests.
 */
export function createMail(overrides: Partial<ParsedMail> = {}): ParsedMail {
  return {
    source: 'dom',
    from: null,
    replyTo: [],
    to: [],
    returnPath: null,
    subject: '',
    date: null,
    headers: [],
    text: '',
    html: null,
    links: [],
    attachments: [],
    auth: null,
    ...overrides,
  };
}
