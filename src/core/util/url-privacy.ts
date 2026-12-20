import { inspectDomain } from './confusables';
import { inDomainList, isNtuDomain } from './ntu';
import { classifyTarget } from './target';

export const SHORTENER_DOMAINS = ['bit.ly', 'tinyurl.com', 't.co', 'ow.ly', 'lnkd.in'] as const;
const REDIRECT_HOSTS = [...SHORTENER_DOMAINS, 'sng.link', 'list-manage.com', 'safelinks.protection.outlook.com'];
const MARKETING_KEYS = new Set([
  'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content', 'utm_id',
  'utm_source_platform', 'utm_creative_format', 'utm_marketing_tactic', 'gclid', 'fbclid',
]);
const RECIPIENT_KEYS = new Set([
  'email', 'emailaddress', 'recipient', 'recipientid', 'recipientemail', 'subscriber',
  'subscriberid', 'subscriberemail', 'contactid', 'useremail', 'studentid', 'studentnumber', 'mceid',
  'uid', 'userid',
]);
const PROTECTED_KEYS = new Set([
  'sig', 'signature', 'signed', 'policy', 'keypairid', 'awsaccesskeyid', 'expires', 'expiry',
  'auth', 'authkey', 'authorization', 'apikey', 'secret', 'password', 'passwordreset', 'session', 'sessionid', 'sid',
  'reset', 'invite', 'invitation', 'login', 'oauth', 'state', 'code', 'codechallenge', 'otp',
  'ticket', 'samlrequest', 'samlresponse', 'key', 'nonce', 'jwt', 'onetime', 'singleuse',
  'url', 'u', 'redirect', 'redirecturi', 'redirecturl', 'next', 'target', 'dest',
  'destination', 'return', 'returnto', 'returnurl', 'continue', 'callback',
]);
const PROTECTED_ROUTE = /(?:^|[/_.-])(?:account|auth(?:enticate|entication)?|oauth2?|sso|log[-_]?in|sign[-_]?in|logout|password(?:[-_]?reset)?|reset(?:[-_]?password)?|recover|invite|invitation|join|verify|verification|confirm|activate|magic[-_]?link|one[-_]?time|single[-_]?use|(?:pre[-_]?)?signed|unsubscribe|redirect|callback|tracking|track|click|go|out|r)(?=$|[/_.-])/i;
const APPARENT_EMAIL = /(?<![a-z0-9.!#$%&'*+?^_`{|}~-])[a-z0-9.!#$%&'*+?^_`{|}~-]+@(?:[a-z0-9-]+\.)+[a-z0-9-]+/i;
const STUDENT_ACCOUNT = /^[a-z]\d{8}$/i;

interface UrlPrivacy {
  tracking: boolean;
  personal: boolean;
  email: boolean;
  student: boolean;
}

function webTarget(raw: string) {
  const { destination, scheme, host } = classifyTarget(raw);
  if (!destination || (scheme !== 'http' && scheme !== 'https')) return;
  return { url: new URL(destination), host, redirects: inDomainList(host, REDIRECT_HOSTS) };
}

function decode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function fieldName(name: string): string {
  return name.split('[', 1)[0]!.toLowerCase().replace(/[-_.]/g, '');
}

function fragmentParams(fragment: string): URLSearchParams {
  return new URLSearchParams(fragment.slice(fragment.indexOf('?') + 1));
}

function recipientIndex(recipients: readonly string[]) {
  const addresses = new Set(recipients
    .filter(address => address.length <= 254)
    .map(address => address.trim().toLowerCase())
    .filter(address => /^[^\s@]+@[^\s@]+$/.test(address)));
  const studentAccounts = new Set<string>();
  for (const address of addresses) {
    const at = address.lastIndexOf('@');
    const local = address.slice(0, at);
    if (at > 0 && STUDENT_ACCOUNT.test(local) && isNtuDomain(address.slice(at + 1))) studentAccounts.add(local);
  }

  return { addresses, studentAccounts };
}

const emptyIndex = recipientIndex([]);

function inspect(url: URL, redirects: boolean, { addresses, studentAccounts }: ReturnType<typeof recipientIndex>): UrlPrivacy {
  const fragment = url.hash.slice(1);
  const values = [decode(url.pathname), decode(fragment), decode(url.username), decode(url.password)];
  let tracking = redirects;
  let opaqueRecipient = false;

  for (const params of [url.searchParams, fragmentParams(fragment)]) {
    for (const [name, value] of params) {
      const lowerName = name.toLowerCase();
      tracking ||= MARKETING_KEYS.has(lowerName) || /^utm_[a-z0-9_]+$/.test(lowerName);
      opaqueRecipient ||= RECIPIENT_KEYS.has(fieldName(name)) && !!value.trim();
      values.push(name, value);
    }
  }

  const email = values.some(value => APPARENT_EMAIL.test(value) || addresses.has(value.trim().toLowerCase()));
  const student = studentAccounts.size > 0 && values.some(value =>
    value.match(/(?<![a-z0-9])[a-z]\d{8}(?![a-z0-9])/gi)?.some(match =>
      studentAccounts.has(match.toLowerCase())));
  return { tracking, personal: email || student || opaqueRecipient, email, student };
}

export function createUrlPrivacyInspector(recipients: readonly string[]) {
  const index = recipients.length ? recipientIndex(recipients) : emptyIndex;
  return (raw: string): UrlPrivacy => {
    const target = webTarget(raw);
    if (!target) return { tracking: false, personal: false, email: false, student: false };
    return inspect(target.url, target.redirects, index);
  };
}

export const inspectUrlPrivacy = createUrlPrivacyInspector([]);

function protectedParams(params: URLSearchParams): boolean {
  for (const [name, value] of params) {
    const key = fieldName(name);
    if (PROTECTED_KEYS.has(key) || key.endsWith('token') || /^x[-_]?(?:amz|goog)[-_]/i.test(name) ||
        /^(?:https?:)?\/\//i.test(value.trim())) return true;
  }
  return false;
}

export function cleanMarketingUrl(raw: string, recipients: readonly string[] = []): { url: string; removed: string[] } | undefined {
  const target = webTarget(raw);
  if (!target || target.redirects) return;
  const { url, host } = target;
  const parts = /^((?:https?:)?\/\/([^/?#]+)([^?#]*))\?([^#]*)(#.*)?$/i.exec(raw);
  if (!parts || /\s/.test(raw)) return;
  const [, prefix = '', authority = '', path = '', query = '', fragment = ''] = parts;

  let decodedPath: string;
  let decodedQuery: string;
  let decodedFragment: string;
  try {
    decodedPath = decodeURIComponent(path);
    decodedQuery = decodeURIComponent(query);
    decodedFragment = decodeURIComponent(fragment.slice(1));
  } catch {
    return;
  }
  if (/[@%]/.test(authority) || query.includes(';') || url.search !== '?' + query ||
      (fragment !== '#' && url.hash !== fragment) || url.pathname !== (path || '/') ||
      /[\p{Cc}\p{Cf}]/u.test(decodedPath + decodedQuery + decodedFragment) ||
      inspectDomain(host) === 'invalid' || PROTECTED_ROUTE.test(host) || PROTECTED_ROUTE.test(decodedPath) ||
      PROTECTED_ROUTE.test(decodedFragment.split('?', 1)[0]!) ||
      protectedParams(url.searchParams) || protectedParams(fragmentParams(fragment.slice(1))) ||
      inspect(url, false, recipients.length ? recipientIndex(recipients) : emptyIndex).personal) return;

  const kept: string[] = [];
  const removed = new Set<string>();
  for (const part of query.split('&')) {
    const rawName = part.split('=', 1)[0]!;
    if (!rawName || rawName.includes('?')) return;
    const name = decodeURIComponent(rawName.replace(/\+/g, ' ')).toLowerCase();
    if (MARKETING_KEYS.has(name)) removed.add(name);
    else kept.push(part);
  }
  if (!removed.size) return;
  return { url: prefix + (kept.length ? '?' + kept.join('&') : '') + fragment, removed: [...removed] };
}
