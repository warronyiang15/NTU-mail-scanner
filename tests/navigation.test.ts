// @vitest-environment jsdom
// @vitest-environment-options {"url":"https://wmail1.cc.ntu.edu.tw/rc/?_task=mail&_action=show&_uid=7&_mbox=INBOX"}
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DEFAULT_CONFIG } from '../src/core/config';
import { analyzeMailDetailed } from '../src/core/engine';
import { ntuWebmailAdapter } from '../src/platforms/ntu-webmail/adapter';
import { createNavigationGuard } from '../src/platforms/ntu-webmail/navigation';
import type { showNavigationDialog } from '../src/ui/navigation-dialog';

const show = '?_task=mail&_action=show&_uid=7&_mbox=INBOX';
const http = 'http://news.example/page?sentinel=hidden#private';
const dismiss = vi.fn();
const prompt = vi.fn<typeof showNavigationDialog>(() => dismiss);
const navigate = vi.fn();
const native = vi.fn((event: Event) => event.preventDefault());
let guard: ReturnType<typeof createNavigationGuard>;
let body: HTMLElement;

function add(href: string, parent = body, tag: 'a' | 'area' = 'a') {
  const link = document.createElement(tag);
  link.setAttribute('href', href);
  link.addEventListener('click', native);
  link.addEventListener('auxclick', native);
  parent.append(link);
  return link;
}

function click(target: Element, init: MouseEventInit = {}) {
  const event = new MouseEvent(init.button ? 'auxclick' : 'click', { bubbles: true, cancelable: true, ...init });
  target.dispatchEvent(event);
  return event;
}

const answer = () => prompt.mock.calls.at(-1)![1];

beforeEach(() => {
  history.replaceState({}, '', show);
  body = document.createElement('div');
  body.id = 'messagebody';
  document.body.replaceChildren(body);
  guard = createNavigationGuard(prompt, navigate);
  guard.setEnabled(true);
});

afterEach(() => {
  guard.setEnabled(false);
  DEFAULT_CONFIG.userBlockDomains.length = 0;
  DEFAULT_CONFIG.userAllowDomains.length = 0;
  document.head.querySelector('base')?.remove();
  vi.restoreAllMocks();
  vi.clearAllMocks();
});

it.each(['https://www.ntu.edu.tw/', '//news.example/', '#local', 'mailto:reader@example.org', 'tel:+886212345678'])(
  'leaves %s to the client even with an unrelated blocked link', href => {
    add('data:,example');
    click(add(href));
    expect(native).toHaveBeenCalledTimes(1);
    expect(prompt).not.toHaveBeenCalled();
    expect(navigate).not.toHaveBeenCalled();
  },
);

it.each(['data:,synthetic', 'file:///example', 'javascript:', 'blob:https://www.ntu.edu.tw/id', 'chrome://settings',
  'custom-test://news.example/', '/relative', 'http://', '', 'https://news.\nexample/'])(
  'cancels %j without an override', href => {
    expect(click(add(href)).defaultPrevented).toBe(true);
    expect(native).not.toHaveBeenCalled();
    expect(prompt.mock.calls[0]![0].action).not.toBe('confirm');
    answer()(true);
    expect(navigate).not.toHaveBeenCalled();
  },
);

it.each([{}, { ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { detail: 0 }, { button: 1 }])(
  'guards late descendants with %j and approves just once', init => {
    history.replaceState({}, '', '?_task=mail&_action=preview&_uid=12&_framed=1');
    const link = add(http);
    const child = document.createElement('span');
    link.append(child);
    expect(click(child, init).defaultPrevented).toBe(true);
    expect(native).not.toHaveBeenCalled();
    expect(prompt.mock.calls[0]![0]).toMatchObject({ action: 'confirm', host: 'news.example', scheme: 'http' });
    expect(JSON.stringify(prompt.mock.calls[0]![0])).not.toMatch(/sentinel|private/);
    expect(navigate).not.toHaveBeenCalled();
    answer()(true);
    answer()(true);
    expect(navigate).toHaveBeenCalledExactlyOnceWith(http, false);
    expect(dismiss).toHaveBeenCalledTimes(1);
    expect(document.activeElement).toBe(link);
  },
);

it('opens an approved HTTP destination with no opener or referrer', () => {
  guard.setEnabled(false);
  guard = createNavigationGuard(prompt);
  guard.setEnabled(true);
  const open = vi.spyOn(window, 'open').mockReturnValue(null);
  click(add(http));
  expect(open).not.toHaveBeenCalled();
  answer()(true);
  expect(open).toHaveBeenCalledExactlyOnceWith(http, '_blank', 'noopener,noreferrer');
});

it('requires a separate app decision and handles image maps', () => {
  const app = 'zoommtg://zoom.us/join?confno=123';
  const area = add(app, body, 'area');
  click(area);
  expect(prompt.mock.calls[0]![0]).toMatchObject({ action: 'confirm', scheme: 'zoommtg' });
  expect(JSON.stringify(prompt.mock.calls[0]![0])).not.toContain('123');
  answer()(false);
  expect(navigate).not.toHaveBeenCalled();
  click(area);
  answer()(true);
  expect(navigate).toHaveBeenCalledExactlyOnceWith(app, true);
});

it('blocks a listed host before normal HTTPS handling or HTTP confirmation', () => {
  DEFAULT_CONFIG.userBlockDomains.push('News.Example.');
  for (const scheme of ['http', 'https']) {
    click(add(scheme + '://sub.news.example/'));
    expect(prompt.mock.calls.at(-1)![0].action).toBe('block');
    answer()(true);
  }
  expect(native).not.toHaveBeenCalled();
  expect(navigate).not.toHaveBeenCalled();
});

it('confirms only the affected HTTPS link and preserves the real destination after approval', () => {
  const link = add('https://scοpe.test/private?token=secret');
  link.textContent = 'scope.test';
  const actual = new URL(link.href);
  click(link);
  expect(prompt.mock.calls[0]![0]).toMatchObject({
    action: 'confirm', host: actual.hostname, scheme: 'https', reference: 'scope.test',
  });
  expect(JSON.stringify(prompt.mock.calls[0]![0])).not.toMatch(/token|secret|private/);
  answer()(false);
  expect(navigate).not.toHaveBeenCalled();
  click(add('https://scope.test/'));
  expect(native).toHaveBeenCalledTimes(1);
  click(link);
  answer()(true);
  expect(navigate).toHaveBeenCalledExactlyOnceWith(actual.href, false);
  DEFAULT_CONFIG.userBlockDomains.push(actual.hostname);
  click(link);
  expect(prompt.mock.calls.at(-1)![0].action).toBe('block');
  answer()(true);
  expect(navigate).toHaveBeenCalledTimes(1);
});

it('invalidates a comparison when the visible domain changes, even if restored', () => {
  const link = add('https://tearn.example');
  link.textContent = 'team.example';
  click(link);
  const approve = answer();
  link.firstChild!.nodeValue = 'changed.example';
  link.firstChild!.nodeValue = 'team.example';
  approve(true);
  expect(navigate).not.toHaveBeenCalled();
});

it('confirms an unmatched confusable label and includes HTTP risk when present', () => {
  const link = add('http://ѕсоре.test');
  click(link);
  const notice = prompt.mock.calls[0]![0];
  expect(notice.reference).toBeUndefined();
  expect(notice.reason).toMatch(/混淆.*未加密/);
  answer()(false);
  expect(navigate).not.toHaveBeenCalled();
});

it.each([
  { href: 'https://news.example/report%2ELNK?sentinel=hidden', reason: '下載' },
  { href: 'https://news.example/share', download: 'private.MSI', reason: '下載' },
  { href: 'https://private:sentinel@news.example/path', reason: '登入資訊' },
  { href: 'https://news.example:8443/path', reason: '非預設連接埠' },
  { href: 'https://bit.ly/sentinel', reason: '縮網址可能轉址，最終目的地尚未確認' },
  { href: 'https://tinyurl.com/sentinel', reason: '縮網址可能轉址，最終目的地尚未確認' },
  { href: 'https://t.co/sentinel', reason: '縮網址可能轉址，最終目的地尚未確認' },
  { href: 'https://192.0.2.5/path', reason: 'IP 位址' },
  { href: 'https://[2001:db8::1]/path', reason: 'IP 位址' },
  { href: 'https://news.example/path', label: 'my.ntu.edu.tw', reason: '實際目的地不同' },
  { href: 'https://ntu.edu.tw.news.example/path', reason: '臺大網域相似' },
  {
    href: 'https://news.example/?next=https%3A%2F%2Fnext.example%2Fprivate%3Fsentinel%3Dhidden',
    redirectHost: 'next.example', reason: '網址包含可能轉址的網域，最終目的地尚未確認',
  },
])('confirms $reason on the affected URL', ({ href, label, download, redirectHost, reason }) => {
  const link = add(href);
  if (label) link.textContent = label;
  if (download) link.setAttribute('download', download);
  expect(click(link).defaultPrevented).toBe(true);
  const notice = prompt.mock.calls[0]![0];
  expect(notice.action).toBe('confirm');
  expect(notice.reason).toContain(reason);
  expect(notice.redirectHost).toBe(redirectHost);
  expect(JSON.stringify(notice)).not.toMatch(/private|sentinel|hidden/);
  expect(native).not.toHaveBeenCalled();
  expect(navigate).not.toHaveBeenCalled();
  answer()(true);
  expect(navigate).toHaveBeenCalledExactlyOnceWith(new URL(href).href, false);
});

it.each([
  'https://news.example:443/path',
  'https://news.example/?next=https%3A%2F%2F%5Bbad',
  'https://news.example/?next=https%253A%252F%252Fother.example',
  'https://news.example/?next=https%3A%2F%2Fsub.news.example%2F',
  'https://news.example/?next=https%3A%2F%2Fsub.news.example%2F%3Fnext%3Dhttps%253A%252F%252Fother.example',
  'https://news.example/?unrelated=https%3A%2F%2Fother.example',
  'https://news.example/?filename=setup.exe',
  'https://news.example/report.pdf#setup.msi',
])('passes an ordinary target with an irrelevant or malformed URL component %s', href => {
  const link = add(href);
  link.setAttribute('download', 'notes.pdf');
  click(link);
  expect(native).toHaveBeenCalledTimes(1);
  expect(prompt).not.toHaveBeenCalled();
});

it('honors the allow list for weak hints and preserves stronger findings', () => {
  DEFAULT_CONFIG.userAllowDomains.push('bit.ly');
  click(add('https://bit.ly/ordinary'));
  click(add('https://bit.ly/report.msi'));
  expect(native).toHaveBeenCalledTimes(1);
  expect(prompt).toHaveBeenCalledTimes(1);
  expect(prompt.mock.calls[0]![0].reason).toContain('下載');
});

it('keeps only same-message, exact-URL source evidence', () => {
  const url = 'https://news.example/open?q=sentinel';
  const source = { href: url, text: 'my.ntu.edu.tw', host: 'news.example' };
  guard.setSource('INBOX/8', [source]);
  click(add(url));
  guard.setSource('INBOX/7', [source]);
  click(add(url.replace('sentinel', 'other')));
  click(add(` ${url}`));
  click(add(url));
  expect(native).toHaveBeenCalledTimes(3);
  expect(prompt).toHaveBeenCalledTimes(1);
  expect(prompt.mock.calls[0]![0]).toMatchObject({ action: 'confirm', displayedHost: 'my.ntu.edu.tw' });
  expect(JSON.stringify(prompt.mock.calls[0]![0])).not.toContain('sentinel');
  answer()(true);
  expect(navigate).toHaveBeenCalledExactlyOnceWith(url, false);
  history.replaceState({}, '', show.replace('_uid=7', '_uid=8'));
  click(add(url));
  history.replaceState({}, '', show);
  click(add(url));
  expect(native).toHaveBeenCalledTimes(5);
});

it('retains a stripped download warning for the original URL only', () => {
  const href = 'https://news.example/download';
  const source = { href, host: 'news.example', text: 'News', downloadName: 'private.msi' };
  guard.setSource('INBOX/7', [source]);
  click(add(href + '/other'));
  expect(native).toHaveBeenCalledTimes(1);
  click(add(href));
  expect(prompt.mock.calls[0]![0].reason).toContain('下載');
  expect(JSON.stringify(prompt.mock.calls)).not.toContain('private.msi');
});

it('uses the current label when source labels for a repeated URL disagree', () => {
  const href = 'https://news.example/';
  const source = { href, host: 'news.example', text: 'my.ntu.edu.tw' };
  guard.setSource('INBOX/7', [source, { ...source, text: '閱讀更多' }]);
  const link = add(href);
  link.textContent = '閱讀更多';
  click(link);
  expect(native).toHaveBeenCalledTimes(1);
  link.textContent = 'my.ntu.edu.tw';
  click(link);
  expect(prompt.mock.calls[0]![0].displayedHost).toBe('my.ntu.edu.tw');
});

it('confirms only matching flagged URLs and drops stale report approvals', () => {
  const url = 'https://news.example/?token=sentinel';
  const link = add(url);
  guard.setFlagged('INBOX/8', [url]);
  click(link);
  guard.setFlagged('INBOX/7', [url]);
  click(add(url.replace('sentinel', 'other')));
  click(link);
  expect(native).toHaveBeenCalledTimes(2);
  expect(prompt.mock.calls[0]![0]).toMatchObject({ action: 'confirm', reason: expect.stringContaining('VirusTotal') });
  expect(JSON.stringify(prompt.mock.calls[0]![0])).not.toMatch(/token|sentinel/);
  const first = answer();
  guard.setFlagged('INBOX/7', []);
  first(true);
  expect(navigate).not.toHaveBeenCalled();

  guard.setFlagged('INBOX/7', [url]);
  click(link);
  guard.setFlagged('INBOX/7', [url, 'https://other.example/']);
  answer()(true);
  expect(navigate).toHaveBeenCalledExactlyOnceWith(url, false);
  DEFAULT_CONFIG.userBlockDomains.push('news.example');
  click(link);
  expect(prompt.mock.calls.at(-1)![0].action).toBe('block');
  answer()(true);
  expect(navigate).toHaveBeenCalledTimes(1);
});

it('drops evidence when the body changes and dismisses warnings on policy updates', () => {
  const url = 'https://news.example/';
  guard.setFlagged('INBOX/7', [url]);
  const replacement = body.cloneNode(false) as HTMLElement;
  body.replaceWith(replacement);
  body = replacement;
  click(add(url));
  expect(native).toHaveBeenCalledTimes(1);

  click(add(http));
  const approve = answer();
  guard.clearEvidence();
  approve(true);
  expect(dismiss).toHaveBeenCalledTimes(1);
  expect(navigate).not.toHaveBeenCalled();
});

it('ignores controls outside the body, non-message pages and right clicks', () => {
  click(add(http, document.body));
  const link = add(http);
  click(link, { button: 2 });
  history.replaceState({}, '', '?_task=mail');
  click(link);
  expect(prompt).not.toHaveBeenCalled();
  expect(native).toHaveBeenCalledTimes(3);
});

it('rejects a base URL that rewrites a fragment or changes a scheme-relative link', () => {
  const base = document.createElement('base');
  base.href = 'http://elsewhere.example/';
  document.head.append(base);
  for (const href of ['#section', '//news.example/']) {
    click(add(href));
    expect(prompt.mock.calls.at(-1)![0].action).toBe('invalid');
    answer()(false);
  }
  expect(native).not.toHaveBeenCalled();
});

it.each(['href', 'download', 'removed', 'reinserted', 'replaced', 'resolved', 'message', 'disable', 'pagehide', 'policy'])(
  'discards approval after a change to %s', change => {
    const link = add(http);
    click(link);
    const approve = answer();
    switch (change) {
      case 'href': link.setAttribute('href', ' ' + http); break;
      case 'download': link.setAttribute('download', 'another.exe'); link.removeAttribute('download'); break;
      case 'removed': link.remove(); break;
      case 'reinserted': link.remove(); body.append(link); break;
      case 'replaced': link.replaceWith(link.cloneNode(true)); break;
      case 'resolved': Object.defineProperty(link, 'href', { value: 'http://other.example/' }); break;
      case 'message': history.replaceState({}, '', show.replace('_uid=7', '_uid=8')); break;
      case 'disable': guard.setEnabled(false); guard.setEnabled(true); break;
      case 'pagehide': window.dispatchEvent(new Event('pagehide')); break;
      case 'policy': DEFAULT_CONFIG.userBlockDomains.push('news.example'); break;
    }
    approve(true);
    expect(navigate).not.toHaveBeenCalled();
    expect(dismiss).toHaveBeenCalledTimes(1);
  },
);

it('disables and re-enables without duplicate handlers', () => {
  const link = add(http);
  click(link);
  guard.setEnabled(false);
  expect(dismiss).toHaveBeenCalledTimes(1);
  click(link);
  expect(native).toHaveBeenCalledTimes(1);
  guard.setEnabled(true);
  guard.setEnabled(true);
  click(link);
  expect(prompt).toHaveBeenCalledTimes(2);
  answer()(false);
  expect(navigate).not.toHaveBeenCalled();
});

it('checks raw and resolved links on the DOM-only fallback', () => {
  add('/relative');
  add(http, body, 'area');
  add('https://www.ntu.edu.tw/');
  const mail = ntuWebmailAdapter.readFromDom(ntuWebmailAdapter.getOpenMessage()!)!;
  expect(mail.links[0]?.href).toBe('/relative');
  const result = analyzeMailDetailed(mail);
  expect(result.coverage).toContain('dom-only');
  expect(result.verdict.signals.map(s => s.id)).toEqual(expect.arrayContaining(['link.unrecognized-target', 'link.insecure-http']));
});

describe('dialog', () => {
  afterEach(() => {
    Reflect.deleteProperty(HTMLDialogElement.prototype, 'showModal');
    Reflect.deleteProperty(HTMLDialogElement.prototype, 'close');
  });

  it('focuses cancel, ignores synthetic approval, handles Escape and offers no blocked override', () => {
    const roots = vi.spyOn(Element.prototype, 'attachShadow');
    Object.defineProperty(HTMLDialogElement.prototype, 'showModal', {
      configurable: true, value(this: HTMLDialogElement) { this.open = true; this.querySelector('button')?.focus(); },
    });
    Object.defineProperty(HTMLDialogElement.prototype, 'close', {
      configurable: true, value(this: HTMLDialogElement) { this.open = false; },
    });
    guard.setEnabled(false);
    guard = createNavigationGuard(undefined, navigate);
    guard.setEnabled(true);
    const link = add(http);
    click(link);
    const root = roots.mock.results.at(-1)!.value as ShadowRoot;
    const dialog = root.querySelector('dialog')!;
    expect(root.activeElement?.textContent).toBe('取消');
    expect(dialog.textContent).toContain('未加密');
    expect(dialog.textContent).not.toMatch(/sentinel|private/);
    dialog.querySelectorAll('button')[1]!.click();
    expect(navigate).not.toHaveBeenCalled();
    dialog.dispatchEvent(new Event('cancel', { cancelable: true }));
    expect(document.activeElement).toBe(link);
    expect(dialog.isConnected).toBe(false);
    const suspicious = add('https://tearn.test/secret');
    suspicious.textContent = 'team.test';
    click(suspicious);
    const review = (roots.mock.results.at(-1)!.value as ShadowRoot).querySelector('dialog')!;
    expect([...review.querySelectorAll('bdi')].map(e => e.textContent)).toEqual(['tearn.test', 'team.test']);
    expect(review.textContent).not.toMatch(/外部應用程式|未加密|secret/);
    review.dispatchEvent(new Event('cancel', { cancelable: true }));
    click(add('https://news.example/?redirect=https://next.example/private'));
    const redirect = (roots.mock.results.at(-1)!.value as ShadowRoot).querySelector('dialog')!;
    expect(redirect.textContent).toContain('可能轉址的網域');
    expect([...redirect.querySelectorAll('bdi')].map(e => e.textContent)).toEqual(['news.example', 'next.example']);
    expect(redirect.textContent).not.toContain('private');
    redirect.dispatchEvent(new Event('cancel', { cancelable: true }));
    click(add('data:,example'));
    const blocked = (roots.mock.results.at(-1)!.value as ShadowRoot).querySelector('dialog')!;
    expect(blocked.querySelectorAll('button')).toHaveLength(1);
    blocked.querySelector('button')!.click();
    expect(blocked.isConnected).toBe(false);
    expect(navigate).not.toHaveBeenCalled();
  });
});

describe('URL privacy', () => {
  const tracked = 'https://news.example/article?id=1&utm_source=synthetic-secret&id=2#part';
  const clean = 'https://news.example/article?id=1&id=2#part';

  function showCleanup() {
    const panel = document.createElement('div');
    document.body.prepend(panel);
    guard.showCleanup('INBOX/7', panel);
    return panel;
  }

  it('rechecks identifiers at click time without leaking them or prompting for tracking alone', () => {
    const link = add(tracked);
    click(link);
    expect(native).toHaveBeenCalledOnce();
    expect(prompt).not.toHaveBeenCalled();
    link.setAttribute('href', 'https://news.example/?email=synthetic-secret%40example.org');
    click(link, { button: 1 });
    const notice = prompt.mock.calls[0]![0];
    expect(notice.reason).toContain('個人識別');
    expect(JSON.stringify(notice)).not.toMatch(/synthetic|%40/);
    answer()(false);
    expect(navigate).not.toHaveBeenCalled();
    expect(showCleanup().querySelector('button')).toBeNull();
  });

  it('limits recipient matches to the active message and target, clearing them on disable', () => {
    const href = 'https://news.example/course?ref=b12345678';
    const link = add(href);
    const source = { href, text: '', host: 'news.example' };
    guard.setSource('INBOX/7', [source], ['b12345678@ntu.edu.tw']);
    click(add(href.replace('78', '79')));
    expect(prompt).not.toHaveBeenCalled();
    click(link);
    expect(prompt).toHaveBeenCalledOnce();
    expect(JSON.stringify(prompt.mock.calls[0]![0])).not.toContain('b12345678');
    guard.setEnabled(false);
    guard.setEnabled(true);
    answer()(true);
    expect(navigate).not.toHaveBeenCalled();
    click(link);
    guard.setSource('INBOX/7', [source], ['b12345678@ntu.edu.tw']);
    history.replaceState({}, '', show.replace('_uid=7', '_uid=8'));
    click(link);
    expect(native).toHaveBeenCalledTimes(3);
  });

  it('keeps the default link intact and requests explicit approval for a clean copy', () => {
    const link = add(tracked);
    add('https://news.example/reset?token=synthetic&utm_source=test');
    const panel = showCleanup();
    expect(panel.querySelectorAll('button')).toHaveLength(1);
    expect(panel.textContent).toContain('utm_source');
    expect(panel.innerHTML).not.toMatch(/synthetic|article|#part|id=1/);
    panel.querySelector('button')!.click();
    expect(navigate).not.toHaveBeenCalled();
    expect(prompt.mock.calls[0]![0].reason).toContain('utm_source');
    answer()(true);
    answer()(true);
    expect(navigate).toHaveBeenCalledExactlyOnceWith(clean, false);
    expect(link.getAttribute('href')).toBe(tracked);
    click(link);
    expect(native).toHaveBeenCalledOnce();
  });

  it('removes the preview and invalidates retained controls when leaving the message', () => {
    add(tracked);
    const panel = showCleanup();
    const button = panel.querySelector('button')!;
    guard.clearEvidence();
    expect(panel.querySelector('.cleanup')).toBeNull();
    button.click();
    expect(prompt).not.toHaveBeenCalled();
  });

  it('applies current domain blocks, display warnings and exact reputation to the cleaned link', () => {
    const link = add(tracked);
    link.textContent = 'www.ntu.edu.tw';
    guard.setFlagged('INBOX/7', [clean]);
    const button = showCleanup().querySelector('button')!;
    button.click();
    expect(prompt.mock.calls[0]![0]).toMatchObject({
      reason: expect.stringContaining('VirusTotal'), displayedHost: 'www.ntu.edu.tw',
    });
    answer()(false);
    DEFAULT_CONFIG.userBlockDomains.push('news.example');
    button.click();
    expect(prompt.mock.calls[1]![0].action).toBe('block');
    answer()(true);
    expect(navigate).not.toHaveBeenCalled();
  });

  it.each(['before', 'during', 'policy', 'evidence', 'disable', 'message'])('rejects stale cleanup after %s changes', change => {
    const link = add(tracked);
    const button = showCleanup().querySelector('button')!;
    if (change === 'before') {
      link.setAttribute('href', tracked + '2');
      button.click();
      expect(prompt).not.toHaveBeenCalled();
      return;
    }
    button.click();
    const approve = answer();
    if (change === 'during') link.setAttribute('href', tracked + '2');
    if (change === 'policy') DEFAULT_CONFIG.userBlockDomains.push('news.example');
    if (change === 'evidence') guard.setFlagged('INBOX/7', [clean]);
    if (change === 'disable') guard.setEnabled(false);
    if (change === 'message') history.replaceState({}, '', show.replace('_uid=7', '_uid=8'));
    approve(true);
    expect(navigate).not.toHaveBeenCalled();
  });
});
