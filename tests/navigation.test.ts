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

it.each(['href', 'removed', 'reinserted', 'replaced', 'resolved', 'message', 'disable', 'pagehide', 'policy'])(
  'discards approval after a change to %s', change => {
    const link = add(http);
    click(link);
    const approve = answer();
    switch (change) {
      case 'href': link.setAttribute('href', ' ' + http); break;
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
    click(add('data:,example'));
    const blocked = (roots.mock.results.at(-1)!.value as ShadowRoot).querySelector('dialog')!;
    expect(blocked.querySelectorAll('button')).toHaveLength(1);
    blocked.querySelector('button')!.click();
    expect(blocked.isConnected).toBe(false);
    expect(navigate).not.toHaveBeenCalled();
  });
});
