import { describe, expect, it, vi } from 'vitest';
import { cleanMarketingUrl, createUrlPrivacyInspector, inspectUrlPrivacy } from '../src/core/util/url-privacy';

const none = { tracking: false, personal: false, email: false, student: false };
const student = 'b12345678';
const recipients = [student + '@msa.ntu.edu.tw', 'example+sentinel@example.test'];
const inspectForRecipient = createUrlPrivacyInspector(recipients);

describe('inspectUrlPrivacy', () => {
  it('finds encoded recipient addresses in the query, path, and fragment', () => {
    const encoded = encodeURIComponent(recipients[1]!);
    for (const url of [
      'https://example.test/updates?ref=' + encoded,
      'https://example.test/updates/' + encoded,
      '//example.test/updates#view?ref=' + encoded,
    ]) {
      expect(inspectForRecipient(url)).toEqual({ ...none, personal: true, email: true });
      expect(inspectUrlPrivacy(url)).toEqual({ ...none, personal: true, email: true });
    }
  });

  it('compares recipient values even when an address uses a non-ASCII local part', () => {
    const address = '測試@example.test';
    const url = 'https://example.test/updates?ref=' + encodeURIComponent(address);
    expect(createUrlPrivacyInspector([address])(url)).toEqual({ ...none, personal: true, email: true });
  });

  it('uses recipient context to confirm a student account and ignores ordinary IDs', () => {
    const url = 'https://example.test/form?reference=%4212345678';
    expect(inspectForRecipient(url)).toEqual({ ...none, personal: true, student: true });
    expect(inspectUrlPrivacy(url)).toEqual(none);
    expect(createUrlPrivacyInspector([student + '@example.test'])(url)).toEqual(none);
    expect(inspectForRecipient('https://example.test/?id=12345678')).toEqual(none);
    expect(inspectForRecipient(url + '9')).toEqual(none);
  });

  it.each(['recipient_id', 'subscriber', 'student_id', 'user_id', 'uid'])('labels a nonempty %s as opaque personal data', key => {
    const url = 'https://example.test/updates?' + key + '=12345678';
    expect(inspectUrlPrivacy(url)).toEqual({ ...none, personal: true });
  });

  it('recognizes marketing parameters and known redirect hosts', () => {
    for (const url of [
      'https://example.test/?%55TM_source=campaign',
      'https://example.test/?gclid=campaign',
      'https://example.test/?fbclid=campaign',
      'https://click.sng.link./campaign',
      '//bit.ly/campaign',
    ]) {
      expect(inspectUrlPrivacy(url)).toEqual({ ...none, tracking: true });
    }
    expect(inspectUrlPrivacy('https://bit.ly.example.test/')).toEqual(none);
  });

  it('returns only flags without altering the input or logging identifying values', () => {
    const original = 'https://example.test/?recipient=PRIVATE-RECIPIENT&utm_source=PRIVATE-CAMPAIGN';
    const log = vi.spyOn(console, 'log');
    const warn = vi.spyOn(console, 'warn');
    const error = vi.spyOn(console, 'error');
    try {
      const result = inspectForRecipient(original);
      expect(result).toEqual({ ...none, personal: true, tracking: true });
      expect(JSON.stringify(result)).not.toContain('PRIVATE');
      expect(original).toBe('https://example.test/?recipient=PRIVATE-RECIPIENT&utm_source=PRIVATE-CAMPAIGN');
      expect(log).not.toHaveBeenCalled();
      expect(warn).not.toHaveBeenCalled();
      expect(error).not.toHaveBeenCalled();
    } finally {
      log.mockRestore();
      warn.mockRestore();
      error.mockRestore();
    }
  });

  it.each([
    '', 'not a URL', 'https:///example.test/?utm_source=x',
    '//[broken?utm_source=x', 'mailto:student@example.test?utm_source=x',
  ])('ignores malformed and non-web targets (%s)', url => {
    expect(inspectForRecipient(url)).toEqual(none);
    expect(cleanMarketingUrl(url, recipients)).toBeUndefined();
  });
});

describe('cleanMarketingUrl', () => {
  it('preserves the scheme-relative target, path, encoding, order, duplicates, and fragment', () => {
    const url = '//Example.test/a%2fb/%E4%B8%AD?item=a+b&%75tm_source=one&item=A%2Bb&'
      + 'utm_source=two&item=%7E&FBCLID=value&empty&encoded=%26%3D#section%2f2';
    expect(cleanMarketingUrl(url)).toEqual({
      url: '//Example.test/a%2fb/%E4%B8%AD?item=a+b&item=A%2Bb&item=%7E&empty&encoded=%26%3D#section%2f2',
      removed: ['utm_source', 'fbclid'],
    });
  });

  it('removes the entire marketing query while preserving an empty fragment', () => {
    expect(cleanMarketingUrl('http://example.test?utm_term=campaign#g')).toEqual({
      url: 'http://example.test#g',
      removed: ['utm_term'],
    });
    expect(cleanMarketingUrl('https://example.test/?gclid=campaign#')).toEqual({
      url: 'https://example.test/#',
      removed: ['gclid'],
    });
  });

  it('leaves custom parameter names private and untouched', () => {
    const url = 'https://example.test/?utm_PRIVATEACCOUNT=source&%47CLID=campaign';
    const cleaned = cleanMarketingUrl(url);
    expect(cleaned).toEqual({
      url: 'https://example.test/?utm_PRIVATEACCOUNT=source',
      removed: ['gclid'],
    });
    expect(JSON.stringify(cleaned?.removed)).not.toContain('PRIVATE');
    expect(cleanMarketingUrl(cleaned!.url)).toBeUndefined();
  });

  it.each([
    'https://example.test/?utm_source=x&Ref=%73tudent%40example.test',
    'https://example.test/?utm_source=x&user_id=opaque',
    'https://example.test/?utm_source=x&reference=%4212345678',
    'https://myuser:mypass@example.test/?utm_source=x',
    'https://@example.test/?utm_source=x',
    'https://example.test/signed/item?utm_source=x',
    'https://example.test/content?utm_source=x&%73ig=opaque',
    'https://example.test/content?X-Amz-Credential=opaque&utm_source=x',
    'https://example.test/reset%50assword?utm_source=x',
    'https://example.test/content?verification_token=opaque&utm_source=x',
    'https://example.test/content?auth_key=opaque&utm_source=x',
    'https://example.test/one-time-link?utm_source=x',
    'https://example.test/invitation?utm_source=x',
    'https://login.example.test/?utm_source=x',
    'https://example.test/?utm_source=x#view?access_token=opaque',
    'https://example.test/?utm_source=x&continue=%2Fupdates',
    'https://example.test/?utm_source=x&some_field=https%3A%2F%2Fredirect.example.test',
    'https://click.sng.link/?utm_source=x',
    '//tinyurl.com/jump?utm_source=x',
    'https://example.test/?a=1&?utm_source=x',
    'https://example.test/?a=1&?fragment=x&utm_source=y',
    'https://example.test/?=opaque&utm_source=x',
    'https://example.test/?x=1&&utm_source=x',
    'https://example.test/?utm_source=x;other=1',
    'https://example.test/?utm_source=x&item=%GG',
    'https://example.test/?utm_source=x&item=%00',
    'https://example.test/a/../b?utm_source=x',
  ])('withholds a preview for protected or ambiguous targets (%s)', url => {
    expect(cleanMarketingUrl(url, recipients)).toBeUndefined();
  });
});
