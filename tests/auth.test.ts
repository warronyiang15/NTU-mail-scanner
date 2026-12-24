import { describe, expect, it } from 'vitest';
import { checkAuth } from '../src/core/checks/auth';
import { parseAuthResultsValue } from '../src/core/parse/auth-results';
import { createMail, toAddress } from '../src/core/parse/mail';
import { parseEml } from '../src/core/parse/mime';
import type { ParsedMail } from '../src/core/types';
import { loadFixture, TEST_CONFIG } from './helpers';

const run = (mail: ParsedMail) => checkAuth(mail, { config: TEST_CONFIG });
const ids = (mail: ParsedMail) => run(mail).map((s) => s.id).sort();

const EXTERNAL = [{ key: 'received', value: 'from mail.example (mail.example [203.0.113.5]) by mailgw2.ntu.edu.tw with ESMTP' }];
const INTERNAL = [{ key: 'received', value: 'from mail.cc.ntu.edu.tw (mail.cc.ntu.edu.tw [140.112.2.1]) by mx1.cc.ntu.edu.tw' }];

function mail(fromAddr: string, results: string, opts: { internal?: boolean; returnPath?: string } = {}) {
  return createMail({
    source: 'eml',
    from: toAddress('', fromAddr),
    returnPath: opts.returnPath ?? null,
    headers: opts.internal ? INTERNAL : EXTERNAL,
    auth: parseAuthResultsValue(`mailgw2.ntu.edu.tw; ${results}`),
  });
}

describe('checkAuth on the sample mails', () => {
  const fixtureIds = async (name: string) => ids(await parseEml(loadFixture(name), TEST_CONFIG));

  it('catches a forged @cc.ntu.edu.tw sender from outside (DMARC fail)', async () => {
    expect(await fixtureIds('fake-ntu-from-outside.eml')).toEqual(['auth.ntu-domain-spoofed']);
  });

  it('uses the gateway result, not the forged "pass" header below it, and flags the forgery', async () => {
    expect(await fixtureIds('forged-auth-header.eml')).toEqual(['auth.forged-results', 'auth.ntu-domain-spoofed']);
  });

  it('flags a forged NTU COOL result written below the entry point (+5)', async () => {
    const s = run(await parseEml(loadFixture('forged-internal-auth.eml'), TEST_CONFIG));
    expect(s.map((x) => [x.id, x.points])).toEqual([['auth.forged-results', 5]]);
    expect(s[0]!.evidence).toContain('mx1.cool.ntu.edu.tw');
  });

  it('gives a small reassurance for real internal NTU mail', async () => {
    expect(await fixtureIds('ntu-cc-legit.eml')).toEqual(['auth.ntu-verified']);
    expect(await fixtureIds('real-ntu-cool.eml')).toEqual(['auth.ntu-verified']);
  });

  it.each(['real-external-trapa.eml', 'gmail-display-name.eml', 'lookalike-ntu-edu-tw.eml'])(
    'adds nothing for %s',
    async (name) => {
      expect(await fixtureIds(name)).toEqual([]);
    },
  );

  it('gives no negative points when a lookalike domain passes everything (SPEC Q2)', async () => {
    const m = await parseEml(loadFixture('lookalike-ntu-edu-tw.eml'), TEST_CONFIG);
    expect(run(m).filter((s) => s.points < 0)).toEqual([]);
  });
});

describe('checkAuth when there is no trusted result', () => {
  it('continues analysis when an untrusted result contains an unusual method name', () => {
    const m = createMail({ source: 'eml', headers: [...EXTERNAL,
      { key: 'authentication-results', value: 'untrusted.example; constructor=pass' }],
    });
    expect(ids(m)).toEqual(['auth.no-gateway-result']);
  });

  it('keeps separately owned private-suffix tenants out of DKIM alignment', () => {
    expect(ids(mail('notice@first.github.io', 'dkim=pass header.d=second.github.io'))).toContain('auth.not-aligned');
    expect(ids(mail('notice@first.github.io', 'dkim=pass header.d=mail.first.github.io'))).not.toContain('auth.not-aligned');
  });

  it('warns at 0 points when only the page could be read', () => {
    const page = createMail({ source: 'dom', text: '...' });
    expect(run(page).map((x) => [x.id, x.points])).toEqual([['auth.page-only', 0]]);
  });

  it('warns at 0 points when the raw mail came from outside but NTU left no result', () => {
    const m = createMail({ source: 'eml', from: toAddress('', 'a@shop.example'), headers: EXTERNAL });
    expect(run(m).map((x) => [x.id, x.points])).toEqual([['auth.no-gateway-result', 0]]);
  });

  it('does not treat another company\'s result (e.g. Microsoft 365) as forged', () => {
    const m = createMail({
      source: 'eml',
      from: toAddress('', 'a@company.example'),
      headers: [...EXTERNAL, { key: 'authentication-results', value: 'spf=none; dkim=none (message not signed) header.d=none;dmarc=none action=none header.from=company.example;' }],
    });
    expect(ids(m)).toEqual(['auth.no-gateway-result']);
  });

  it('adds nothing for internal NTU mail without results', () => {
    const m = createMail({ source: 'eml', from: toAddress('', 'a@ntu.edu.tw'), headers: INTERNAL });
    expect(run(m)).toEqual([]);
  });
});

describe('checkAuth rules', () => {
  it('returns nothing when a trusted result exists but there is no From address', () => {
    expect(run(createMail({ source: 'eml', auth: parseAuthResultsValue('mailgw2.ntu.edu.tw; dmarc=fail') }))).toEqual([]);
  });

  it('accepts NTU mail from outside when DKIM is signed by NTU', () => {
    const m = mail('notice@ntu.edu.tw', 'spf=Pass smtp.mailfrom=x@sendgrid.net; dkim=pass header.d=ntu.edu.tw; dmarc=pass d=ntu.edu.tw');
    expect(ids(m)).toEqual(['auth.ntu-verified']);
  });

  it('flags NTU mail from outside that only passes for another domain', () => {
    const m = mail('notice@ntu.edu.tw', 'spf=Pass smtp.mailfrom=x@mailer.example; dkim=pass header.d=mailer.example; dmarc=fail d=ntu.edu.tw');
    expect(ids(m)).toEqual(['auth.ntu-domain-spoofed']);
  });

  it('does not judge internal NTU mail that has no SMTP AUTH', () => {
    expect(ids(mail('a@ntu.edu.tw', 'none', { internal: true }))).toEqual([]);
  });

  it('flags DMARC fail and does not repeat SPF / DKIM', () => {
    const m = mail('pay@bank.example', 'spf=Fail smtp.mailfrom=x@evil.example; dkim=fail header.d=bank.example; dmarc=fail d=bank.example');
    expect(run(m).map((s) => [s.id, s.points])).toEqual([['auth.dmarc-fail', 3]]);
  });

  it('flags SPF fail and softfail', () => {
    expect(ids(mail('a@shop.example', 'spf=Fail smtp.mailfrom=a@shop.example; dmarc=none'))).toEqual(['auth.spf-fail']);
    expect(ids(mail('a@shop.example', 'spf=SoftFail smtp.mailfrom=a@shop.example; dmarc=none'))).toEqual(['auth.spf-softfail']);
  });

  it('flags a broken DKIM signature', () => {
    const m = mail('a@shop.example', 'spf=Pass smtp.mailfrom=a@shop.example; dkim=fail header.d=shop.example; dmarc=none');
    expect(ids(m)).toEqual(['auth.dkim-fail']);
  });

  it('flags passes that belong to another domain when there is no DMARC verdict', () => {
    const m = mail('boss@company.example', 'spf=Pass smtp.mailfrom=x@bulk.example; dkim=pass header.d=bulk.example; dmarc=none');
    const s = run(m);
    expect(s.map((x) => x.id)).toEqual(['auth.not-aligned']);
    expect(s[0]!.evidence).toContain('bulk.example');
  });

  it('treats subdomains of the same organization as aligned', () => {
    const m = mail('news@shop.example', 'spf=Pass smtp.mailfrom=bounce@mail.shop.example; dkim=pass header.d=mail.shop.example; dmarc=none');
    expect(ids(m)).toEqual([]);
  });

  it('notes a sender domain with no authentication at all', () => {
    expect(ids(mail('a@old.example', 'spf=None smtp.mailfrom=a@old.example; dkim=none; dmarc=none'))).toEqual(['auth.none']);
  });

  it('adds nothing when everything passes and aligns', () => {
    expect(ids(mail('a@shop.example', 'spf=Pass smtp.mailfrom=a@shop.example; dkim=pass header.d=shop.example; dmarc=pass'))).toEqual([]);
  });
});
