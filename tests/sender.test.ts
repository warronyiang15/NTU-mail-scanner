import { describe, expect, it } from 'vitest';
import { checkSender } from '../src/core/checks/sender';
import { analyzeEml } from '../src/core/engine';
import { createMail, toAddress } from '../src/core/parse/mail';
import { parseEml } from '../src/core/parse/mime';
import type { Config, ParsedMail } from '../src/core/types';
import { loadFixture, TEST_CONFIG } from './helpers';

const ids = (mail: ParsedMail, config: Config = TEST_CONFIG) =>
  checkSender(mail, { config }).map((s) => s.id).sort();
const from = (name: string, address: string, extra: Partial<ParsedMail> = {}) =>
  createMail({ from: toAddress(name, address), ...extra });

describe('checkSender on the sample mails', () => {
  const fixtureIds = async (name: string) => ids(await parseEml(loadFixture(name), TEST_CONFIG));

  it('catches a Gmail account named after the NTU computer center', async () => {
    expect(await fixtureIds('gmail-display-name.eml')).toEqual(['sender.display-name-impersonation']);
  });

  it('catches the lookalike domain ntu-edu.tw', async () => {
    expect(await fixtureIds('lookalike-ntu-edu-tw.eml')).toEqual([
      'sender.display-name-impersonation',
      'sender.lookalike-domain',
      'sender.reply-to-mismatch',
    ]);
    const v = await analyzeEml(loadFixture('lookalike-ntu-edu-tw.eml'), TEST_CONFIG);
    expect(v.level).toBe('danger');
  });

  it.each([
    'ntu-cc-legit.eml',
    'real-ntu-cool.eml',
    'real-external-trapa.eml',
    // A forged @ntu.edu.tw From is auth.ts's job (DMARC), not a sender signal
    'fake-ntu-from-outside.eml',
    'forged-auth-header.eml',
  ])('adds nothing for %s', async (name) => {
    expect(await fixtureIds(name)).toEqual([]);
  });
});

describe('checkSender rules', () => {
  it('distinguishes independently owned sender and Reply-To tenants', () => {
    const mail = from('Notice', 'notice@first.github.io', { replyTo: [toAddress('', 'reply@second.github.io')] });
    expect(ids(mail)).toEqual(['sender.reply-to-mismatch']);
    expect(ids(from('notice@second.github.io', 'notice@first.github.io'))).toContain('sender.display-name-address');
  });

  it('does not flag NTU names sent from NTU', () => {
    expect(ids(from('臺大教務處', 'aca@ntu.edu.tw'))).toEqual([]);
  });

  it('does not flag Nanyang Technological University (also "NTU")', () => {
    expect(ids(from('NTU Singapore', 'news@ntu.edu.sg'))).toEqual([]);
  });

  it('flags a student club on Gmail using an NTU name (to be discussed, SPEC Q8)', () => {
    expect(ids(from('台大吉他社', 'ntuguitar@gmail.com'))).toEqual(['sender.display-name-impersonation']);
  });

  it('flags an address of another domain written inside the display name', () => {
    expect(ids(from('noreply@cc.ntu.edu.tw', 'evil@gmail.com'))).toContain('sender.display-name-address');
    // A name that is just the real address is normal
    expect(ids(from('someone@gmail.com', 'someone@gmail.com'))).toEqual([]);
  });

  it('gives a lower score to domains that only contain the word ntu', () => {
    const s = checkSender(from('Support', 'help@ntu-mail-verify.com'), { config: TEST_CONFIG });
    expect(s.map((x) => [x.id, x.points])).toEqual([['sender.ntu-keyword-domain', 2]]);
  });

  it('flags a Reply-To that imitates NTU', () => {
    const mail = from('Shop', 'news@shop.example', { replyTo: [toAddress('', 'help@ntu-edu.tw')] });
    expect(ids(mail)).toEqual(['sender.lookalike-reply-path', 'sender.reply-to-mismatch']);
  });

  it('flags a Return-Path that imitates NTU', () => {
    const mail = from('Shop', 'news@shop.example', { returnPath: '<bounce@ntu.edu.tw.evil.com>' });
    expect(ids(mail)).toEqual(['sender.lookalike-reply-path']);
  });

  it('respects the user block and allow lists', () => {
    const mail = from('臺大計中', 'x@ntu-edu.tw');
    expect(ids(mail, { ...TEST_CONFIG, userBlockDomains: ['ntu-edu.tw'] })).toEqual(['sender.user-blocked']);
    expect(ids(mail, { ...TEST_CONFIG, userAllowDomains: ['ntu-edu.tw'] })).toEqual([]);
  });

  it('does nothing without a sender (e.g. read from the page)', () => {
    expect(ids(createMail())).toEqual([]);
  });
});
