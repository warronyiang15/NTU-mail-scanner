import { describe, expect, it } from 'vitest';
import { matchesAuthservId, parseAuthResultsValue, pickTrustedAuthResults } from '../src/core/parse/auth-results';

describe('parseAuthResultsValue', () => {
  it('parses spf / dkim / dmarc and ignores comments', () => {
    const r = parseAuthResultsValue(
      'mx.ntu.edu.tw; spf=pass (sender IP is 1.2.3.4) smtp.mailfrom=a.com; dkim=pass header.d=a.com; dmarc=fail (p=none) header.from=a.com',
    );
    expect(r).toMatchObject({ authservId: 'mx.ntu.edu.tw', spf: 'pass', dkim: 'pass', dmarc: 'fail', dkimDomains: ['a.com'] });
  });

  it('treats dkim as pass if any signature passes', () => {
    const r = parseAuthResultsValue('mx; dkim=fail header.d=x.com; dkim=pass header.d=y.com');
    expect(r.dkim).toBe('pass');
    expect(r.dkimDomains).toEqual(['y.com']);
  });

  it('reports missing methods as none', () => {
    expect(parseAuthResultsValue('mx; none').spf).toBe('none');
  });

  it('handles unknown method names without reading inherited object properties', () => {
    const result = parseAuthResultsValue('mx; constructor=pass; toString=fail; spf=fail; dkim=pass header.d=example.org');
    expect(result).toMatchObject({ spf: 'fail', dkim: 'pass', dkimDomains: ['example.org'] });
  });

  it('ignores nested and escaped comments without hiding later results', () => {
    const nested = '('.repeat(20_000) + 'note' + ')'.repeat(20_000);
    expect(parseAuthResultsValue(`mx; spf=fail ${nested}; dkim=pass header.d=example.org`).dkim).toBe('pass');
    expect(parseAuthResultsValue('mx; spf=fail (note \\) ; dkim=pass); dkim=fail').dkim).toBe('fail');
  });
});

describe('real NTU headers (2026-12-17)', () => {
  it('parses the external gateway format and uses only the smtp.mailfrom SPF result', () => {
    const r = parseAuthResultsValue(
      'mailgw2.ntu.edu.tw; spf=None smtp.pra=service@trapa.tw; spf=Pass smtp.mailfrom=service@trapa.tw; spf=None smtp.helo=postmaster@mail-pg1-f177.google.com; dkim=pass (signature verified) header.i=@trapa.tw; dmarc=pass (p=none dis=none) d=trapa.tw',
    );
    expect(r).toMatchObject({
      authservId: 'mailgw2.ntu.edu.tw',
      spf: 'pass',
      dkim: 'pass',
      dmarc: 'pass',
      smtpAuth: 'none',
      dkimDomains: ['trapa.tw'],
    });
  });

  it('does not let a passing HELO hide a failing mailfrom', () => {
    const r = parseAuthResultsValue('mailgw2.ntu.edu.tw; spf=Fail smtp.mailfrom=a@x.com; spf=Pass smtp.helo=x.com');
    expect(r.spf).toBe('fail');
  });

  it('parses the internal NTU COOL format (SMTP AUTH only)', () => {
    const r = parseAuthResultsValue('mx1.cool.ntu.edu.tw;\tauth=pass smtp.mailfrom=ntu-cool@cool.ntu.edu.tw');
    expect(r).toMatchObject({ authservId: 'mx1.cool.ntu.edu.tw', smtpAuth: 'pass', spf: 'none', dmarc: 'none' });
  });
});

describe('matchesAuthservId', () => {
  it('matches a domain and its subdomains with a leading dot', () => {
    expect(matchesAuthservId('mx1.cool.ntu.edu.tw', '.ntu.edu.tw')).toBe(true);
    expect(matchesAuthservId('ntu.edu.tw', '.ntu.edu.tw')).toBe(true);
    expect(matchesAuthservId('ntu.edu.tw.evil.com', '.ntu.edu.tw')).toBe(false);
    expect(matchesAuthservId('evilntu.edu.tw', '.ntu.edu.tw')).toBe(false);
  });

  it('matches the gateway pattern', () => {
    expect(matchesAuthservId('mailgw2.ntu.edu.tw', 'mailgw*.ntu.edu.tw')).toBe(true);
    expect(matchesAuthservId('MAILGW10.ntu.edu.tw', 'mailgw*.ntu.edu.tw')).toBe(true);
  });

  it('does not let * cross a dot or match lookalikes', () => {
    expect(matchesAuthservId('mailgw.evil.ntu.edu.tw', 'mailgw*.ntu.edu.tw')).toBe(false);
    expect(matchesAuthservId('mailgw2.ntu.edu.tw.evil.com', 'mailgw*.ntu.edu.tw')).toBe(false);
    expect(matchesAuthservId('mailgw2xntu.edu.tw', 'mailgw*.ntu.edu.tw')).toBe(false);
  });
});

describe('pickTrustedAuthResults', () => {
  const ar = (value: string) => ({ key: 'authentication-results', value });
  const rcv = (value: string) => ({ key: 'received', value });
  const config = { trustedAuthservIds: ['.ntu.edu.tw'], internalNetworks: ['140.112.0.0/16'] };
  const entry = rcv('from evil.example ([198.51.100.7]) by mailgw2.ntu.edu.tw with ESMTP');

  it('uses the topmost trusted header above the entry point', () => {
    const r = pickTrustedAuthResults(
      [ar('mailgw2.ntu.edu.tw; spf=fail'), entry, ar('mailgw2.ntu.edu.tw; spf=pass')],
      config,
    );
    expect(r?.spf).toBe('fail');
  });

  it('ignores headers below the entry point even if no gateway result exists', () => {
    expect(pickTrustedAuthResults([entry, ar('mx1.cool.ntu.edu.tw; auth=pass')], config)).toBeNull();
  });

  it('ignores results from servers outside NTU', () => {
    expect(pickTrustedAuthResults([ar('mx.google.com; spf=pass'), entry], config)).toBeNull();
  });

  it('trusts nothing when the mail has no Received line', () => {
    expect(pickTrustedAuthResults([ar('mailgw2.ntu.edu.tw; spf=pass')], config)).toBeNull();
  });
});
