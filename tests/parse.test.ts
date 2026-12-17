import { describe, expect, it } from 'vitest';
import { parseEml } from '../src/core/parse/mime';
import { loadFixture, TEST_CONFIG } from './helpers';

describe('parseEml', () => {
  it('decodes a Chinese display name and subject', async () => {
    const mail = await parseEml(loadFixture('ntu-cc-legit.eml'), TEST_CONFIG);
    expect(mail.source).toBe('eml');
    expect(mail.from).toEqual({ name: '臺大計算機中心', address: 'noreply@cc.ntu.edu.tw', domain: 'cc.ntu.edu.tw' });
    expect(mail.subject).toBe('【計中】校園網路維護公告');
    expect(mail.links.map((l) => l.host)).toEqual(['www.cc.ntu.edu.tw']);
  });

  it('trusts the sending server of internal mail (all hops inside NTU)', async () => {
    const mail = await parseEml(loadFixture('real-ntu-cool.eml'), TEST_CONFIG);
    expect(mail.auth).toMatchObject({ authservId: 'mx1.cool.ntu.edu.tw', smtpAuth: 'pass', spf: 'none', dmarc: 'none' });
  });

  it('reads the gateway result of a real external mail', async () => {
    const mail = await parseEml(loadFixture('real-external-trapa.eml'), TEST_CONFIG);
    expect(mail.auth).toMatchObject({ authservId: 'mailgw2.ntu.edu.tw', spf: 'pass', dkim: 'pass', dmarc: 'pass' });
  });

  it('ignores a fake internal result sent from outside', async () => {
    const mail = await parseEml(loadFixture('forged-internal-auth.eml'), TEST_CONFIG);
    expect(mail.auth).toBeNull();
  });

  it('reads the gateway result of an external mail', async () => {
    const mail = await parseEml(loadFixture('lookalike-ntu-edu-tw.eml'), TEST_CONFIG);
    expect(mail.auth).toMatchObject({
      authservId: 'mailgw2.ntu.edu.tw',
      spf: 'pass',
      dkim: 'pass',
      dmarc: 'pass',
      dkimDomains: ['ntu-edu.tw'],
    });
  });

  it('ignores an Authentication-Results header written by the attacker', async () => {
    const mail = await parseEml(loadFixture('forged-auth-header.eml'), TEST_CONFIG);
    expect(mail.auth).toMatchObject({ spf: 'fail', dkim: 'none', dmarc: 'fail' });
  });

  it('has no auth result when the server is not trusted', async () => {
    const mail = await parseEml(loadFixture('gmail-display-name.eml'), { ...TEST_CONFIG, trustedAuthservIds: [] });
    expect(mail.auth).toBeNull();
  });

  it('still parses a mail cut off part-way (the list scan reads only the first bytes)', async () => {
    const full = loadFixture('gmail-display-name.eml');
    const headerEnd = Buffer.from(full).indexOf('\n\n');
    // cut inside the body, inside the attachment, and just before the end
    for (const cut of [headerEnd + 30, full.length - 60, full.length - 10]) {
      const mail = await parseEml(full.slice(0, cut), TEST_CONFIG);
      expect(mail.from?.address).toBe('ntu.cc.notice@gmail.com');
      expect(mail.auth?.authservId).toBe('mailgw2.ntu.edu.tw');
    }
  });

  it('extracts html links, text, reply-to and attachments', async () => {
    const mail = await parseEml(loadFixture('gmail-display-name.eml'), TEST_CONFIG);
    expect(mail.from?.name).toBe('臺大計算機中心 NTU CC');
    expect(mail.text).toContain('請開啟附件完成帳號驗證');
    expect(mail.links[0]).toMatchObject({ host: 'ntu-verify.example.org', text: 'https://my.ntu.edu.tw' });
    expect(mail.attachments).toHaveLength(1);
    expect(mail.attachments[0]).toMatchObject({ filename: '帳號驗證.html', mimeType: 'text/html' });
    expect(mail.attachments[0]!.size).toBeGreaterThan(0);

    const lookalike = await parseEml(loadFixture('lookalike-ntu-edu-tw.eml'), TEST_CONFIG);
    expect(lookalike.replyTo.map((a) => a.domain)).toEqual(['mail-support.example.com']);
  });
});
