import { describe, expect, it } from 'vitest';
import scamDomains from '../src/core/data/scam-domains.json';
import {
  checkContent,
  CONTENT_RULES,
  defangText,
  findScamDomain,
  MAX_SCAN_CHARS,
  normalizeEn,
  normalizeZh,
  SCAM_DOMAIN_COUNT,
  simplifiedShare,
} from '../src/core/checks/content';
import { analyzeEml, scanMail } from '../src/core/engine';
import { createMail } from '../src/core/parse/mail';
import { parseEml } from '../src/core/parse/mime';
import type { ParsedMail } from '../src/core/types';
import { loadFixture, TEST_CONFIG } from './helpers';

const run = (mail: ParsedMail) => checkContent(mail, { config: TEST_CONFIG });
const ids = (mail: ParsedMail) => run(mail).map((s) => s.id).sort();
const body = (text: string, subject = '') => ids(createMail({ text, subject }));
const points = (text: string, subject = '') => run(createMail({ text, subject })).reduce((a, s) => a + s.points, 0);

describe('checkContent on the sample mails', () => {
  const fixtureIds = async (name: string) => ids(await parseEml(loadFixture(name), TEST_CONFIG));

  it('catches the mailbox-full lure', async () => {
    expect(await fixtureIds('fake-ntu-from-outside.eml')).toEqual([
      'content.account-threat',
      'content.asks-credentials',
      'content.urgency',
    ]);
  });

  it('catches the account-expiry lure', async () => {
    expect(await fixtureIds('lookalike-ntu-edu-tw.eml')).toEqual([
      'content.account-threat',
      'content.asks-credentials',
      'content.urgency',
    ]);
  });

  it('catches "open the attachment to verify your account"', async () => {
    expect(await fixtureIds('gmail-display-name.eml')).toContain('content.asks-credentials');
  });

  it.each(['ntu-cc-legit.eml', 'real-ntu-cool.eml', 'real-external-trapa.eml'])(
    'adds nothing for %s',
    async (name) => {
      expect(await fixtureIds(name)).toEqual([]);
    },
  );
});

describe('normalization', () => {
  it('removes spaces and zero-width characters, makes full-width half-width and simplified traditional', () => {
    expect(normalizeZh('請 輸\u200b入 密码 ｏｔｐ')).toBe('請輸入密碼OTP');
  });

  it('undoes spellings spam uses to dodge filters', () => {
    expect(normalizeZh('加V信 稅剽 發漂 葆証')).toBe('加微信稅票發票保證');
  });

  it('turns line breaks into sentence ends, so matches stay in one sentence', () => {
    expect(normalizeZh('第一行\n\n第二行')).toBe('第一行。第二行');
    expect(body('請參加週五的講座。\n\n講者會分享如何保護密碼')).toEqual([]);
  });

  it('normalizes e-mail and clickhere in English', () => {
    expect(normalizeEn('Verify your E-mail account, ClickHere')).toBe('verify your email account, click here');
  });

  it('defeats spacing tricks', () => {
    expect(body('請 立 即 輸 入 您 的 密 碼')).toContain('content.asks-credentials');
  });
});

describe('Chinese phishing (wording seen in the DataCon 2023 and Nazario data)', () => {
  it('flags a mailbox suspended / quota full notice', () => {
    expect(body('您的邮箱使用即将达到容量上限，为了避免帐户被关闭，请点击这里升级。')).toContain('content.account-threat');
    expect(body('', '邮箱安全警告:您的邮箱账户已暂停收发信权限！')).toContain('content.account-threat');
    expect(body('', '关于xxx@example.cn邮箱停用保留通知！')).toContain('content.account-threat');
  });

  it('flags a fake mail-system migration that asks you to log in', () => {
    const s = body('系统通知：本系统将对邮件系统进行切换，请点击登陆完成原邮件系统中用户邮件至云邮箱的迁移。');
    expect(s).toEqual(expect.arrayContaining(['content.asks-credentials', 'content.fake-it-notice']));
  });

  it('flags subsidy and tax refund lures', () => {
    expect(body('', '个人劳动（补贴）已下发，务必查收附件')).toContain('content.money-lure');
    expect(body('关于一般纳税人退税申报的通知，请点击链接填写')).toContain('content.money-lure');
  });

  it('flags spam: fake invoices, WeChat contact + unsubscribe, gambling', () => {
    expect(body('全国各省普票/电子票葆証正规，税剽有V信')).toContain('content.spam-gambling');
    expect(body('课程咨询请加微信 13800000000，退订请回复TD')).toContain('content.marketing-spam');
    expect(body('娛樂城首儲送 500 體驗金')).toContain('content.spam-gambling');
  });

  it('notes mail written mostly in simplified Chinese, but not Japanese', () => {
    expect(body('亲爱的用户，您好！我们为您准备了专属优惠，点击这里了解详细信息，机会难得，欢迎联系客服。')).toContain(
      'content.simplified-chinese',
    );
    expect(simplifiedShare('お客様の口座が異常のため、入金することが完了できません。会员').ratio).toBe(0);
    expect(body('親愛的同學，您好！我們為您準備了專屬優惠，點擊這裡了解詳細資訊，機會難得。')).not.toContain(
      'content.simplified-chinese',
    );
  });
});

describe('English phishing (wording seen in Nazario, Phishing Pot, PhishFuzzer)', () => {
  it('flags quota, pending-mail and re-validate lures', () => {
    expect(body('Your mailbox has exceeded its quota limit. Click here to re-validate your account.')).toEqual(
      expect.arrayContaining(['content.account-threat', 'content.asks-credentials']),
    );
    expect(body('You have 5 incoming mails pending. Use the link below to retrieve them.')).toContain('content.account-threat');
  });

  it('flags suspicious sign-in and account locks', () => {
    expect(body('We noticed suspicious sign-in attempts. Your account has been temporarily limited.')).toContain(
      'content.account-threat',
    );
  });

  it('flags crypto wallet phishing', () => {
    expect(body('Please verify your wallet and confirm your recovery phrase.')).toContain('content.asks-credentials');
  });

  it('needs two signs before calling it advance-fee fraud', () => {
    expect(body('The quarterly report mentions 2 million dollars in revenue.')).toEqual([]);
    expect(body('I need your assistance with the transfer of funds of 15 million dollars. Strictly confidential.')).toContain(
      'content.advance-fee',
    );
  });

  it('does not read "you won\'t" as "you won"', () => {
    expect(body("You won't need to do anything, the update is automatic.")).toEqual([]);
  });
});

describe('false alarms we guard against', () => {
  it('ignores "never give your password" warnings', () => {
    expect(body('提醒您：計中不會要求您提供密碼，請勿提供密碼給任何人。')).not.toContain('content.asks-credentials');
    expect(body('We will never ask you to enter your password.')).toEqual([]);
  });

  it('identifies anti-scam wording in a forwarded 165 warning without awarding trust', () => {
    const notice = '注意詐騙集團假冒台電簡訊！電費未繳簡訊不會提供網址，請勿上當，有疑問請撥165反詐騙專線。';
    expect(run(createMail({ text: notice }))).toContainEqual(expect.objectContaining({ id: 'content.anti-scam-notice', points: 0 }));
    expect(points(notice)).toBeLessThan(3);
  });

  const awarenessSubject = '校園資安宣導';
  const awarenessNotice = [
    '詐騙集團可能假冒客服，誘騙民眾點擊不明連結或輸入密碼。',
    '不法人士可能假冒師長，透過電子郵件要求提供個人資料。',
    '對於來源不明的訊息，尤其是涉及獎助學金申請、補助款領取等內容，請提高警覺。',
    '發現異常，立即採取防護措施並尋求協助。',
    '如發現帳號遭盜用，或不慎點擊不明連結並提供個人資料，請立即變更相關帳號密碼，並通知學校。',
    '如涉及疑似詐騙，請儘速聯繫金融機構，或撥打165反詐騙專線。',
  ].join('\n');

  it('does not score examples and defensive advice in an awareness notice as demands', () => {
    expect(body(awarenessNotice, awarenessSubject)).toEqual(['content.anti-scam-notice']);
    expect(points(awarenessNotice, awarenessSubject)).toBe(0);
  });

  it('continues looking for direct demands in the same awareness notice', () => {
    const demand = '您的帳號已被停用。請立即點擊連結並輸入密碼。獎學金申請請點擊下方連結。';
    expect(body(`${awarenessNotice}\n${demand}`, awarenessSubject)).toEqual([
      'content.account-threat',
      'content.anti-scam-notice',
      'content.asks-credentials',
      'content.money-lure',
      'content.urgency',
    ]);
  });

  it('keeps ordinary NTU-style notices at 0', () => {
    expect(body('各位同學好：本中心將於 12 月 20 日進行校園網路維護，期間網路服務可能短暫中斷。')).toEqual([]);
    expect(body('w12 作業已經附上 pdf，如果連結點不開，可以直接去作業區下載。')).toEqual([]);
  });

  it('gives urgency alone only 1 point', () => {
    expect(run(createMail({ text: '報名將於 3 天內截止，請盡快報名' })).map((s) => [s.id, s.points])).toEqual([
      ['content.urgency', 1],
    ]);
  });
});

describe('scam domains reported by 165 / MODA', () => {
  const lists = scamDomains.domains as Record<string, string[]>;
  const INVEST = lists['npa165-invest']![0]!;
  const SHOP = lists['moda-twnic']![0]!;
  const link = (href: string) => ({ href, text: href, host: new URL(href).hostname });

  it('bundles the lists', () => {
    expect(SCAM_DOMAIN_COUNT).toBeGreaterThan(30000);
  });

  it('flags a reported domain written in the text, with the list that reported it', () => {
    const s = run(createMail({ text: `請到 https://www.${INVEST}/register 註冊領取獎金` }));
    const hit = s.find((x) => x.id === 'content.scam-domain');
    expect(hit?.points).toBe(5);
    expect(hit?.evidence).toContain(INVEST);
    expect(hit?.evidence).toContain('165');
  });

  it('flags a reported domain that only appears as a link target', () => {
    const mail = createMail({ text: '點這裡看優惠', links: [link(`https://${SHOP}/sale`)] });
    expect(ids(mail)).toContain('content.scam-domain');
  });

  it('does not discount a listed domain in a message framed as an awareness notice', () => {
    const { verdict } = scanMail(createMail({
      subject: '校園資安宣導',
      text: '詐騙集團假冒客服，請撥打165反詐騙專線查證。',
      links: [link(`https://${SHOP}/sale`)],
    }), { linkScan: true, attachmentScan: true });
    expect(verdict.signals).toContainEqual(expect.objectContaining({ id: 'content.anti-scam-notice', points: 0 }));
    expect(verdict.score).toBe(5);
  });

  it.each([
    [false, '', 'Read more', 0],
    [true, '', 'Read more', 5],
    [false, `https://${INVEST}/news`, 'Read more', 5],
    [false, '', `https://${INVEST}/news`, 5],
  ] as const)('respects link scanning (%s) while checking written URLs', async (linkScan, subject, label, points) => {
    const raw = [
      `Subject: Weekly update ${subject}`,
      'Content-Type: text/html; charset=utf-8',
      '',
      `<a href="https://${SHOP}/sale">${label}</a>`,
    ].join('\r\n');
    const mail = await parseEml(raw, TEST_CONFIG);
    const { verdict } = scanMail(mail, { linkScan, attachmentScan: true });
    const finding = verdict.signals.find(signal => signal.id === 'content.scam-domain');
    expect(finding?.points ?? 0).toBe(points);
    if (!linkScan) {
      expect(finding?.evidence ?? '').not.toContain(SHOP);
      expect(verdict.score).toBe(points);
    }
  });

  it('matches subdomains and defanged spellings', () => {
    expect(findScamDomain(`login.${INVEST}`)?.listed).toBe(INVEST);
    const [name, tld] = [INVEST.slice(0, INVEST.lastIndexOf('.')), INVEST.slice(INVEST.lastIndexOf('.') + 1)];
    expect(body(`加入官網 ${name}[.]${tld} 開始投資`)).toContain('content.scam-domain');
    expect(body(`網址：www . ${name} . ${tld}`)).toContain('content.scam-domain');
  });

  it('turns defanged domains back into domains, but leaves ordinary sentences alone', () => {
    expect(defangText('abc[.]shop、xyz(dot)top、www . a1 . com')).toBe('abc.shop、xyz.top、www.a1.com');
    expect(defangText('See you. Next week')).toBe('see you. next week');
  });

  it('never flags NTU, shared platforms, or domains the user trusts', () => {
    expect(findScamDomain('cool.ntu.edu.tw')).toBeNull();
    expect(findScamDomain('play.google.com')).toBeNull();
    for (const host of ['lin.ee', 'bit.ly', 'github.io', 'forms.gle', 'docs.google.com']) expect(findScamDomain(host)).toBeNull();
    expect(findScamDomain(INVEST, [INVEST])).toBeNull();
    expect(body('作業請到 https://cool.ntu.edu.tw/courses/1 下載，表單 https://forms.gle/abc')).toEqual([]);
  });
});

describe('safety: the mail is attacker-written', () => {
  const XSS_MAIL = new TextEncoder().encode(
    [
      'Received: from mailgw2.ntu.edu.tw (mailgw2.ntu.edu.tw [140.112.254.34]) by msa.ntu.edu.tw with ESMTP; Fri, 18 Dec 2026 09:00:03 +0800',
      'Authentication-Results: mailgw2.ntu.edu.tw; spf=Pass smtp.mailfrom=news@shop-xss.example; dkim=pass header.i=@shop-xss.example; dmarc=pass d=shop-xss.example',
      'Received: from mx.shop-xss.example ([203.0.113.9]) by mailgw2.ntu.edu.tw with ESMTP; 18 Dec 2026 09:00:02 +0800',
      'From: "<img src=x onerror=alert(1)>" <news@shop-xss.example>',
      "Subject: <script>alert('subject')</script> Weekly news",
      'MIME-Version: 1.0',
      'Content-Type: text/html; charset=utf-8',
      '',
      "<html><head><script>alert('head')</script><style>body{background:url(javascript:alert(2))}</style></head>",
      '<body onload="alert(3)"><p>Hello <img src="https://tracker.example/pixel.gif" onerror="alert(4)">reader,</p>',
      "<svg><script>alert(5)</script></svg><p><a href=\"javascript:alert(6)\">Read this week&#39;s news</a></p>",
      '<iframe src="https://evil.example/"></iframe><p>&lt;b&gt;escaped&lt;/b&gt; text stays text.</p></body></html>',
    ].join('\r\n'),
  );

  it('adds no content points for a normal newsletter full of HTML tricks', async () => {
    expect(ids(await parseEml(XSS_MAIL, TEST_CONFIG))).toEqual([]);
  });

  it('reads HTML in the mail only as text: tags never reach the extracted text', async () => {
    const mail = await parseEml(XSS_MAIL, TEST_CONFIG);
    expect(mail.text).not.toMatch(/<\s*(script|img|svg|iframe)/i);
    expect(mail.text).not.toContain("alert('head')");
    expect(mail.text).toContain('<b>escaped</b> text stays text.');
  });

  it('analyzes the XSS mail without errors; any evidence is plain text', async () => {
    const v = await analyzeEml(XSS_MAIL, TEST_CONFIG);
    expect(v.authChecked).toBe(true);
    for (const s of v.signals) expect(typeof (s.evidence ?? '')).toBe('string');
  });

  it('finishes quickly on a huge, crafted mail (no regex blow-up)', () => {
    const evil = ('請'.repeat(50) + '輸入'.repeat(50) + 'a'.repeat(200) + '\n').repeat(2000);
    const start = Date.now();
    run(createMail({ subject: evil.slice(0, 1000), text: evil }));
    expect(Date.now() - start).toBeLessThan(1000);
    expect(normalizeZh(evil).length).toBeLessThanOrEqual(MAX_SCAN_CHARS);
  });

  it('has valid, unique rule ids in the content category', () => {
    const all = CONTENT_RULES.map((r) => r.id);
    expect(new Set(all).size).toBe(all.length);
    for (const id of all) expect(id).toMatch(/^content\.[a-z-]+$/);
  });
});
