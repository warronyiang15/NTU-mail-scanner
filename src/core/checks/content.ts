import rulesData from '../data/content-rules.json';
import scamDomains from '../data/scam-domains.json';
import type { Check, ParsedMail, Signal } from '../types';
import { inDomainList, isNtuRelatedDomain } from '../util/ntu';

/**
 * Body wording (mainly Chinese). Owner: @markchang323
 *
 * Available data: mail.subject, mail.text (HTML mails are already converted to plain text)
 *
 * TODO:
 * - Urgency: "24 小時內", "立即", "否則將停用"
 * - Requests for credentials / codes: "請輸入密碼", "驗證您的帳號"
 * - Common NTU lures: account expiry, mailbox quota full, salary / scholarship changes
 * - Keep keyword lists as JSON under src/core/data/
 */

interface ContentRule {
  id: string;
  points: number;
  title: string;
  zh?: string[];
  en?: string[];
  minHits?: number;
  negatable?: boolean;
}

export const MAX_SCAN_CHARS = 30_000;

const VARIANT_PAIRS =
  '帐帳 账帳 号號 码碼 验驗 证證 邮郵 请請 输輸 户戶 务務 认認 资資 讯訊 网網 络絡 链鏈 点點 击擊 时時 将將 则則 删刪 额額 满滿 级級 费費 冻凍 结結 银銀 汇匯 转轉 奖獎 学學 补補 发發 ' +
  '递遞 货貨 运運 录錄 过過 关關 闭閉 统統 复復 处處 罚罰 诈詐 骗騙 获獲 励勵 机機 会會 实實 际際 检檢 异異 锁鎖 组組 让讓 动動 优優 购購 买買 礼禮 赚賺 赔賠 险險 报報 达達 币幣 们們 ' +
  '这這 个個 为為 与與 东東 车車 长長 门門 问問 间間 应應 该該 对對 说說 话話 线線 联聯 气氣 现現 开開 业業 产產 书書 页頁 头頭 见見 观觀 规規 视視 亲親 贷貸 审審 签簽 约約 娱娛 乐樂 ' +
  '赌賭 场場 储儲 体體 绩績 涨漲 盘盤 庄莊 赢贏 亏虧 预預 订訂 单單 税稅 缴繳 电電 区區 县縣 楼樓 国國 华華 湾灣 贴貼 纳納 迁遷 权權 暂暫 临臨 块塊 扰擾 历歷 领領 详詳 细細 维維 护護 ' +
  '风風 尽盡 绑綁 写寫 扫掃 钱錢 劳勞 帮幫 据據 战戰 筑築 软軟 计計 设設 导導 师師 项項 编編 辑輯 测測 试試 题題 宝寶 赠贈 馈饋 谢謝 欢歡 润潤 论論 讲講 课課 训訓 罗羅 马馬 鸟鳥 鱼魚 ' +
  '龙龍 闻聞 阅閱 读讀 进進 换換 陆陸 云雲 没沒 还還 从從 来來 无無 样樣 种種 儿兒 几幾 万萬 专專 举舉 义義 乱亂 争爭 亿億 仅僅 价價 众眾 伟偉 传傳 伤傷 债債 倾傾 偿償 党黨 兴興 养養 ' +
  '册冊 军軍 农農 决決 况況 净淨 减減 凭憑 刘劉 刚剛 创創 别別 剂劑 剧劇 劝勸 办辦 劲勁 势勢 医醫 协協 卖賣 卫衛 却卻 厂廠 厅廳 压壓 参參 双雙 变變 吗嗎 启啟 员員 响響 团團 园園 围圍 ' +
  '图圖 圆圓 圣聖 坏壞 坚堅 执執 扩擴 扬揚 抢搶 担擔 拟擬 拥擁 拨撥 择擇 挡擋 挤擠 挥揮 损損 携攜 摄攝 摆擺 敌敵 数數 断斷 旧舊 显顯 晓曉 术術 杀殺 杂雜 条條 极極 构構 标標 树樹 档檔 ' +
  '桥橋 欧歐 毕畢 汉漢 泽澤 洁潔 济濟 浏瀏 渐漸 温溫 灭滅 灯燈 灵靈 灾災 热熱 爱愛 状狀 独獨 环環 画畫 疗療 盖蓋 监監 矿礦 硕碩 确確 础礎 离離 积積 称稱 稳穩 穷窮 竞競 笔筆 简簡 类類 ' +
  '粮糧 紧緊 红紅 纪紀 纸紙 练練 终終 经經 给給 绝絕 继繼 续續 综綜 绿綠 缘緣 缩縮 职職 脑腦 脱脫 艺藝 节節 苏蘇 荐薦 药藥 营營 蓝藍 虑慮 虚虛 装裝 览覽 觉覺 讨討 议議 记記 许許 访訪 ' +
  '评評 识識 诉訴 词詞 译譯 诚誠 询詢 语語 误誤 谁誰 调調 谈談 负負 贡貢 财財 责責 败敗 质質 贵貴 贸貿 赏賞 赛賽 赞贊 趋趨 践踐 轮輪 轻輕 载載 较較 辅輔 边邊 远遠 违違 连連 迟遲 适適 ' +
  '选選 遗遺 释釋 针針 钟鐘 钢鋼 铁鐵 销銷 错錯 键鍵 队隊 阳陽 阶階 陈陳 随隨 隐隱 难難 韩韓 顶頂 顺順 顾顧 频頻 飞飛 馆館 驱驅 齐齊 龄齡 乡鄉 侦偵 侧側 侨僑 仓倉 仪儀 宁寧 宽寬 宪憲 ' +
  '宾賓 寿壽 尝嘗 层層 岁歲 岛島 帅帥 广廣 庆慶 库庫 废廢 弃棄 张張 弹彈 归歸 征徵 彻徹 忆憶 态態 怀懷 恋戀 恶惡 恳懇 悬懸 惊驚 惧懼 惩懲 惯慣 愿願 懒懶 戏戲 扑撲';
const TO_TRADITIONAL = new Map<string, string>();
for (const pair of VARIANT_PAIRS.split(/\s+/)) {
  const [s, t] = [...pair];
  if (s && t && s !== t) TO_TRADITIONAL.set(s, t);
}
const TRADITIONAL_SET = new Set(TO_TRADITIONAL.values());

const OBFUSCATIONS: Array<[RegExp, string]> = [
  [/(V|v|威|薇|徽|维|維)信/g, '微信'],
  [/(稅|税)(剽|漂|飄)/g, '稅票'],
  [/(發|发)(漂|飄|剽)/g, '發票'],
  [/葆(証|證|证)/g, '保證'],
];

const ZERO_WIDTH = /[\u200b-\u200f\u2060\ufeff\u00ad]/g;

export function normalizeZh(text: string): string {
  let s = text.slice(0, MAX_SCAN_CHARS).normalize('NFKC').replace(ZERO_WIDTH, '');
  for (const [re, to] of OBFUSCATIONS) s = s.replace(re, to);
  return [...s]
    .map((c) => TO_TRADITIONAL.get(c) ?? c)
    .join('')
    .replace(/\s*\n\s*/g, '。')
    .replace(/\s+/g, '')
    .toUpperCase();
}

export function normalizeEn(text: string): string {
  return text
    .slice(0, MAX_SCAN_CHARS)
    .normalize('NFKC')
    .replace(ZERO_WIDTH, '')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .replace(/\be-mail/g, 'email')
    .replace(/\bclickhere\b/g, 'click here');
}

const NEGATION_ZH = /(請勿|切勿|不會|不要|不得|絕不|絕對不|從不|從未|不可|不需|無需|不必|勿)/;
const NEGATION_EN = /\b(never|not|don't|do not|won't|will not)\b/;

type AwarenessContext = (before: string, after: string, match: string) => boolean;

const AWARENESS_SUBJECT = /(?:資安|防詐|反詐騙|防範詐騙)宣導/;
const AWARENESS_CONTEXT: Record<string, AwarenessContext> = {
  'content.asks-credentials': (before, _, match) =>
    /(?:誘騙|欺騙)(?:民眾|受害者|收件者|使用者|同學|師生)去?$/.test(before) ||
    (/^(?:如果|若|如)(?:發現|遇到).{0,80}(?:不慎|誤)$/.test(before) && /^(?:點擊|點選)/.test(match)) ||
    (/^(?:詐騙集團|不法人士|歹徒|詐騙者)(?:可能|常|會|經常)?(?:假冒|冒用|偽冒)[^,]{1,42},$/.test(before) &&
      /^(?:透過|通過).{1,12}(?:要求|誘導)/.test(match)),
  'content.account-threat': (before) => /^(?:如果|若|如)(?:發現|遇到|懷疑)$/.test(before),
  'content.money-lure': (before, after) =>
    /^(?:對於|遇到|如收到)[^,]{0,35}(?:來路不明|來源不明|可疑|不明).{0,45}(?:涉及|包含)[^,]{0,30}$/.test(before) &&
    /^[^,]{0,35}等(?:內容|情形|訊息),(?:請|務必|應)(?:提高警覺|審慎查證|先行查證|保持警覺)(?:,|$)/.test(after),
  'content.urgency': (before, after) =>
    (/(?:發現|遇到)異常,請?$/.test(before) && /^採取(?:資安)?防護措施(?:並尋求協助)?(?:,|$)/.test(after)) ||
    (/^(?:如果|若|如)發現.*帳號(?:遭|被)盜用.*[,、]請?$/.test(before) &&
      /^(?:變更|更改)(?:相關|原有|自己的)?(?:帳號)?密碼,並通知(?:學校|校方|相關單位)/.test(after)) ||
    (/^(?:如果|若|如)涉及疑似詐騙.*[,、]請?$/.test(before) &&
      /^(?:聯繫(?:金融機構|銀行|警方)|撥打(?:165|警政署165)[^,]*)(?:,|$)/.test(after)),
};

interface CompiledRule extends ContentRule {
  zhRe: RegExp[];
  enRe: RegExp[];
}

const compile = (patterns: string[] | undefined) => (patterns ?? []).map((p) => new RegExp(p, 'gu'));

export const CONTENT_RULES: CompiledRule[] = (rulesData.rules as ContentRule[]).map((r) => ({
  ...r,
  zhRe: compile(r.zh),
  enRe: compile(r.en),
}));

function firstMatch(
  re: RegExp,
  text: string,
  negation: RegExp,
  negatable: boolean,
  lookBehind: number,
  awareness?: AwarenessContext,
): string | null {
  re.lastIndex = 0;
  for (const m of text.matchAll(re)) {
    if (m[0] === '') continue;
    if (negatable) {
      const before = text.slice(Math.max(0, m.index - lookBehind), m.index);
      if (negation.test(m[0]) || negation.test(before)) continue;
    }
    if (awareness) {
      const before = text.slice(Math.max(0, m.index - 160), m.index).split(/[。!?]/).at(-1) ?? '';
      const end = m.index + m[0].length;
      const after = text.slice(end, end + 100).split(/[。!?]/, 1)[0] ?? '';
      if (awareness(before, after, m[0])) continue;
    }
    return m[0];
  }
  return null;
}

const clip = (s: string) => (s.length > 40 ? s.slice(0, 40) + '…' : s);

export function simplifiedShare(text: string): { simplified: number; ratio: number } {
  if (/[\u3040-\u30ff]/.test(text)) return { simplified: 0, ratio: 0 };
  let simplified = 0;
  let traditional = 0;
  for (const c of text.slice(0, MAX_SCAN_CHARS)) {
    if (TO_TRADITIONAL.has(c)) simplified++;
    else if (TRADITIONAL_SET.has(c)) traditional++;
  }
  const total = simplified + traditional;
  return { simplified, ratio: total === 0 ? 0 : simplified / total };
}

const SCAM_DOMAINS = new Map<string, string>();
for (const [source, domains] of Object.entries(scamDomains.domains as Record<string, string[]>)) {
  const name = (scamDomains.sources as Record<string, { name: string }>)[source]?.name ?? source;
  for (const d of domains) if (!SCAM_DOMAINS.has(d)) SCAM_DOMAINS.set(d, name);
}

export const SCAM_DOMAIN_COUNT = SCAM_DOMAINS.size;

const HOST_IN_TEXT = /(?<![a-z0-9-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z][a-z0-9-]{1,23}(?![a-z0-9-])/g;

export function defangText(text: string): string {
  return text
    .slice(0, MAX_SCAN_CHARS)
    .normalize('NFKC')
    .replace(ZERO_WIDTH, '')
    .toLowerCase()
    .replace(/\s*(?:\[\.\]|\(\.\)|\[dot\]|\(dot\)|\{\.\}|。|．|｡)\s*/g, '.')
    .replace(/(?<=[a-z0-9])\s+\.\s*(?=[a-z0-9])|(?<=[a-z0-9])\.\s+(?=(?:com|net|org|tw|top|xyz|vip|cc|shop|online|store|site|app|me|io)\b)/g, '.');
}

export function findScamDomain(host: string, allow: readonly string[] = []): { listed: string; source: string } | null {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (!h.includes('.') || isNtuRelatedDomain(h) || inDomainList(h, allow)) return null;
  const labels = h.split('.');
  for (let i = 0; i < labels.length - 1; i++) {
    const candidate = labels.slice(i).join('.');
    const source = SCAM_DOMAINS.get(candidate);
    if (source) return { listed: candidate, source };
  }
  return null;
}

function hostsOf(mail: ParsedMail, includeLinkTargets: boolean): Set<string> {
  const hosts = new Set<string>();
  for (const m of defangText(`${mail.subject}\n${mail.text}`).matchAll(HOST_IN_TEXT)) hosts.add(m[0]);
  if (includeLinkTargets) {
    for (const link of mail.links) if (link.host) hosts.add(link.host.toLowerCase());
  }
  return hosts;
}

export const checkContent: Check = (mail, ctx) => {
  const raw = `${mail.subject}\n${mail.text}`;
  if (!raw.trim()) return [];
  const zh = normalizeZh(raw);
  const en = normalizeEn(raw);
  const awarenessNotice = AWARENESS_SUBJECT.test(normalizeZh(mail.subject));
  const signals: Signal[] = [];

  for (const rule of CONTENT_RULES) {
    const negatable = rule.negatable ?? false;
    const awareness = awarenessNotice ? AWARENESS_CONTEXT[rule.id] : undefined;
    const hits: string[] = [];
    for (const re of rule.zhRe) {
      const m = firstMatch(re, zh, NEGATION_ZH, negatable, 6, awareness);
      if (m && !hits.includes(m)) hits.push(m);
    }
    for (const re of rule.enRe) {
      const m = firstMatch(re, en, NEGATION_EN, negatable, 20);
      if (m && !hits.includes(m)) hits.push(m);
    }
    if (hits.length >= (rule.minHits ?? 1)) {
      signals.push({
        id: rule.id,
        category: 'content',
        points: rule.points,
        title: rule.title,
        evidence: hits.map(clip).join('、'),
      });
    }
  }

  const found = new Map<string, { listed: string; source: string }>();
  for (const host of hostsOf(mail, ctx.linkScan !== false)) {
    const hit = findScamDomain(host, ctx.config.userAllowDomains);
    if (hit && !found.has(hit.listed)) found.set(hit.listed, hit);
  }
  if (found.size > 0) {
    const list = [...found.values()];
    signals.push({
      id: 'content.scam-domain',
      category: 'content',
      points: 5,
      title: '信裡提到或連到被 165 反詐騙專線 / 數位產業署列為詐騙網站的網域',
      evidence:
        list.slice(0, 3).map((h) => `${h.listed}（${h.source}）`).join('、') + (list.length > 3 ? `，另有 ${list.length - 3} 個` : ''),
    });
  }

  const { simplified, ratio } = simplifiedShare(raw);
  if (simplified >= 10 && ratio >= 0.7) {
    signals.push({
      id: 'content.simplified-chinese',
      category: 'content',
      points: 1,
      title: '內文主要是簡體中文（臺大的正式通知都用繁體）',
      evidence: `簡體字比例 ${Math.round(ratio * 100)}%`,
    });
  }

  return signals;
};
