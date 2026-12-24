import { flagged, HOURLY_LIMIT_REASON, type Item } from '../reputation/types';

const labels = {
  ask: '等待確認', disabled: '已關閉', pending: '等待報告', skipped: '已略過，請檢查授權與查詢設定', excluded: '不符合傳送條件',
  failed: '查詢失敗', missing: '查無報告', stale: '報告已過期', flagged: '偵測到惡意或可疑項目',
  clear: '未偵測到威脅，仍須留意', unknown: '無明確判定',
};

const reasons = new Map([
  [HOURLY_LIMIT_REASON, '已達每小時查詢上限'],
  ['quota', '查詢配額不足，請稍後重新整理'],
  ['timeout', '等待報告逾時，請重新整理'],
  ['duplicate', '已略過重複上傳'],
  ['capacity', '查詢佇列已滿，請稍後重新整理'],
  ['processing', '已上傳，仍在分析中，請稍後重新整理'],
  ['expired', '分析報告已失效'],
]);

function spinner() {
  const icon = document.createElement('span');
  icon.className = 'vt-spinner';
  icon.setAttribute('aria-hidden', 'true');
  icon.style.cssText = 'display:inline-block;width:10px;height:10px;border:2px solid #b5cbdf;border-top-color:#155d96;border-radius:50%;vertical-align:-2px;margin-right:5px';
  if (!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
    icon.animate?.([{ transform: 'rotate(0deg)' }, { transform: 'rotate(360deg)' }], { duration: 800, iterations: Infinity });
  }
  return icon;
}

const renderedChoices = new WeakMap<HTMLElement, string>();

function showChoices(section: HTMLElement, items: Item[]) {
  const groups = new Map<string, string>();
  for (const item of items) {
    if (item.state === 'ask' && item.choiceKey) groups.set(item.choiceKey, item.label);
  }
  const previous = section.querySelector('aside');
  if (!groups.size) return previous?.remove();
  const signature = JSON.stringify([...groups.keys()]);
  if (previous && renderedChoices.get(previous) === signature) return;
  previous?.remove();
  const card = document.createElement('aside');
  renderedChoices.set(card, signature);
  card.style.cssText = 'background:white;border:1px solid #c5d8e8;border-radius:7px;padding:9px;margin:7px 0';
  const title = document.createElement('strong');
  title.textContent = '要查詢這封信中的連結嗎？';
  const note = document.createElement('small');
  note.style.cssText = 'display:block;color:#546578;margin:4px 0';
  note.textContent = '只記住這封信的選擇。查詢會將該網域的完整網址傳給 VirusTotal，可能包含個資或登入驗證碼。';
  card.append(title, note);
  for (const [key, host] of groups) {
    const row = document.createElement('section');
    row.style.cssText = 'display:flex;align-items:center;gap:6px;padding:7px 0;border-top:1px solid #e3edf4';
    const name = document.createElement('bdi');
    name.style.cssText = 'flex:1;overflow-wrap:anywhere';
    name.textContent = host + ' × ' + items.filter(i => i.mode === 'url' && i.state !== 'excluded' && i.label === host).length;
    row.append(name);
    for (const allow of [false, true]) {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = allow ? '查詢' : '略過';
      button.setAttribute('aria-label', button.textContent + ' ' + host);
      button.style.cssText = 'cursor:pointer;font:inherit;white-space:nowrap;padding:4px 8px;border-radius:5px;border:1px solid #c5d8e8;' +
        (allow ? 'background:#0b5cad;color:white' : 'background:white;color:#34465a');
      button.onclick = async event => {
        if (!event.isTrusted || !card.isConnected) return;
        const buttons = row.querySelectorAll('button');
        buttons.forEach(b => b.disabled = true);
        try {
          if (await chrome.runtime.sendMessage({ type: 'vt/decide', key, allow })) {
            row.replaceChildren(name, allow ? '已同意查詢' : '已略過');
            return;
          }
        } catch {}
        buttons.forEach(b => b.disabled = false);
        note.textContent = '無法儲存選擇，請確認設定後重試。';
      };
      row.append(button);
    }
    card.append(row);
  }
  section.querySelector('header')!.after(card);
}

export function showReports(parent: ParentNode, items: Item[], refresh?: (event: MouseEvent) => void) {
  const previous = parent.querySelector<HTMLElement>('.reputation');
  if (!items.length) return previous?.remove();
  const local = parent.querySelector('.head span:last-child');
  if (local?.textContent === '看起來安全') local.textContent = '本機風險分數低';
  const section = previous ?? document.createElement('section');
  section.className = 'reputation';
  section.style.cssText = 'margin:8px 0;padding:8px;background:#f4f6fa;overflow-wrap:anywhere;color:#26384a;font:13px/1.55 system-ui';
  const header = section.querySelector('header') ?? document.createElement('header');
  header.style.cssText = 'display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap';
  if (!header.parentNode) {
    const heading = document.createElement('strong');
    heading.textContent = 'VirusTotal · 不計入本機分數';
    header.append(heading);
    section.prepend(header);
  }
  const existing = header.querySelector('button');
  if (refresh && items.some(item => item.state !== 'ask' && item.state !== 'excluded' && item.state !== 'disabled' &&
    !(item.reason === HOURLY_LIMIT_REASON && item.mode === 'upload') &&
    (item.state !== 'skipped' || (!!item.reason && reasons.has(item.reason))))) {
    const button = existing ?? document.createElement('button');
    if (!existing) {
      button.type = 'button';
      button.textContent = '↻ 重新整理';
      button.setAttribute('aria-label', '重新整理 VirusTotal 報告');
      button.style.cssText = 'cursor:pointer;font:inherit;font-size:12px;padding:4px 8px;background:white;color:#155d96;border:1px solid #6793ba;border-radius:5px';
      const progress = document.createElement('small');
      progress.setAttribute('role', 'status');
      progress.style.cssText = 'flex-basis:100%;color:#155d96';
      progress.hidden = true;
      header.append(button, progress);
    }
    const progress = header.querySelector('small')!;
    if (!progress.hidden) {
      progress.textContent = items.some(item => item.state === 'pending')
        ? '已更新進度，仍在等待報告。' : '已更新進度。';
    }
    button.onclick = event => {
      if (!button.isConnected || button.hasAttribute('aria-busy')) return;
      progress.hidden = false;
      progress.textContent = '正在取得最新進度…';
      button.setAttribute('aria-busy', 'true');
      button.textContent = '正在更新…';
      setTimeout(() => {
        button.removeAttribute('aria-busy');
        button.textContent = '↻ 重新整理';
      }, 1000);
      const timer = setTimeout(() => {
        if (progress.dataset.timer === String(timer)) progress.hidden = true;
      }, 3000);
      progress.dataset.timer = String(timer);
      refresh(event);
    };
  } else {
    existing?.remove();
    header.querySelector('small')?.remove();
  }
  showChoices(section, items);
  const localTime = new Intl.DateTimeFormat(undefined, {
    year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
    second: '2-digit', timeZoneName: 'shortOffset',
  });
  section.querySelectorAll(':scope > div').forEach(row => row.remove());
  const limited = items.find(item => item.reason === HOURLY_LIMIT_REASON);
  if (limited) {
    const notice = document.createElement('div');
    notice.style.cssText = 'margin-top:6px;color:#855b12';
    const reset = limited.resetAt ? new Date(limited.resetAt * 1000) : null;
    const time = reset && new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' }).format(reset);
    notice.textContent = 'VirusTotal 已達每小時查詢上限。' + (time ? '額度重設時間：' + time + '。' : '') +
      '重設後可重新開啟信件或重新掃描檔案。';
    section.append(notice);
  }
  for (const item of [...items].sort((a, b) => Number(flagged(b)) - Number(flagged(a)))) {
    if (item.state === 'ask') continue;
    const row = document.createElement('div');
    row.style.marginTop = '6px';
    const label = document.createElement('bdi');
    label.textContent = item.label;
    const title = item.mode === 'url' ? '連結' : item.mode === 'upload' ? '附件上傳' :
      item.state === 'excluded' || item.state === 'disabled' ? '附件' : '附件雜湊';
    row.append(title + ' #' + (item.index + 1) + ' ', label, document.createElement('br'));
    if (item.state === 'pending') row.append(spinner());
    const state = item.state === 'flagged' && item.malicious ? '偵測到惡意威脅'
      : item.state === 'flagged' && item.suspicious ? '偵測到可疑項目' : labels[item.state];
    row.append(item.reason ? reasons.get(item.reason) ?? item.reason : state);
    if (flagged(item)) {
      row.style.cssText += ';color:#a82020;font-weight:600';
      row.prepend('⚠ ');
    }
    if (item.total !== undefined) {
      const count = item.assessed === undefined ? item.total + ' 個引擎' : `${item.assessed}/${item.total} 個引擎完成評估`;
      row.append(' · ' + count + '，惡意 ' + item.malicious + '，可疑 ' + item.suspicious);
    }
    for (const [title, seconds] of [['查詢完成', item.checkedAt], ['報告分析', item.date]] as const) {
      if (!seconds) continue;
      const time = document.createElement('time');
      time.dateTime = new Date(seconds * 1000).toISOString();
      time.textContent = title + ' · ' + localTime.format(seconds * 1000);
      time.style.cssText = 'display:block;font-size:12px;color:#506478';
      row.append(time);
    }
    section.append(row);
  }
  if (!previous) parent.prepend(section);
}
