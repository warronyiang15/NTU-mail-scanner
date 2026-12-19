import { flagged, type Item } from '../reputation/types';

const labels = {
  disabled: '已關閉', pending: '等待報告', skipped: '已略過或超出配額', excluded: '不符合傳送條件',
  failed: '查詢失敗', missing: '查無報告', stale: '報告已過期', flagged: '偵測到惡意或可疑項目',
  clear: '未偵測到威脅，仍須留意', unknown: '無明確判定',
};

export function showReports(parent: ParentNode, items: Item[]) {
  parent.querySelector('.reputation')?.remove();
  if (!items.length) return;
  const local = parent.querySelector('.head span:last-child');
  if (local?.textContent === '看起來安全') local.textContent = '本機風險分數低';
  const section = document.createElement('section');
  section.className = 'reputation';
  section.style.cssText = 'margin:8px 0;padding:8px;background:#f4f6fa;overflow-wrap:anywhere;color:#26384a;font:13px/1.55 system-ui';
  const heading = document.createElement('strong');
  heading.textContent = 'VirusTotal · 不計入本機分數';
  section.append(heading);
  for (const item of [...items].sort((a, b) => Number(flagged(b)) - Number(flagged(a)))) {
    const row = document.createElement('div');
    row.style.marginTop = '6px';
    const label = document.createElement('bdi');
    label.textContent = item.label;
    const title = item.mode === 'url' ? '連結' : item.mode === 'upload' ? '附件上傳' :
      item.state === 'excluded' || item.state === 'disabled' ? '附件' : '附件雜湊';
    row.append(title + ' #' + (item.index + 1) + ' ', label, document.createElement('br'), labels[item.state]);
    if (flagged(item)) {
      row.style.cssText += ';color:#a82020;font-weight:600';
      row.prepend('⚠ ');
    }
    if (item.total !== undefined) row.append(' · ' + item.total + ' 個引擎，惡意 ' + item.malicious + '，可疑 ' + item.suspicious);
    if (item.date) row.append(' · ' + new Date(item.date * 1000).toLocaleString('zh-TW'));
    section.append(row);
  }
  parent.prepend(section);
}
