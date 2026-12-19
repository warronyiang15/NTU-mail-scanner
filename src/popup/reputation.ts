import { ATTACHMENT_EXTENSION_GROUPS } from '../core/util/attachment-catalog';
import { ORIGIN, OFF, type Options } from '../reputation/types';
import { loadSettings, type Settings } from '../platforms/settings';

export function bindReputation(apply: (settings: Settings) => void) {
  const element = (id: string) => document.getElementById('vt-' + id)!;
  const input = (id: string) => element(id) as HTMLInputElement;
  const picker = element('types');
  const key = input('key');
  const feedback = element('feedback');
  const authority = input('authority');
  const inputs = new Map<string, HTMLInputElement>();
  const selected = () => [...inputs].filter(([, box]) => box.checked).map(([ext]) => ext);
  let saving = false;

  function selection() {
    authority.checked = false;
    element('selection').hidden = !input('uploads').checked;
    element('selected').textContent = '將上傳的類型　' + (selected().map(ext => '.' + ext).join('、') || '未選取');
  }
  for (const group of ATTACHMENT_EXTENSION_GROUPS) {
    const block = document.createElement('div');
    const heading = document.createElement('b');
    heading.textContent = group.label;
    block.append(heading);
    for (const { extension } of group.extensions) {
      const box = document.createElement('input');
      box.type = 'checkbox';
      const label = document.createElement('label');
      label.append(box, '.' + extension);
      inputs.set(extension, box);
      block.append(label);
    }
    picker.append(block);
  }
  input('search').oninput = () => {
    const term = input('search').value.trim().toLowerCase();
    for (const block of picker.children) {
      const all = block.firstElementChild!.textContent!.toLowerCase().includes(term);
      let visible = false;
      for (const label of block.querySelectorAll('label')) {
        label.style.display = all || label.textContent!.includes(term) ? '' : 'none';
        visible ||= !label.style.display;
      }
      (block as HTMLElement).hidden = !visible;
    }
  };
  element('clear').onclick = () => {
    for (const box of inputs.values()) box.checked = false;
    selection();
  };
  picker.onchange = input('uploads').onchange = selection;

  async function save(forget: boolean) {
    if (saving) return;
    const options: Options = forget ? OFF : {
      enabled: input('enabled').checked, urls: input('urls').checked, hashes: input('hashes').checked,
      uploads: input('uploads').checked, extensions: selected(),
    };
    if (options.enabled && options.uploads && (!options.extensions.length || !authority.checked)) {
      feedback.textContent = '請選取副檔名並確認分享權限。';
      return;
    }
    if (!options.enabled && !options.extensions.length) options.uploads = false;
    const secret = forget ? '' : key.value.trim();
    saving = true;
    feedback.textContent = '儲存中…';
    try {
      if (options.enabled && !await chrome.permissions.request({ origins: [ORIGIN] })) {
        feedback.textContent = '未取得網站權限，設定未變更。';
        return;
      }
      const ok = await chrome.runtime.sendMessage({ type: 'vt/save', options, key: secret, forget });
      if (!ok) throw new Error();
      key.value = '';
      const settings = await loadSettings();
      saving = false;
      apply(settings);
      feedback.textContent = forget ? '已停用並移除金鑰。' : '已儲存。';
    } catch {
      feedback.textContent = '儲存失敗，請檢查金鑰與網站權限。';
    } finally {
      saving = false;
    }
  }
  element('save').onclick = () => void save(false);
  element('forget').onclick = () => void save(true);

  return (settings: Settings) => {
    const vt = settings.vt;
    const active = [];
    if (vt?.ready) {
      if (settings.linkScan && vt.urls) active.push('網址');
      if (settings.attachmentScan && vt.hashes) active.push('雜湊');
      if (settings.attachmentScan && vt.uploads) active.push('指定附件全文');
    }
    const status = !vt?.enabled ? '已停用' : vt.ready ? (active.join('、') || '未開啟查詢') :
      vt.setup === 'invalid' ? '金鑰無效，請更新' : vt.setup === 'permission' ? '請重新授權' : '缺少金鑰';
    element('status').textContent = status;
    document.getElementById('mode')!.textContent = active.length ? '自動傳送至 VirusTotal · ' + status : '目前只在本機分析';
    if (saving) return;
    const options = vt ?? OFF;
    for (const name of ['enabled', 'urls', 'hashes', 'uploads'] as const) input(name).checked = options[name];
    key.placeholder = vt?.setup === 'configured' || vt?.setup === 'permission' ? '已記住金鑰，留空沿用' : '輸入個人 API 金鑰';
    for (const [ext, box] of inputs) box.checked = options.extensions.includes(ext);
    selection();
  };
}
