import { ATTACHMENT_EXTENSION_GROUPS } from '../core/util/attachment-catalog';
import { DEFAULT_HOURLY_LIMIT, MAX_HOURLY_LIMIT, ORIGIN, OFF, type Options } from '../reputation/types';
import { canUpload, sanitizeOptions, validHourlyLimit } from '../reputation/policy';
import { loadSettings, type Settings } from '../platforms/settings';

export function bindReputation(apply: (settings: Settings) => void) {
  const element = (id: string) => document.getElementById('vt-' + id)!;
  const input = (id: string) => element(id) as HTMLInputElement;
  const picker = element('types');
  const key = input('key');
  const feedback = element('feedback');
  const inputs = new Map<string, HTMLInputElement>();
  const choices = { hash: new Set<string>(), upload: new Set<string>() };
  type Method = keyof typeof choices;
  let editing: Method = 'hash';
  let saving = false;

  function selection() {
    const hashes = input('hashes').checked;
    const uploads = input('uploads').checked;
    const all = input('all').checked;
    if (!hashes) editing = 'upload';
    if (!uploads) editing = 'hash';
    element('selection').hidden = !hashes && !uploads;
    element('all-label').hidden = editing !== 'hash';
    element('picker').hidden = editing === 'hash' && all;
    for (const method of ['hash', 'upload'] as const) {
      const button = element('edit-' + method);
      const hash = method === 'hash';
      button.hidden = hash ? !hashes : !uploads;
      button.setAttribute('aria-pressed', String(editing === method));
      button.textContent = (hash ? '雜湊查詢' : '全文上傳') + ' · ' + (hash && all ? '全部' : choices[method].size);
    }
    const list = [...choices[editing]].map(ext => '.' + ext);
    const summary = list.slice(0, 6).join('、') + (list.length > 6 ? ' 等 ' + list.length + ' 種' : '');
    element('selected').textContent = editing === 'hash' && all ? '取消勾選「所有附件」即可指定副檔名。'
      : (editing === 'hash' ? '只查詢　' : '將上傳　') + (summary || '未選取');
  }

  function edit(method: Method) {
    editing = method;
    selection();
    for (const [ext, box] of inputs) box.checked = choices[editing].has(ext);
    input('search').value = '';
    filter();
    picker.scrollTop = 0;
  }
  for (const group of ATTACHMENT_EXTENSION_GROUPS) {
    if (!group.extensions.some(item => canUpload(item.extension))) continue;
    const block = document.createElement('div');
    const heading = document.createElement('b');
    heading.textContent = group.label;
    block.append(heading);
    for (const { extension } of group.extensions) {
      const box = document.createElement('input');
      box.type = 'checkbox';
      const label = document.createElement('label');
      label.append(box, '.' + extension);
      box.onchange = () => {
        if (box.checked) choices[editing].add(extension);
        else choices[editing].delete(extension);
        selection();
      };
      inputs.set(extension, box);
      block.append(label);
    }
    picker.append(block);
  }
  function filter() {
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
    element('empty').hidden = [...picker.children].some(block => !(block as HTMLElement).hidden);
  }
  input('search').oninput = filter;
  element('clear').onclick = () => {
    choices[editing].clear();
    edit(editing);
  };
  input('all').onchange = selection;
  input('hashes').onchange = () => edit('hash');
  input('uploads').onchange = () => edit('upload');
  element('edit-hash').onclick = () => edit('hash');
  element('edit-upload').onclick = () => edit('upload');

  async function save(forget: boolean) {
    if (saving) return;
    const hourlyLimit = input('hourly-limit').valueAsNumber;
    if (!forget && !validHourlyLimit(hourlyLimit)) {
      feedback.textContent = `每小時查詢上限須為 1 至 ${MAX_HOURLY_LIMIT} 的整數。`;
      input('hourly-limit').focus();
      return;
    }
    const options: Options = forget ? OFF : {
      enabled: input('enabled').checked, urls: !input('never').checked,
      ...(!input('never').checked ? { urlMode: input('always').checked ? 'always' : 'ask' } : {}), hashes: input('hashes').checked,
      uploads: input('uploads').checked, extensions: [...choices.upload], hourlyLimit,
      ...(!input('all').checked ? { hashExtensions: [...choices.hash] } : {}),
    };
    if (options.enabled && options.hashes && options.hashExtensions?.length === 0) {
      edit('hash');
      feedback.textContent = '請選取要查詢雜湊的副檔名，或關閉雜湊查詢。';
      return;
    }
    if (options.enabled && options.uploads && !options.extensions.length) {
      edit('upload');
      feedback.textContent = '請選取要自動上傳的副檔名。';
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
    const vt = settings.vt && { ...settings.vt, ...sanitizeOptions(settings.vt) };
    const active = [];
    if (vt?.ready) {
      if (settings.linkScan && vt.urls) active.push(vt.urlMode === 'always' ? '自動查詢網址' : '逐一確認網域');
      if (settings.attachmentScan && vt.hashes) active.push('雜湊');
      if (settings.attachmentScan && vt.uploads) active.push('指定附件全文');
    }
    const status = !vt?.enabled ? '已停用' : vt.ready ? (active.join('、') || '未開啟查詢') :
      vt.setup === 'invalid' ? '金鑰無效，請更新' : vt.setup === 'permission' ? '請重新授權' : '缺少金鑰';
    element('status').textContent = status;
    const footer = document.getElementById('mode')!;
    footer.hidden = active.length === 0;
    footer.textContent = active.length ? 'VirusTotal · ' + status : '';
    if (saving) return;
    const options = vt ?? OFF;
    for (const name of ['enabled', 'hashes', 'uploads'] as const) input(name).checked = options[name];
    input('hourly-limit').value = String(options.hourlyLimit ?? DEFAULT_HOURLY_LIMIT);
    input(!options.urls ? 'never' : options.urlMode === 'always' ? 'always' : 'ask').checked = true;
    key.placeholder = vt?.setup === 'configured' || vt?.setup === 'permission' ? '已記住金鑰，留空沿用' : '輸入個人 API 金鑰';
    choices.upload = new Set(options.extensions);
    choices.hash = new Set(options.hashExtensions);
    input('all').checked = options.hashExtensions === undefined;
    edit(editing);
  };
}
