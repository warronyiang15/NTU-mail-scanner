import type { FileType } from './file-type';

export const ATTACHMENT_CATALOG_VERSION = 1;
export const MAX_ATTACHMENT_MIME_LENGTH = 1024;

type AttachmentTypeRule = 'executable' | 'macro-capable' | 'html';

interface ExtensionGroup {
  id: string;
  label: string;
  extensions: string;
  points: 0 | 3 | 5;
  rule?: AttachmentTypeRule;
}

const GROUPS: readonly ExtensionGroup[] = [
  { id: 'windows-executable', label: 'Windows 執行檔或程式庫', extensions: 'exe com scr pif dll cpl sys', points: 5, rule: 'executable' },
  { id: 'shortcut', label: '捷徑或遠端連線', extensions: 'lnk url scf website library-ms search-ms rdp', points: 5, rule: 'executable' },
  { id: 'windows-installer', label: 'Windows 安裝或更新套件', extensions: 'msi msp mst msix msixbundle appx appxbundle appinstaller', points: 5, rule: 'executable' },
  { id: 'script', label: '指令或自動化腳本', extensions: 'bat cmd ps1 psm1 vbs vbe vb js jse mjs wsf wsh wsc sct hta sh command', points: 5, rule: 'executable' },
  { id: 'system', label: '可觸發系統操作的檔案', extensions: 'msc reg chm inf diagcab', points: 5, rule: 'executable' },
  { id: 'platform-package', label: '應用程式或安裝套件', extensions: 'jar jnlp apk app pkg deb rpm elf', points: 5, rule: 'executable' },
  { id: 'disk-image', label: '磁碟映像或虛擬磁碟', extensions: 'iso img vhd vhdx dmg', points: 5, rule: 'executable' },
  { id: 'native-addin', label: 'Office 原生增益集', extensions: 'xll', points: 5, rule: 'executable' },
  { id: 'macro', label: '支援巨集的 Office 格式', extensions: 'docm dotm xlsm xltm xlam xlsb pptm potm ppsm ppam sldm xla ppa', points: 3, rule: 'macro-capable' },
  { id: 'html', label: 'HTML 或 XHTML', extensions: 'html htm xhtml', points: 3, rule: 'html' },
  { id: 'archive', label: '封裝或壓縮檔', extensions: 'zip rar 7z tar gz bz2 xz z cab ace arj lzh lha', points: 0 },
  { id: 'document', label: '文件、試算表、簡報與筆記', extensions: 'pdf rtf doc dot xls xlt ppt pps docx dotx xlsx xltx pptx ppsx one onepkg odt ods odp csv slk iqy', points: 0 },
  { id: 'web', label: '網頁、向量圖與網頁封裝', extensions: 'svg svgz mht mhtml xht xml', points: 0 },
  { id: 'media', label: '圖片、文字、行事曆與郵件', extensions: 'png jpg jpeg gif webp bmp tif tiff txt ics eml msg', points: 0 },
];

const COMPATIBLE_SUFFIXES: Readonly<Record<FileType, string>> = {
  pdf: 'pdf',
  png: 'png',
  jpeg: 'jpg jpeg',
  gif: 'gif',
  zip: 'zip docx dotx xlsx xltx pptx ppsx docm dotm xlsm xltm xlam xlsb pptm potm ppsm ppam sldm odt ods odp jar apk appx appxbundle msix msixbundle',
  pe: 'exe com scr dll cpl sys xll',
};

const SHORTCUT_LABELS: Readonly<Record<string, string>> = {
  lnk: 'Windows 捷徑',
  url: '網際網路捷徑',
  scf: 'Windows 檔案總管命令',
  website: '網站捷徑',
  'library-ms': 'Windows 媒體櫃定義',
  'search-ms': 'Windows 搜尋捷徑',
  rdp: '遠端桌面連線',
};

const IMAGE_SUFFIXES = new Set('png jpg jpeg gif webp bmp tif tiff svg svgz'.split(' '));
const EMBEDDED_SUFFIXES = new Set('jar apk app pkg deb rpm msi msp mst msix msixbundle appx appxbundle diagcab chm onepkg mht mhtml eml msg'.split(' '));

export interface AttachmentExtension {
  extension: string;
  group: string;
  label: string;
  points: ExtensionGroup['points'];
  rule?: AttachmentTypeRule;
  compatible: readonly FileType[];
  disguiseTarget: boolean;
  embedded: boolean;
}

const compatibility = Object.entries(COMPATIBLE_SUFFIXES).map(([family, extensions]) => ({
  family: family as FileType, extensions: new Set(extensions.split(' ')),
}));

export const ATTACHMENT_EXTENSION_GROUPS = GROUPS.map(group => ({
  id: group.id,
  label: group.label,
  extensions: group.extensions.split(' ').map((extension): AttachmentExtension => {
    const compatible = compatibility.filter(entry => entry.extensions.has(extension)).map(entry => entry.family);
    return {
      extension,
      group: group.id,
      label: SHORTCUT_LABELS[extension] ?? group.label,
      points: group.points,
      rule: group.rule,
      compatible,
      disguiseTarget: group.id === 'document' || group.id === 'macro' || extension === 'txt' || IMAGE_SUFFIXES.has(extension),
      embedded: group.id === 'archive' || group.id === 'disk-image' || EMBEDDED_SUFFIXES.has(extension)
        || compatible.includes('zip'),
    };
  }),
}));

export const ATTACHMENT_EXTENSION_CATALOG: readonly AttachmentExtension[] =
  ATTACHMENT_EXTENSION_GROUPS.flatMap(group => group.extensions);

const EXTENSIONS = new Map(ATTACHMENT_EXTENSION_CATALOG.map(entry => [entry.extension, entry]));

export function getAttachmentExtension(extension: string): AttachmentExtension | undefined {
  return !/[^a-z0-9-]/i.test(extension) ? EXTENSIONS.get(extension.toLowerCase()) : undefined;
}

const MIME_ALIASES: readonly [extension: string, aliases: string][] = [
  ['exe', 'application/vnd.microsoft.portable-executable application/x-msdownload application/x-dosexec application/x-ms-dos-executable application/x-msdos-program'],
  ['elf', 'application/x-executable application/x-elf'],
  ['dll', 'application/x-msdos-dll application/x-ms-dll'],
  ['lnk', 'application/x-ms-shortcut application/x-ms-lnk'],
  ['rdp', 'application/x-rdp application/rdp'],
  ['url', 'application/internet-shortcut'],
  ['msi', 'application/x-msi application/x-ms-installer application/vnd.microsoft.msi'],
  ['appx', 'application/appx application/x-appx'],
  ['appxbundle', 'application/appxbundle'],
  ['msix', 'application/msix'],
  ['msixbundle', 'application/msixbundle'],
  ['bat', 'application/x-bat application/x-msdos-batch text/x-msdos-batch'],
  ['vbs', 'text/vbscript application/vbscript'],
  ['js', 'text/javascript application/javascript application/ecmascript text/ecmascript application/x-javascript'],
  ['ps1', 'application/x-powershell text/x-powershell'],
  ['sh', 'application/x-sh application/x-shellscript text/x-shellscript'],
  ['hta', 'application/hta'],
  ['chm', 'application/vnd.ms-htmlhelp application/x-chm'],
  ['jar', 'application/java-archive application/x-java-archive'],
  ['jnlp', 'application/x-java-jnlp-file'],
  ['apk', 'application/vnd.android.package-archive'],
  ['deb', 'application/vnd.debian.binary-package application/x-debian-package'],
  ['rpm', 'application/x-rpm'],
  ['iso', 'application/x-iso9660-image'],
  ['dmg', 'application/x-apple-diskimage'],
  ['docm', 'application/vnd.ms-word.document.macroenabled.12'],
  ['dotm', 'application/vnd.ms-word.template.macroenabled.12'],
  ['xlsm', 'application/vnd.ms-excel.sheet.macroenabled.12'],
  ['xltm', 'application/vnd.ms-excel.template.macroenabled.12'],
  ['xlam', 'application/vnd.ms-excel.addin.macroenabled.12'],
  ['xlsb', 'application/vnd.ms-excel.sheet.binary.macroenabled.12'],
  ['pptm', 'application/vnd.ms-powerpoint.presentation.macroenabled.12'],
  ['potm', 'application/vnd.ms-powerpoint.template.macroenabled.12'],
  ['ppsm', 'application/vnd.ms-powerpoint.slideshow.macroenabled.12'],
  ['ppam', 'application/vnd.ms-powerpoint.addin.macroenabled.12'],
  ['sldm', 'application/vnd.ms-powerpoint.slide.macroenabled.12'],
  ['html', 'text/html application/html'],
  ['xhtml', 'application/xhtml+xml'],
  ['zip', 'application/zip application/x-zip application/x-zip-compressed'],
  ['rar', 'application/vnd.rar application/x-rar application/x-rar-compressed'],
  ['7z', 'application/x-7z-compressed'],
  ['tar', 'application/x-tar'],
  ['gz', 'application/gzip application/x-gzip'],
  ['bz2', 'application/x-bzip2'],
  ['xz', 'application/x-xz'],
  ['cab', 'application/vnd.ms-cab-compressed application/x-cab'],
  ['pdf', 'application/pdf application/x-pdf'],
  ['rtf', 'application/rtf text/rtf'],
  ['doc', 'application/msword'],
  ['xls', 'application/vnd.ms-excel'],
  ['ppt', 'application/vnd.ms-powerpoint'],
  ['docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
  ['dotx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.template'],
  ['xlsx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
  ['xltx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.template'],
  ['pptx', 'application/vnd.openxmlformats-officedocument.presentationml.presentation'],
  ['ppsx', 'application/vnd.openxmlformats-officedocument.presentationml.slideshow'],
  ['odt', 'application/vnd.oasis.opendocument.text'],
  ['ods', 'application/vnd.oasis.opendocument.spreadsheet'],
  ['odp', 'application/vnd.oasis.opendocument.presentation'],
  ['csv', 'text/csv'],
  ['svg', 'image/svg+xml'],
  ['xml', 'application/xml text/xml'],
  ['png', 'image/png image/x-png'],
  ['jpg', 'image/jpeg image/jpg image/pjpeg'],
  ['gif', 'image/gif'],
  ['webp', 'image/webp'],
  ['bmp', 'image/bmp image/x-ms-bmp'],
  ['tif', 'image/tiff image/x-tiff'],
  ['txt', 'text/plain'],
  ['ics', 'text/calendar'],
  ['eml', 'message/rfc822'],
  ['msg', 'application/vnd.ms-outlook'],
];

const MIME_TYPES = new Map(MIME_ALIASES.flatMap(([extension, aliases]) =>
  aliases.split(' ').map(alias => [alias, EXTENSIONS.get(extension)!] as const)));

export function getAttachmentMime(value: string): { mime: string; type: AttachmentExtension } | undefined {
  if (value.length > MAX_ATTACHMENT_MIME_LENGTH) return undefined;
  const mime = (value.split(';', 1)[0] ?? '').trim().toLowerCase();
  const type = MIME_TYPES.get(mime);
  return type && { mime, type };
}
