export const MAX_FILENAME_LENGTH = 16 * 1024;
export const MAX_ATTACHMENT_EVIDENCE_LENGTH = 160;
const MAX_DISPLAY_SUFFIX_LENGTH = 80;

const CONTROL_LABELS: Readonly<Record<string, string>> = {
  '\u061c': 'ALM', '\u200e': 'LRM', '\u200f': 'RLM',
  '\u202a': 'LRE', '\u202b': 'RLE', '\u202c': 'PDF', '\u202d': 'LRO', '\u202e': 'RLO',
  '\u2066': 'LRI', '\u2067': 'RLI', '\u2068': 'FSI', '\u2069': 'PDI',
  '\u200b': 'ZWSP', '\u200c': 'ZWNJ', '\u200d': 'ZWJ', '\u2060': 'WJ', '\ufeff': 'BOM',
};

const INVISIBLE = /[\p{Default_Ignorable_Code_Point}\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;
const INVISIBLE_CONTROLS = new RegExp(INVISIBLE.source, 'gu');
const NON_BIDI_INVISIBLE = new RegExp('(?!\\p{Bidi_Control})' + INVISIBLE.source, 'u');
const TRAILING_PADDING = /[.\p{White_Space}]/u;
const TRAILING_SUFFIX_LOOKUP = /[.\p{White_Space}\p{Default_Ignorable_Code_Point}\p{Cc}\p{Cf}\p{Cs}]/u;

export interface FilenameFlags {
  bidiOverride: boolean;
  leftToRightOverride: boolean;
  rightToLeftOverride: boolean;
  bidiIsolate: boolean;
  bidiEmbedding: boolean;
  bidiMark: boolean;
  invisible: boolean;
  invisibleInSuffix: boolean;
  trailingPadding: boolean;
  emptySegments: boolean;
  pathComponents: boolean;
  ambiguous: boolean;
}

export interface AttachmentFilename {
  displayName: string;
  displaySuffix: string;
  displayTruncated: boolean;
  suffix: string;
  literalSuffix: string;
  precedingSuffixes: readonly string[];
  limited: boolean;
  flags: FilenameFlags;
}

function basename(name: string): string {
  return name.slice(Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\')) + 1);
}

function sliceStart(value: string, limit: number): string {
  return value.slice(0, limit).replace(/[\ud800-\udbff]$/, '');
}

function sliceEnd(value: string, limit: number): string {
  return value.slice(-limit).replace(/^[\udc00-\udfff]/, '');
}

function trimTrailing(value: string, characters: RegExp): string {
  let end = value.length;
  while (end > 0) {
    const previousPair = end > 1 ? value.codePointAt(end - 2)! : 0;
    const start = end - (previousPair > 0xffff ? 2 : 1);
    if (!characters.test(value.slice(start, end))) break;
    end = start;
  }
  return value.slice(0, end);
}

function displayText(value: string): string {
  return value.replace(INVISIBLE_CONTROLS, character =>
    `[${CONTROL_LABELS[character] ?? 'U+' + character.codePointAt(0)!.toString(16).toUpperCase()}]`);
}

function overrideLabels(flags: ReturnType<typeof rawControlFlags>, visible = ''): string {
  return (flags.leftToRightOverride && !visible.includes('[LRO]') ? '[LRO]' : '')
    + (flags.rightToLeftOverride && !visible.includes('[RLO]') ? '[RLO]' : '');
}

function displayBasename(value: string, displaySuffix: string, suffixDot: number, flags: FilenameFlags) {
  const paddingOffset = trimTrailing(value, TRAILING_SUFFIX_LOOKUP).length;
  const visiblePadding = value.slice(0, paddingOffset) + value.slice(paddingOffset).replace(/ /g, '[SPACE]');
  const display = displayText(visiblePadding);
  const name = overrideLabels(flags, display) + display;
  if (name.length <= MAX_ATTACHMENT_EVIDENCE_LENGTH) {
    return { displayName: name || '（未命名附件）', displayTruncated: false };
  }

  const suffixExcerpt = suffixDot >= 0 ? displayText(visiblePadding.slice(suffixDot)) : '';
  const tail = displaySuffix && suffixExcerpt.length > 100
    ? displaySuffix
    : sliceEnd(display, Math.max(40, Math.min(100, suffixExcerpt.length)));
  const head = sliceStart(name, MAX_ATTACHMENT_EVIDENCE_LENGTH - 1 - overrideLabels(flags).length - tail.length);
  return { displayName: head + '…' + overrideLabels(flags, head + tail) + tail, displayTruncated: true };
}

function rawControlFlags(raw: string) {
  const leftToRightOverride = raw.includes('\u202d');
  const rightToLeftOverride = raw.includes('\u202e');
  return {
    bidiOverride: leftToRightOverride || rightToLeftOverride,
    leftToRightOverride,
    rightToLeftOverride,
    bidiIsolate: /[\u2066-\u2069]/u.test(raw),
    bidiEmbedding: /[\u202a-\u202c]/u.test(raw),
    bidiMark: /[\u061c\u200e\u200f]/u.test(raw),
    invisible: NON_BIDI_INVISIBLE.test(raw),
  };
}

export function parseAttachmentFilename(raw: string): AttachmentFilename {
  const rawLimited = raw.length > MAX_FILENAME_LENGTH;
  const flags = rawControlFlags(raw);
  const normalized = rawLimited ? '' : raw.normalize('NFKC');
  if (rawLimited || normalized.length > MAX_FILENAME_LENGTH) {
    return {
      displayName: '（檔名過長）' + overrideLabels(flags),
      displaySuffix: '', displayTruncated: true, suffix: '', literalSuffix: '', precedingSuffixes: [], limited: true,
      flags: {
        ...flags, invisibleInSuffix: false, trailingPadding: false, emptySegments: false,
        pathComponents: false, ambiguous: true,
      },
    };
  }

  const normalizedBase = basename(normalized);
  const withoutControls = normalizedBase.replace(INVISIBLE_CONTROLS, '');
  const unpadded = trimTrailing(withoutControls, TRAILING_PADDING);
  const segments = unpadded.toLowerCase().split('.');
  const suffix = segments.length > 1 ? segments.at(-1)! : '';
  const suffixText = suffix ? '.' + suffix : '';
  const displaySuffix = suffixText.length <= MAX_DISPLAY_SUFFIX_LENGTH
    ? suffixText : sliceStart(suffixText, MAX_DISPLAY_SUFFIX_LENGTH - 1) + '…';
  const rawBasename = basename(raw);
  const rawDot = rawBasename.lastIndexOf('.');
  const literalTail = rawDot > 0 ? rawBasename.slice(rawDot + 1) : '';
  const literalSuffix = literalTail && !/[^a-z0-9-]/i.test(literalTail) ? literalTail.toLowerCase() : '';
  const trailingPadding = unpadded.length !== withoutControls.length;
  const emptySegments = !!unpadded && segments.some(segment => segment === '');
  const suffixDot = trimTrailing(normalizedBase, TRAILING_SUFFIX_LOOKUP).lastIndexOf('.');
  const suffixSource = suffixDot >= 0 ? normalizedBase.slice(suffixDot + 1) : '';
  const suffixInterior = trimTrailing(suffixSource, TRAILING_SUFFIX_LOOKUP).replace(/^\p{Bidi_Control}+/u, '');
  const invisibleInSuffix = !!suffix && (NON_BIDI_INVISIBLE.test(suffixSource)
    || (/^[a-z0-9-]+$/.test(suffix) && /\p{Bidi_Control}/u.test(suffixInterior)));
  const filenameFlags: FilenameFlags = {
    ...flags,
    invisibleInSuffix,
    trailingPadding,
    emptySegments,
    pathComponents: /[/\\]/.test(normalized),
    ambiguous: !unpadded || suffix !== literalSuffix || emptySegments || trailingPadding
      || flags.bidiOverride || flags.bidiIsolate || flags.bidiEmbedding || flags.bidiMark || flags.invisible,
  };
  return {
    ...displayBasename(normalizedBase, displaySuffix, suffixDot, filenameFlags),
    displaySuffix,
    suffix,
    literalSuffix,
    precedingSuffixes: segments.slice(1, -1),
    limited: false,
    flags: filenameFlags,
  };
}
