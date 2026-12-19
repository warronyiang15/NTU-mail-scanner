export const MAX_FILENAME_LENGTH = 16 * 1024;
export const MAX_ATTACHMENT_EVIDENCE_LENGTH = 160;

const BIDI_LABELS: Readonly<Record<string, string>> = {
  '\u061c': 'ALM', '\u200e': 'LRM', '\u200f': 'RLM',
  '\u202a': 'LRE', '\u202b': 'RLE', '\u202c': 'PDF', '\u202d': 'LRO', '\u202e': 'RLO',
  '\u2066': 'LRI', '\u2067': 'RLI', '\u2068': 'FSI', '\u2069': 'PDI',
  '\u200b': 'ZWSP', '\u200c': 'ZWNJ', '\u200d': 'ZWJ', '\u2060': 'WJ', '\ufeff': 'BOM',
};

const BIDI_CONTROLS = /\p{Bidi_Control}/gu;
const INVISIBLE = /[\p{Default_Ignorable_Code_Point}\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;
const INVISIBLE_CONTROLS = new RegExp(INVISIBLE.source, 'gu');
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
    `[${BIDI_LABELS[character] ?? 'U+' + character.codePointAt(0)!.toString(16).toUpperCase()}]`);
}

function displayBasename(value: string, suffix: string, flags: FilenameFlags): string {
  const display = displayText(value);
  if (display.length <= MAX_ATTACHMENT_EVIDENCE_LENGTH) return display || '（未命名附件）';
  // Keep the effective suffix and any override labels visible when the middle is omitted.
  const overrides = (flags.leftToRightOverride ? '[LRO]' : '') + (flags.rightToLeftOverride ? '[RLO]' : '');
  const suffixText = suffix ? '.' + suffix : '';
  const tailLength = Math.max(40, Math.min(suffixText.length, 100));
  const tail = !suffixText || display.toLowerCase().endsWith(suffixText)
    ? sliceEnd(display, tailLength)
    : sliceEnd(suffixText, tailLength);
  return sliceStart(display, MAX_ATTACHMENT_EVIDENCE_LENGTH - 1 - overrides.length - tail.length)
    + '…' + overrides + tail;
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
    invisible: INVISIBLE.test(raw.replace(BIDI_CONTROLS, '')),
  };
}

export function parseAttachmentFilename(raw: string): AttachmentFilename {
  const halfBudget = MAX_FILENAME_LENGTH / 2;
  const rawLimited = raw.length > MAX_FILENAME_LENGTH;
  const flags = rawControlFlags(rawLimited ? raw.slice(0, halfBudget) + raw.slice(-halfBudget) : raw);
  const normalized = rawLimited ? '' : raw.normalize('NFKC');
  if (rawLimited || normalized.length > MAX_FILENAME_LENGTH) {
    return {
      displayName: '（檔名過長）', suffix: '', literalSuffix: '', precedingSuffixes: [], limited: true,
      flags: {
        ...flags, invisibleInSuffix: false, trailingPadding: false, emptySegments: false,
        pathComponents: false, ambiguous: true,
      },
    };
  }

  const normalizedBase = basename(normalized);
  const withoutControls = normalizedBase.replace(INVISIBLE_CONTROLS, '');
  const unpadded = trimTrailing(withoutControls, TRAILING_PADDING);
  const name = unpadded.toLowerCase();
  const segments = name.split('.');
  const suffix = segments.length > 1 ? segments.at(-1)! : '';
  const rawBasename = basename(raw);
  const rawDot = rawBasename.lastIndexOf('.');
  const literalTail = rawDot > 0 ? rawBasename.slice(rawDot + 1) : '';
  const literalSuffix = literalTail && !/[^a-z0-9-]/i.test(literalTail) ? literalTail.toLowerCase() : '';
  const trailingPadding = unpadded.length !== withoutControls.length;
  const emptySegments = !!name && segments.some(segment => segment === '');
  const suffixDot = trimTrailing(normalizedBase, TRAILING_SUFFIX_LOOKUP).lastIndexOf('.');
  const invisibleInSuffix = suffixDot >= 0 && !!suffix
    && INVISIBLE.test(normalizedBase.slice(suffixDot + 1).replace(BIDI_CONTROLS, ''));
  const filenameFlags: FilenameFlags = {
    ...flags,
    invisibleInSuffix,
    trailingPadding,
    emptySegments,
    pathComponents: /[/\\]/.test(normalized),
    ambiguous: !name || suffix !== literalSuffix || emptySegments || trailingPadding,
  };
  return {
    displayName: displayBasename(normalizedBase, suffix, filenameFlags),
    suffix,
    literalSuffix,
    precedingSuffixes: segments.slice(1, -1),
    limited: false,
    flags: filenameFlags,
  };
}
