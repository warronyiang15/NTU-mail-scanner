import { Parser } from 'htmlparser2';
import { MAX_HTML_DEPTH } from './html-limits';

type Attributes = Record<string, string>;

const INERT = new Set(['template', 'noscript', 'iframe', 'noembed', 'noframes', 'plaintext',
  'xmp', 'textarea', 'title', 'style', 'svg', 'math']);
const JAVASCRIPT_TYPE = /^(?:(?:application|text)\/(?:x-)?(?:java|ecma)script|text\/(?:javascript1\.[0-5]|jscript|livescript))$/;
const BINARY_DATA_URL = /^data:application\/(?:octet-stream|pdf|zip);base64,[a-z0-9+/]{16,}={0,2}$/i;
const CHARSET_PARAMETER = /(?:^|;)\s*charset\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s;]+))/i;
const HANDLERS = new Set(['onload', 'onerror', 'onclick', 'onfocus', 'onmouseover', 'onsubmit', 'onpageshow']);

export function readHtmlCharset(prefix: string): string | undefined {
  let charset: string | undefined;
  let inertAt = 0;
  let depth = 0;
  const parser = new Parser({
    onprocessinginstruction(name, data) {
      if (name !== '?xml' || parser.startIndex !== 0) return;
      const match = /\sencoding\s*=\s*(['"])([a-zA-Z][\w.-]*)\1/.exec(data);
      charset = match?.[2];
      if (charset) parser.pause();
    },
    onopentag(tag, attrs) {
      depth++;
      if (inertAt) return;
      if (INERT.has(tag) || tag === 'script') inertAt = depth;
      if (tag !== 'meta') return;
      charset = attrs.charset;
      if (charset === undefined && attrs['http-equiv']?.trim().toLowerCase() === 'content-type') {
        const match = CHARSET_PARAMETER.exec(attrs.content ?? '');
        charset = match?.[1] ?? match?.[2] ?? match?.[3];
      }
      if (charset !== undefined) parser.pause();
    },
    onclosetag() {
      if (inertAt === depth) inertAt = 0;
      depth--;
    },
  });
  parser.end(prefix);
  return charset;
}

function isInlineScript(attrs: Attributes): boolean {
  if (attrs.src !== undefined) return false;
  const type = (attrs.type ?? (attrs.language ? 'text/' + attrs.language : '')).trim().toLowerCase();
  return type === 'module' || (attrs.nomodule === undefined && (!type || JAVASCRIPT_TYPE.test(type)));
}

// This lexer recognizes a few indicator tokens and consumes comments and literals as units.
const SCRIPT_TOKEN = /(\s+|\/\/[^\r\n\u2028\u2029]*|\/\*[\s\S]*?(?:\*\/|$)|(?:<!--|-->)[^\r\n\u2028\u2029]*)|("(?:\\[\s\S]|[^"\\\r\n\u2028\u2029])*"|'(?:\\[\s\S]|[^'\\\r\n\u2028\u2029])*')|([$_\p{ID_Start}][$\u200c\u200d\p{ID_Continue}]*|===?|=>|.)/suy;
const TEMPLATE_TOKEN = /`(?:\\[\s\S]|\$(?!\{)|[^`\\$])*(`|\$\{|$)/y;
const REGEX_TOKEN = /\/(?:\\[^\r\n\u2028\u2029]|\[(?:\\[^\r\n\u2028\u2029]|[^\]\\\r\n\u2028\u2029])*\]|[^/[\\\r\n\u2028\u2029])*\/[a-z]*/iy;
const EXPRESSION_START = new Set(['', '=', '==', '===', '=>', '(', '{', '[', ',', ';', ':', '!', '?',
  '|', '&', '+', '-', '*', '%', '~', '^', '<', '>', 'return', 'throw', 'case', 'yield', 'void',
  'typeof', 'else', 'do', ')', '}']);

interface Markers {
  active: boolean;
  construction: boolean;
  download: boolean;
  incomplete: boolean;
}

function inspectScript(script: string, markers: Markers) {
  let previous = '';
  let beforePrevious = '';
  let thirdPrevious = '';
  for (let offset = 0; offset < script.length;) {
    SCRIPT_TOKEN.lastIndex = offset;
    const match = SCRIPT_TOKEN.exec(script)!;
    offset = SCRIPT_TOKEN.lastIndex;
    const token = match[0];
    if (match[1]) {
      if (token.startsWith('/*') && (token.length < 4 || !token.endsWith('*/'))) markers.incomplete = true;
      continue;
    }
    if (token === '"' || token === "'") {
      markers.incomplete = true;
      return;
    }
    if (token === '`' || (token === '/' && EXPRESSION_START.has(previous))) {
      const literal = token === '`' ? TEMPLATE_TOKEN : REGEX_TOKEN;
      literal.lastIndex = match.index;
      const skip = literal.exec(script);
      // Ambiguous or interpolated literals need a full JavaScript parser.
      if (!skip || (token === '`' && skip[1] !== '`')) {
        markers.incomplete = true;
        return;
      }
      offset = literal.lastIndex;
    }
    markers.active = true;
    if (match[2]) {
      const value = token.slice(1, -1);
      if (BINARY_DATA_URL.test(value)) markers.construction = true;
    }
    if (token === '(' && beforePrevious === 'new' && (previous === 'Blob' || previous === 'File')) {
      markers.construction = true;
    }
    if ((token === '=' && beforePrevious === '.' && previous === 'download') ||
      (token === ',' && thirdPrevious === 'setAttribute' && beforePrevious === '(' &&
        (previous === '"download"' || previous === "'download'"))) markers.download = true;
    thirdPrevious = beforePrevious;
    beforePrevious = previous;
    previous = token;
  }
}

export function readHtmlAttachment(source: string) {
  const markers = { active: false, construction: false, download: false, incomplete: false };
  let depth = 0;
  let inertAt = 0;
  let script: string[] | undefined;
  let limited = false;
  const parser = new Parser({
    onopentag(tag, attrs) {
      if (++depth > MAX_HTML_DEPTH) {
        limited = true;
        parser.pause();
        return;
      }
      if (inertAt) return;
      if (INERT.has(tag)) {
        inertAt = depth;
        return;
      }
      for (const key of Object.keys(attrs)) {
        if (HANDLERS.has(key)) inspectScript(attrs[key]!, markers);
      }
      if (tag === 'script' && isInlineScript(attrs)) script = [];
      if ((tag === 'a' || tag === 'area') && attrs.download !== undefined && attrs.href !== undefined) {
        markers.download = true;
        if (BINARY_DATA_URL.test(attrs.href.trim())) markers.construction = true;
      }
    },
    ontext(text) {
      script?.push(text);
    },
    onclosetag(tag, implied) {
      if (tag === 'script' && script) {
        if (implied) markers.incomplete = true;
        else inspectScript(script.join(''), markers);
        script = undefined;
      }
      if (inertAt === depth && tag !== 'plaintext') inertAt = 0;
      depth--;
    },
  });
  parser.end(source);
  return { suspicious: markers.active && markers.construction && markers.download, limited, incomplete: markers.incomplete };
}
