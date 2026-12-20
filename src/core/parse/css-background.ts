import parseValue from 'postcss-value-parser';

type VisitDeclaration = (name: string, value: string) => void;

export function readDeclarations(css: string, stylesheet: boolean, visit: VisitDeclaration): boolean {
  let start = 0;
  let blocks = 0;
  let parentheses = 0;
  let limited = false;
  const expectedDepth = stylesheet ? 1 : 0;
  const visitBefore = (end: number) => {
    if (blocks !== expectedDepth) return;
    const declaration = css.slice(start, end).replace(/^(?:\s|\/\*(?:[^*]|\*(?!\/))*\*\/)+/, '');
    const property = /^([a-z-]+)(?:\s|\/\*(?:[^*]|\*(?!\/))*\*\/)*:/i.exec(declaration);
    if (property?.[1]) visit(property[1].toLowerCase(), declaration.slice(property[0].length));
  };

  const boundaries = /\/\*[\s\S]*?(?:\*\/|$)|"(?:[^"\\\r\n\f]|\\[\s\S])*"?|'(?:[^'\\\r\n\f]|\\[\s\S])*'?|\\[\s\S]|[();{}]/g;
  for (const match of css.matchAll(boundaries)) {
    const [token] = match;
    if (token === '(') parentheses++;
    if (token === ')' && parentheses > 0) parentheses--;
    if (parentheses || !/^[;{}]$/.test(token)) continue;
    const index = match.index ?? 0;
    if (token !== '{') visitBefore(index);
    if (token === '{' && ++blocks > expectedDepth) limited = true;
    if (token === '}') blocks = Math.max(0, blocks - 1);
    start = index + 1;
  }
  if (!parentheses) visitBefore(css.length);
  return limited || parentheses !== 0 || blocks !== 0;
}

export function isBackgroundProperty(name: string): boolean {
  return name === 'background' || name === 'background-image';
}

export function readBackgroundUrls(value: string, visit: (url: string) => void): boolean {
  let limited = false;
  for (const node of parseValue(value).nodes) {
    if (node.type !== 'function') continue;
    if (node.value.toLowerCase() !== 'url') {
      if (/^(?:var|(?:-webkit-)?image-set)$/i.test(node.value)) limited = true;
      continue;
    }
    if (node.unclosed) {
      limited = true;
      continue;
    }

    const raw = value.slice(node.sourceIndex + 4, node.sourceEndIndex - 1).trim();
    if (/^["']/.test(raw)) {
      const args = node.nodes.filter(arg => arg.type !== 'space' && arg.type !== 'comment');
      const arg = args[0];
      if (args.length === 1 && arg?.type === 'string' && !arg.unclosed && !/[\\\r\n\f]/.test(arg.value)) {
        visit(arg.value);
      } else {
        limited = true;
      }
    } else if (!/[\s"'()\\]/.test(raw)) {
      visit(raw);
    } else {
      limited = true;
    }
  }
  return limited;
}

export function readInlineValue(value: string): { value: string; important: boolean } {
  const nodes = parseValue(value).nodes.filter(node => node.type !== 'space' && node.type !== 'comment');
  const text = nodes.map(node => node.type === 'word' ? node.value : '\u0000').join(' ');
  const suffix = /\s*!\s*important$/i;
  return { value: text.replace(suffix, '').toLowerCase(), important: suffix.test(text) };
}
