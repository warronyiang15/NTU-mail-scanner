import { describe, expect, it } from 'vitest';
import { extractLinks, htmlToText } from '../src/core/parse/html';

describe('extractLinks', () => {
  it('keeps the real href separate from the visible text', () => {
    const links = extractLinks('<a href="https://evil.example/x">https://www.ntu.edu.tw</a>', '');
    expect(links).toEqual([{ href: 'https://evil.example/x', text: 'https://www.ntu.edu.tw', host: 'evil.example' }]);
  });

  it('decodes entities in href and does not duplicate bare URLs already in <a>', () => {
    const html = '<a href="https://a.com/?x=1&amp;y=2">here</a>';
    const links = extractLinks(html, 'here https://a.com/?x=1&y=2');
    expect(links).toHaveLength(1);
    expect(links[0]!.href).toBe('https://a.com/?x=1&y=2');
  });

  it('finds bare URLs in plain text, stopping at Chinese punctuation', () => {
    const links = extractLinks(null, '請見 https://www.cc.ntu.edu.tw/，謝謝');
    expect(links.map((l) => l.href)).toEqual(['https://www.cc.ntu.edu.tw/']);
  });
});

describe('htmlToText', () => {
  it('drops tags and scripts', () => {
    expect(htmlToText('<p>你好</p><script>alert(1)</script><p>&lt;b&gt;</p>')).toBe('你好\n<b>');
  });
});
