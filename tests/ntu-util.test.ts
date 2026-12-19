import { describe, expect, it } from 'vitest';
import { editDistance, findNtuBrand, isNtuDomain, ntuLookalike } from '../src/core/util/ntu';

describe('isNtuDomain', () => {
  it.each(['ntu.edu.tw', 'cc.ntu.edu.tw', 'cool.ntu.edu.tw'])('accepts %s', (h) => expect(isNtuDomain(h)).toBe(true));
  it.each(['ntu-edu.tw', 'ntu.edu.tw.evil.com', 'xntu.edu.tw'])('rejects %s', (h) => expect(isNtuDomain(h)).toBe(false));
});

describe('ntuLookalike', () => {
  it.each([
    ['ntu-edu.tw', 'mimic'],
    ['ntuedu.tw', 'mimic'],
    ['ntu-edu-tw.com', 'mimic'],
    ['ntuedu.com.tw', 'mimic'],
    ['mail.ntu-edu.com', 'mimic'],
    ['ntu-edu.tvv', 'mimic'], // vv looks like w
    ['ntu.edu.tw.evil.com', 'embedded'],
    ['login.ntu.edu.tw.evil.com', 'embedded'],
    ['ntu-eud.tw', 'typo'],
    ['nut-edu.tw', 'typo'],
    ['ntu-mail-verify.com', 'keyword'],
    ['ntucool-support.com', 'keyword'],
  ])('flags %s as %s', (host, kind) => {
    expect(ntuLookalike(host)?.kind).toBe(kind);
  });

  it.each([
    'ntu.edu.tw',
    'cc.ntu.edu.tw',
    // Other universities: one letter away, but .edu.tw cannot be registered by attackers
    'ntnu.edu.tw',
    'nthu.edu.tw',
    'ntut.edu.tw',
    'ntue.edu.tw',
    'ntust.edu.tw',
    'ntuh.gov.tw',
    'ntu.edu.sg', // Nanyang Technological University
    'gmail.com',
    'trapa.tw',
    'rides.sng.link', // the iris false positive
    'ntust-alumni.com', // "ntust" is not the word "ntu"
    '140.112.1.1',
    '',
  ])('does not flag %s', (host) => {
    expect(ntuLookalike(host)).toBeNull();
  });
});

describe('editDistance', () => {
  it('counts a swap of neighbors as one edit', () => {
    expect(editDistance('ntuedu', 'ntueud')).toBe(1);
    expect(editDistance('ntuedu', 'ntuedu')).toBe(0);
    expect(editDistance('abc', '')).toBe(3);
  });
});

describe('findNtuBrand', () => {
  it.each([
    ['臺大計算機中心 NTU CC', '臺大'],
    ['台大計算機中心', '臺大'], // 台 is normalized to 臺
    ['國立台灣大學', '國立臺灣大學'],
    ['ＮＴＵ Ｍａｉｌ', 'NTU'], // full-width
    ['臺\u200b大', '臺大'], // zero-width space
    ['臺 大 教 務 處', '臺大'],
    ['myNTU', 'myNTU'],
    ['NTU COOL', 'NTU'],
    ['noreply@ntu.edu.tw', 'NTU'],
  ])('finds the NTU name in %s', (name, brand) => {
    expect(findNtuBrand(name)).toBe(brand);
  });

  it.each(['NTUST 臺科大', 'NTUT', 'Uber', '設計中心', 'TRAPA', ''])('finds nothing in %s', (name) => {
    expect(findNtuBrand(name)).toBeNull();
  });
});
