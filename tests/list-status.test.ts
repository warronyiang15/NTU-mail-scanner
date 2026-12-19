import { describe, expect, it, vi } from 'vitest';
import { summarizeList, type ListEntry } from '../src/platforms/list-status';
import { saveSettings, withDefaults } from '../src/platforms/settings';
import type { Level } from '../src/core/types';

it('persists rapid, independent changes without overwriting earlier preferences', async () => {
  let store = { settings: { openScan: false } };
  vi.stubGlobal('chrome', { storage: { local: {
    get: async () => store,
    set: async (next: typeof store) => { store = next; },
  } } });
  try {
    await Promise.all([saveSettings({ linkScan: false }), saveSettings({ attachmentScan: false })]);
    expect(store.settings).toEqual({ listScan: true, openScan: false, linkScan: false, attachmentScan: false });
  } finally {
    vi.unstubAllGlobals();
  }
});

const done = (score: number, level: Level, subject = 's', authChecked = true): ListEntry => ({
  state: { kind: 'done', partial: false, verdict: { score, level, signals: [], authChecked } },
  subject,
});

describe('summarizeList', () => {
  it('counts levels, pending, errors and unverified mails', () => {
    const s = summarizeList(
      [done(0, 'safe'), done(4, 'caution', 'b', false), done(8, 'danger', 'c'), undefined, { state: { kind: 'error', reason: 'x' }, subject: '' }],
      true,
      '收件匣',
    );
    expect(s).toMatchObject({
      total: 5,
      scanned: 3,
      pending: 1,
      errors: 1,
      unverified: 1,
      levels: { safe: 1, caution: 1, danger: 1 },
      mailboxLabel: '收件匣',
    });
  });

  it('lists the riskiest mails first, at most five, caution and above only', () => {
    const entries = [1, 3, 9, 6, 4, 7, 5].map((n) => done(n, n >= 6 ? 'danger' : n >= 3 ? 'caution' : 'safe', `m${n}`));
    expect(summarizeList(entries, true, '').top.map((t) => t.subject)).toEqual(['m9', 'm7', 'm6', 'm5', 'm4']);
  });

  it('includes low-score and partial previews independently of ranking', () => {
    const entry = done(0, 'safe', 'Synthetic subject');
    if (entry.state.kind !== 'done') throw new Error('completed fixture expected');
    entry.state.partial = true;
    const status = summarizeList([{ ...entry, previewId: 'one' }, { ...entry, previewId: 'two' }], true, '');
    expect(status.partial).toBe(2);
    expect(status.top).toEqual([]);
    expect(status.previews).toEqual([
      { id: 'one', subject: 'Synthetic subject', level: 'safe', partial: true },
      { id: 'two', subject: 'Synthetic subject', level: 'safe', partial: true },
    ]);
  });

  it('reports empty and unrecognized lists independently', () => {
    expect(summarizeList([], true, '')).toMatchObject({ unreadUnknown: false, total: 0, previews: [] });
    expect(summarizeList([], true, '', true)).toMatchObject({ unreadUnknown: true, total: 0, previews: [] });
  });

  it('does not count unscanned mails as pending when list scanning is off', () => {
    expect(summarizeList([undefined, undefined], false, '').pending).toBe(0);
  });
});

describe('withDefaults', () => {
  it('fills in missing or invalid settings', () => {
    const defaults = { listScan: true, openScan: true, linkScan: true, attachmentScan: true };
    expect(withDefaults(undefined)).toEqual(defaults);
    expect(withDefaults({ listScan: false, openScan: 'yes' })).toEqual({ ...defaults, listScan: false });
    expect(withDefaults({ linkScan: 0, attachmentScan: false })).toEqual({ ...defaults, attachmentScan: false });
  });
});
