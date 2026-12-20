import { describe, expect, it } from 'vitest';
import manifest from '../public/manifest.json';
import {
  buildRawMailUrl,
  findRequestToken,
  looksLikeRawMail,
  messageRowState,
  parseMessageLocation,
  rowShowsSubject,
  uidFromRowId,
} from '../src/platforms/ntu-webmail/roundcube';

const BASE = 'https://wmail1.cc.ntu.edu.tw/rc/';
const LOCAL_BASE = 'http://localhost:8080/';

it('loads the Roundcube adapter on the local demo server', () => {
  expect(manifest.content_scripts[0]?.matches).toContain('http://localhost:8080/*');
});

describe('parseMessageLocation', () => {
  it('recognizes the preview iframe', () => {
    expect(parseMessageLocation(`${BASE}?_task=mail&_action=preview&_uid=123&_mbox=INBOX&_framed=1`)).toEqual({
      uid: '123',
      mbox: 'INBOX',
      action: 'preview',
    });
  });

  it('recognizes the full message view', () => {
    expect(parseMessageLocation(`${BASE}?_task=mail&_mbox=INBOX&_uid=7&_action=show`)?.uid).toBe('7');
    expect(parseMessageLocation(`${LOCAL_BASE}?_task=mail&_mbox=INBOX&_uid=7&_action=show`)?.uid).toBe('7');
  });

  it('ignores the inbox list and other pages', () => {
    expect(parseMessageLocation(`${BASE}?_task=mail&_mbox=INBOX`)).toBeNull();
    expect(parseMessageLocation(`${BASE}skins/elastic/watermark.html`)).toBeNull();
    expect(parseMessageLocation(`${BASE}?_task=settings&_action=preview&_uid=1`)).toBeNull();
    expect(parseMessageLocation('not a url')).toBeNull();
  });
});

describe('buildRawMailUrl', () => {
  const msg = { uid: '123', mbox: 'INBOX/課程', action: 'preview' };

  it('builds the .eml download URL on the same path', () => {
    const url = new URL(buildRawMailUrl(`${BASE}?_task=mail&_action=preview&_uid=123&_framed=1#x`, msg));
    expect(url.origin + url.pathname).toBe(BASE);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      _task: 'mail',
      _action: 'viewsource',
      _uid: '123',
      _mbox: 'INBOX/課程',
      _save: '1',
    });
  });

  it('keeps the local demo origin and port for the raw mail request', () => {
    const url = new URL(buildRawMailUrl(`${LOCAL_BASE}?_task=mail&_action=preview&_uid=123`, msg));
    expect(url.origin + url.pathname).toBe(LOCAL_BASE);
    expect(url.searchParams.get('_action')).toBe('viewsource');
  });

  it('adds the request token only when given', () => {
    expect(new URL(buildRawMailUrl(BASE, msg, 'abc')).searchParams.get('_token')).toBe('abc');
    expect(new URL(buildRawMailUrl(BASE, msg, null)).searchParams.has('_token')).toBe(false);
  });
});

describe('looksLikeRawMail', () => {
  it('accepts a raw mail', () => {
    expect(looksLikeRawMail('Return-Path: <a@b.c>\r\nReceived: from x\r\nFrom: a@b.c\r\n')).toBe(true);
  });

  it('rejects HTML pages such as the login page', () => {
    expect(looksLikeRawMail('<!DOCTYPE html><html><head><title>NTU Webmail</title>')).toBe(false);
    expect(looksLikeRawMail('\n  <html lang="zh_TW">')).toBe(false);
  });

  it('rejects plain text that is not a mail', () => {
    expect(looksLikeRawMail('Error: message not found')).toBe(false);
    expect(looksLikeRawMail('Status: 200\r\n\r\nFrom: a@b.c\r\n')).toBe(false);
  });
});

describe('findRequestToken', () => {
  it('reads the token from rcmail.set_env in an inline script', () => {
    const scripts = ['var x = 1;', 'rcmail.set_env({"task":"mail","request_token":"AbC123xyz","action":"preview"});'];
    expect(findRequestToken(scripts)).toBe('AbC123xyz');
  });

  it('returns null when there is no token', () => {
    expect(findRequestToken(['rcmail.set_env({"task":"mail"});'])).toBeNull();
  });
});

describe('messageRowState', () => {
  it('recognizes the Roundcube read and unread row classes', () => {
    expect(messageRowState('message unread selected')).toBe('unread');
    expect(messageRowState('message selected')).toBe('read');
  });

  it('skips unread-child indicators, thread summaries and unrecognized layouts', () => {
    expect(messageRowState('message unreadchildren')).toBe('read');
    expect(messageRowState('message thread unroot')).toBe('read');
    expect(messageRowState('unread')).toBe('unknown');
  });
});

describe('uidFromRowId', () => {
  it('decodes real row ids', () => {
    expect(uidFromRowId('rcmrowNDEyNA')).toBe('4124');
    expect(uidFromRowId('rcmrowNDEyMw')).toBe('4123');
  });

  it('decodes base64url characters', () => {
    // ">?>" is "Pj8+" in base64 and "Pj8-" in base64url; "???" is "Pz8/" and "Pz8_"
    expect(uidFromRowId('rcmrowPj8-')).toBe('>?>');
    expect(uidFromRowId('rcmrowPz8_')).toBe('???');
  });

  it('rejects other ids', () => {
    expect(uidFromRowId('messagelist')).toBeNull();
    expect(uidFromRowId('rcmrow')).toBeNull();
  });
});

describe('rowShowsSubject', () => {
  it('matches when the row shows the start of the subject', () => {
    expect(rowShowsSubject('NTU COOL  w12 作業更新： 資訊安全原理與實務  12/04', 'w12 作業更新： 資訊安全原理與實務 Principles and Practice')).toBe(true);
  });

  it('does not match a different mail', () => {
    expect(rowShowsSubject('TRAPA You are invited', 'w12 作業更新')).toBe(false);
  });

  it('accepts mails without a subject', () => {
    expect(rowShowsSubject('(無主旨)', '')).toBe(true);
  });
});
