// @vitest-environment jsdom
import { expect, it, vi } from 'vitest';
import { startScanner } from '../src/platforms/runner';
import { loadFixture } from './helpers';

it('ignores a delayed source response after rapid changes to opened-mail scanning', async () => {
  const anchor = document.createElement('div');
  document.body.append(anchor);
  let finish!: (raw: Uint8Array) => void;
  const delayed = new Promise<Uint8Array>(resolve => { finish = resolve; });
  const getOpenMessage = vi.fn(() => ({ id: 'inbox/1', anchor }));
  const fetchRawEml = vi.fn(async () => loadFixture('attachments/signature-mismatch.eml'))
    .mockReturnValueOnce(delayed);
  const scanner = startScanner({
    name: 'test', getOpenMessage, fetchRawEml, readFromDom: () => null,
  });
  const panel = () => document.querySelector('[data-ntu-mail-scanner]')?.shadowRoot?.querySelector('.panel');
  try {
    scanner.setEnabled(true);
    scanner.setEnabled(true, { linkScan: true, attachmentScan: false });
    await vi.waitFor(() => expect(panel()?.textContent).toContain('附件掃描已關閉'));
    scanner.setEnabled(true);
    await vi.waitFor(() => expect(panel()?.textContent).toContain('3/10'));
    const current = panel();
    getOpenMessage.mockClear();
    finish(loadFixture('attachments/multiple-suffix.eml'));
    await vi.waitFor(() => expect(getOpenMessage).toHaveBeenCalled());
    expect(panel()).toBe(current);
    expect(panel()?.textContent).toContain('photo.jpg');
    expect(fetchRawEml).toHaveBeenCalledTimes(3);
  } finally {
    scanner.setEnabled(false);
    anchor.remove();
  }
});
