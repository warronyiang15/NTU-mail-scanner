import { expect, it } from 'vitest';
import { DEFAULT_POLICY } from '../src/core/config';
import { scanMail } from '../src/core/engine';
import { createMail } from '../src/core/parse/mail';
import { collectEvidence } from '../src/llm/evidence';
import { LLM_OPTIONS } from '../src/llm/types';

it('requires separate consent for supported attachment text and never includes file names or binary bytes', () => {
  const text = new TextEncoder().encode('Contact person@example.com for the budget.');
  const pdf = new TextEncoder().encode('%PDF-1.7 private binary');
  const mail = createMail({ source: 'eml', subject: 'private subject', text: 'private message', attachments: [
    { filename: 'personal-budget.txt', mimeType: 'text/plain', content: text, size: text.length },
    { filename: 'personal-report.pdf', mimeType: 'application/pdf', content: pdf, size: pdf.length },
  ] });
  const result = scanMail(mail, DEFAULT_POLICY);
  const options = { ...LLM_OPTIONS, enabled: true, attachments: true };
  expect(collectEvidence(mail, result, options, DEFAULT_POLICY)).toEqual({ attachments: [
    { suffix: '.txt', size: text.length, flags: [] },
    { suffix: '.pdf', size: pdf.length, flags: [] },
  ] });
  const permitText = { ...options, attachmentText: true };
  expect(collectEvidence(mail, result, permitText, DEFAULT_POLICY)).toEqual({ attachments: [
    { suffix: '.txt', size: text.length, flags: [], text: 'Contact [EMAIL] for the budget.' },
    { suffix: '.pdf', size: pdf.length, flags: [] },
  ] });
  expect(collectEvidence(mail, result, permitText, { ...DEFAULT_POLICY, attachmentScan: false })).toEqual({});
});
