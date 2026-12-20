import type { Check } from '../types';
import { checkActiveHtml } from './active-html';
import { checkAttachments } from './attachments';
import { checkAuth } from './auth';
import { checkContent } from './content';
import { checkLinks } from './links';
import { checkMimeConsistency } from './mime-consistency';
import { checkPrivacy, checkUrlPrivacy } from './privacy';
import { checkSender } from './sender';

/** All checks. Remember to add a new check module here. */
export const ALL_CHECKS: Check[] = [
  checkAuth, checkSender, checkContent, checkActiveHtml, checkLinks, checkMimeConsistency, checkAttachments, checkPrivacy, checkUrlPrivacy,
];
