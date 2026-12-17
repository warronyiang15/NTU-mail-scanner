import type { Check } from '../types';

/**
 * Attachment types. Owner: @wzwr
 *
 * Available data: mail.attachments (filename, mimeType, size, content).
 * Note: when read from the page (source = 'dom'), content is null; only the filename is known.
 *
 * TODO:
 * - Executables and scripts: .exe .scr .js .vbs .bat .lnk .iso
 * - Double extensions, e.g. "成績單.pdf.exe"
 * - Macro-enabled Office files: .docm .xlsm
 * - HTML attachments (often used as fake login pages)
 * - Encrypted archives
 * - This is a file-type check, not antivirus scanning.
 */
export const checkAttachments: Check = () => {
  return [];
};
