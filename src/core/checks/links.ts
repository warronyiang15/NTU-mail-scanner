import type { Check } from '../types';

/**
 * Links. Owner: @wzwr
 *
 * Available data: mail.links (each link has href, visible text, and host)
 * Helpers: registrableDomain() and isSubdomainOf() in src/core/util/domain.ts
 *
 * TODO:
 * - The visible text is a URL, but the link actually goes to another domain
 * - Links to IP addresses, URL shorteners, or NTU lookalike domains
 * - Link domains unrelated to the sender's domain
 * - Watch for false positives: link-tracking services (e.g. Uber's sng.link) belong on an allowlist
 * - No network lookups (e.g. Safe Browsing), see docs/SPEC.md Q6
 */
export const checkLinks: Check = () => {
  return [];
};
