import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { DEFAULT_CONFIG } from '../src/core/config';
import type { Config } from '../src/core/types';

/** Load a sample mail from tests/fixtures/ (raw bytes) */
export function loadFixture(name: string): Uint8Array {
  return readFileSync(join(import.meta.dirname, 'fixtures', name));
}

/** Test config: the default config, so tests check what users actually get. */
export const TEST_CONFIG: Config = { ...DEFAULT_CONFIG };
