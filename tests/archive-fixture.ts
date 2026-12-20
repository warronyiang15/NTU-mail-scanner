export interface ZipFixtureEntry {
  name: string;
  encrypted?: boolean;
  method?: 0 | 8;
  descriptor?: 'signed' | 'unsigned';
  payload?: Uint8Array;
  uncompressedSize?: number;
  crc?: number;
  flags?: number;
  localExtra?: Uint8Array;
  directoryExtra?: Uint8Array;
}

const encoder = new TextEncoder();

export function zipFixture(entries: readonly ZipFixtureEntry[], comment: Uint8Array = new Uint8Array()): Uint8Array {
  let directoryOffset = 0;
  let directorySize = 0;
  const records = entries.map(entry => {
    const name = encoder.encode(entry.name);
    const payload = entry.payload ?? new Uint8Array();
    const payloadSize = payload.length + (entry.encrypted ? 12 : 0);
    const descriptorSize = entry.descriptor === 'signed' ? 16 : entry.descriptor === 'unsigned' ? 12 : 0;
    const localOffset = directoryOffset;
    directoryOffset += 30 + name.length + (entry.localExtra?.length ?? 0) + payloadSize + descriptorSize;
    directorySize += 46 + name.length + (entry.directoryExtra?.length ?? 0);
    return { entry, name, payload, payloadSize, localOffset };
  });
  const bytes = new Uint8Array(directoryOffset + directorySize + 22 + comment.length);
  const view = new DataView(bytes.buffer);
  const u16 = (offset: number, value: number) => view.setUint16(offset, value, true);
  const u32 = (offset: number, value: number) => view.setUint32(offset, value, true);
  let directory = directoryOffset;
  for (const { entry, name, payload, payloadSize, localOffset } of records) {
    const flags = (entry.flags ?? 0x800) | (entry.encrypted ? 1 : 0) | (entry.descriptor ? 8 : 0);
    const crc = entry.crc ?? 0;
    const size = entry.uncompressedSize ?? payload.length;
    const localExtra = entry.localExtra ?? new Uint8Array();
    const directoryExtra = entry.directoryExtra ?? new Uint8Array();
    u32(localOffset, 0x04034b50);
    u16(localOffset + 4, 20);
    u16(localOffset + 6, flags);
    u16(localOffset + 8, entry.method ?? 0);
    if (!entry.descriptor) {
      u32(localOffset + 14, crc);
      u32(localOffset + 18, payloadSize);
      u32(localOffset + 22, size);
    }
    u16(localOffset + 26, name.length);
    u16(localOffset + 28, localExtra.length);
    bytes.set(name, localOffset + 30);
    bytes.set(localExtra, localOffset + 30 + name.length);
    const payloadOffset = localOffset + 30 + name.length + localExtra.length;
    bytes.set(payload, payloadOffset + (entry.encrypted ? 12 : 0));
    if (entry.descriptor) {
      let descriptor = payloadOffset + payloadSize;
      if (entry.descriptor === 'signed') {
        u32(descriptor, 0x08074b50);
        descriptor += 4;
      }
      u32(descriptor, crc);
      u32(descriptor + 4, payloadSize);
      u32(descriptor + 8, size);
    }

    u32(directory, 0x02014b50);
    u16(directory + 4, 20);
    u16(directory + 6, 20);
    u16(directory + 8, flags);
    u16(directory + 10, entry.method ?? 0);
    u32(directory + 16, crc);
    u32(directory + 20, payloadSize);
    u32(directory + 24, size);
    u16(directory + 28, name.length);
    u16(directory + 30, directoryExtra.length);
    u32(directory + 42, localOffset);
    bytes.set(name, directory + 46);
    bytes.set(directoryExtra, directory + 46 + name.length);
    directory += 46 + name.length + directoryExtra.length;
  }

  u32(directory, 0x06054b50);
  u16(directory + 8, entries.length);
  u16(directory + 10, entries.length);
  u32(directory + 12, directorySize);
  u32(directory + 16, directoryOffset);
  u16(directory + 20, comment.length);
  bytes.set(comment, directory + 22);
  return bytes;
}
