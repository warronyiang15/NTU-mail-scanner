import { describe, expect, it } from 'vitest';
import { inspectZip, MAX_ARCHIVE_MEMBERS, MAX_ARCHIVE_METADATA_BYTES } from '../src/core/util/archive';
import { zipFixture } from './archive-fixture';

function inspect(bytes: Uint8Array, members = MAX_ARCHIVE_MEMBERS, metadata = MAX_ARCHIVE_METADATA_BYTES) {
  return inspectZip(bytes, members, metadata);
}

function edit(bytes: Uint8Array, update: (view: DataView, directory: number, end: number) => void) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const end = bytes.length - 22;
  update(view, view.getUint32(end + 16, true), end);
  return bytes;
}

describe('bounded ZIP metadata inspection', () => {
  it('reads ordinary archives from the given view, preserving case and Unicode controls for filename analysis', () => {
    const bytes = zipFixture([
      { name: 'readme.txt' },
      { name: 'folder/' },
      { name: 'folder/report.pdf.V2.LnK' },
      { name: '本週\u202Eplan.msi', encrypted: true },
      { name: 'nested.zip' },
    ], Uint8Array.of(0x50, 0x4b, 0x05, 0x06, 1, 2, 3));
    const carrier = new Uint8Array(bytes.length + 27);
    carrier.set(bytes, 19);
    expect(inspect(carrier.subarray(19, 19 + bytes.length))).toMatchObject({
      status: 'complete',
      inspectedCount: 5,
      members: [
        { name: 'readme.txt', directory: false, encrypted: false, traversal: false },
        { name: 'folder/', directory: true, encrypted: false, traversal: false },
        { name: 'folder/report.pdf.V2.LnK', directory: false, encrypted: false, traversal: false },
        { name: '本週\u202Eplan.msi', directory: false, encrypted: true, traversal: false },
        { name: 'nested.zip', directory: false, encrypted: false, traversal: false },
      ],
    });
    expect(inspect(carrier).status).toBe('unsupported');
  });

  it('accepts an empty ZIP and an archive comment containing an end signature', () => {
    expect(inspect(zipFixture([]))).toMatchObject({ status: 'complete', members: [], inspectedCount: 0 });
    const bytes = zipFixture([{ name: 'visible.txt' }], zipFixture([]));
    expect(inspect(bytes)).toMatchObject({ status: 'complete', members: [{ name: 'visible.txt' }] });
  });

  it.each(['signed', 'unsigned'] as const)('checks %s data descriptors without opening the payload', descriptor => {
    const payload = Uint8Array.of(0xff, 0xff);
    const bytes = zipFixture([{
      name: 'data.msi', method: 8, descriptor, payload, uncompressedSize: 20, crc: 0x08074b50,
    }]);
    expect(inspect(bytes)).toMatchObject({
      status: 'complete', members: [{ name: 'data.msi' }],
    });
    const lastDescriptorByte = bytes.length - 22 - 46 - 'data.msi'.length - 1;
    bytes[lastDescriptorByte] = 1;
    expect(inspect(bytes)).toMatchObject({ status: 'conflict', members: [] });
  });

  it('flags absolute and parent paths without changing member names', () => {
    const paths = ['../tool.lnk', 'safe\\..\\tool.msi', '/root.txt', 'C:drive.txt', '\\\\host\\file'];
    const bytes = zipFixture([...paths, 'a..b/folder.txt'].map(name => ({ name })));
    expect(inspect(bytes)).toMatchObject({
      status: 'complete',
      members: [
        ...paths.map(name => ({ name, traversal: true })),
        { name: 'a..b/folder.txt', traversal: false },
      ],
    });
  });

  it('counts directory records identified by DOS attributes', () => {
    const bytes = edit(zipFixture([{ name: 'directory.lnk' }]), (view, directory) => {
      view.setUint32(directory + 38, 0x10, true);
    });
    expect(inspect(bytes)).toMatchObject({
      status: 'complete', inspectedCount: 1, members: [{ name: 'directory.lnk', directory: true }],
    });
  });

  it('reports duplicate names and repeated references to one local record', () => {
    const bytes = zipFixture([{ name: 'same.lnk' }, { name: 'same.lnk' }]);
    expect(inspect(bytes)).toMatchObject({
      status: 'conflict', inspectedCount: 2, members: [{ name: 'same.lnk' }],
    });
    edit(bytes, (view, directory) => view.setUint32(directory + 46 + 'same.lnk'.length + 42, 0, true));
    expect(inspect(bytes)).toMatchObject({ status: 'conflict', inspectedCount: 2, members: [] });
  });

  it('retains an encrypted flag from a later validated record carrying a duplicate name', () => {
    const bytes = zipFixture([{ name: 'same.lnk' }, { name: 'same.lnk', encrypted: true }]);
    expect(inspect(bytes)).toMatchObject({
      status: 'conflict', inspectedCount: 2, members: [{ name: 'same.lnk', encrypted: true }],
    });
  });

  it('omits overlapping members while preserving a separate validated record', () => {
    const bytes = edit(zipFixture([{ name: 'parent.txt' }, { name: 'child.msi' }, { name: 'keep.lnk' }]), (view, dir) => {
      const secondRecordSize = 30 + 'child.msi'.length;
      for (const sizeOffset of [18, 22, dir + 20, dir + 24]) view.setUint32(sizeOffset, secondRecordSize, true);
    });
    expect(inspect(bytes)).toMatchObject({
      status: 'conflict', inspectedCount: 3, members: [{ name: 'keep.lnk' }],
    });
  });

  it.each([
    ['names', (view: DataView, directory: number) => view.setUint8(directory + 46, 0x42)],
    ['flags', (view: DataView) => view.setUint16(6, 0, true)],
    ['CRC values', (view: DataView, directory: number) => view.setUint32(directory + 16, 1, true)],
    ['methods', (view: DataView) => view.setUint16(8, 8, true)],
  ] as const)('reports mismatched %s and preserves independently validated members', (_name, mutate) => {
    const bytes = edit(zipFixture([{ name: 'unsafe.msi' }, { name: 'keep.lnk' }]), mutate);
    expect(inspect(bytes)).toMatchObject({
      status: 'conflict', inspectedCount: 2, members: [{ name: 'keep.lnk' }],
    });
  });

  it('rejects a truncated tail and excessive declared offsets, lengths and sizes', () => {
    const bytes = zipFixture([{ name: 'plain.txt' }]);
    expect(inspect(bytes.subarray(0, bytes.length - 1))).toMatchObject({ status: 'incomplete', members: [] });
    const mutants = [
      edit(bytes.slice(), (view, _directory, end) => view.setUint32(end + 16, 0xfffffffe, true)),
      edit(bytes.slice(), (view, directory) => view.setUint32(directory + 42, 0xfffffffe, true)),
      edit(bytes.slice(), view => view.setUint16(26, 0xffff, true)),
      edit(bytes.slice(), (view, directory) => {
        for (const offset of [18, 22, directory + 20, directory + 24]) view.setUint32(offset, 0xfffffffe, true);
      }),
    ];
    for (const malformed of mutants) {
      expect(inspect(malformed)).toMatchObject({ status: 'incomplete', members: [] });
    }
  });

  it('skips a malformed later directory record while retaining earlier evidence', () => {
    const bytes = edit(zipFixture([{ name: 'first.lnk' }, { name: 'second.txt' }]), (view, directory) => {
      view.setUint16(directory + 46 + 'first.lnk'.length + 30, 0xffff, true);
    });
    expect(inspect(bytes)).toMatchObject({
      status: 'incomplete', inspectedCount: 2, members: [{ name: 'first.lnk' }],
    });
  });

  it('reports unsupported signatures, split ZIPs, ZIP64 and masked directory records', () => {
    const bytes = zipFixture([{ name: 'plain.txt' }]);
    for (const unsupported of [
      Uint8Array.of(0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00),
      Uint8Array.of(0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c),
      edit(bytes.slice(), (view, _dir, end) => view.setUint16(end + 4, 1, true)),
      edit(bytes.slice(), (view, _dir, end) => view.setUint32(end + 12, 0xffffffff, true)),
      edit(bytes.slice(), (view, dir) => view.setUint16(dir + 8, 0x2001, true)),
      zipFixture([{ name: 'plain.txt', localExtra: Uint8Array.of(1, 0, 0, 0) }]),
    ]) {
      expect(inspect(unsupported)).toMatchObject({ status: 'unsupported', members: [] });
    }
  });

  it('rejects unmarked legacy encodings, invalid UTF-8 and null bytes in names', () => {
    const invalidUtf8 = edit(zipFixture([{ name: 'x' }]), (view, dir) => {
      view.setUint8(30, 0xff);
      view.setUint8(dir + 46, 0xff);
    });
    expect(inspect(invalidUtf8)).toMatchObject({ status: 'incomplete', members: [] });
    expect(inspect(zipFixture([{ name: '中文.txt', flags: 0 }]))).toMatchObject({
      status: 'unsupported', members: [],
    });
    expect(inspect(zipFixture([{ name: 'safe.txt\0tool.lnk' }]))).toMatchObject({
      status: 'incomplete', members: [],
    });
  });

  it('checks extra field framing and the integrity and agreement of Unicode Path fields', () => {
    const matchingUnicode = Uint8Array.of(0x75, 0x70, 6, 0, 1, 0x43, 0xbe, 0xb7, 0xe8, 0x61);
    expect(inspect(zipFixture([{ name: 'a', localExtra: matchingUnicode }]))).toMatchObject({
      status: 'complete', members: [{ name: 'a' }],
    });
    const contradictoryUnicode = matchingUnicode.slice();
    contradictoryUnicode[9] = 0x62;
    const invalidCrc = matchingUnicode.slice();
    invalidCrc[5] = 0;
    for (const directoryExtra of [contradictoryUnicode, invalidCrc]) {
      expect(inspect(zipFixture([{ name: 'a', directoryExtra }]))).toMatchObject({
        status: 'conflict', members: [],
      });
    }
    expect(inspect(zipFixture([{ name: 'a', localExtra: matchingUnicode.subarray(0, 9) }]))).toMatchObject({
      status: 'incomplete', members: [],
    });
  });

  it('charges the member budget for directories and rejected entries and preserves earlier positives', () => {
    const bytes = zipFixture([
      { name: 'match.lnk' }, { name: 'folder/' }, { name: '未標示.txt', flags: 0 }, { name: 'omitted.msi' },
    ]);
    expect(inspect(bytes, 3)).toMatchObject({
      status: 'limit', inspectedCount: 3, members: [{ name: 'match.lnk' }, { name: 'folder/' }],
    });
    const many = zipFixture(Array.from({ length: 110 }, (_, index) => ({ name: `record-${index}.txt` })));
    expect(inspect(many, 500)).toMatchObject({ status: 'limit', inspectedCount: 100 });
  });

  it('charges tail searches, headers and variable names to the metadata budget', () => {
    const bytes = zipFixture([{ name: 'a' }], new Uint8Array(0xffff));
    expect(inspect(bytes, 10, 4096)).toMatchObject({
      status: 'limit', sampledBytes: 4096, members: [], inspectedCount: 0,
    });
    expect(inspect(bytes)).toMatchObject({ status: 'complete', members: [{ name: 'a' }] });
    const fields = zipFixture([{ name: 'x'.repeat(0xff00) }, { name: 'y'.repeat(0xff00) }]);
    const bounded = inspect(fields, 100, 1024 * 1024);
    expect(bounded).toMatchObject({ status: 'limit', inspectedCount: 2 });
    expect(bounded.sampledBytes).toBeLessThanOrEqual(MAX_ARCHIVE_METADATA_BYTES);
    expect(bounded.members).toHaveLength(1);
  });

  it('does not consume its metadata budget on large stored or deflated payloads', () => {
    const bytes = zipFixture([
      { name: 'ordinary.txt', payload: new Uint8Array(800_000) },
      { name: 'not-inspected.msi', method: 8, uncompressedSize: 0xfffffffe, payload: new Uint8Array(700_000) },
    ]);
    const before = bytes.slice();
    const result = inspect(bytes, 10, 256);
    expect(result).toMatchObject({
      status: 'complete',
      members: [{ name: 'ordinary.txt' }, { name: 'not-inspected.msi' }],
    });
    expect(result.sampledBytes).toBeLessThan(256);
    expect(bytes).toEqual(before);
  });
});
