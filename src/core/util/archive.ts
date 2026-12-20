export const MAX_ARCHIVE_MEMBERS = 100;
export const MAX_ARCHIVE_METADATA_BYTES = 128 * 1024;

// PKWARE APPNOTE §4.3 defines the file records and §4.4 defines their fields.
// https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT
const LOCAL_HEADER = 0x04034b50;
const DIRECTORY_HEADER = 0x02014b50;
const DIRECTORY_END = 0x06054b50;
const ZIP64_END = 0x06064b50;
const ZIP64_LOCATOR = 0x07064b50;
const DESCRIPTOR_SIGNATURE = 0x08074b50;
const LOCAL_HEADER_BYTES = 30;
const DIRECTORY_HEADER_BYTES = 46;
const DIRECTORY_END_BYTES = 22;
const ZIP64_LOCATOR_BYTES = 20;
const MAX_UINT16 = 0xffff;
const MAX_UINT32 = 0xffffffff;

const ENCRYPTED = 0x01;
const HAS_DESCRIPTOR = 0x08;
const UTF8_NAME = 0x800;
const STORE = 0;
const DEFLATE = 8;
const TRADITIONAL_ENCRYPTION_HEADER_BYTES = 12;
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

interface ZipMember {
  name: string;
  encrypted: boolean;
  directory: boolean;
  traversal: boolean;
}

type ArchiveStatus = 'complete' | 'limit' | 'incomplete' | 'unsupported' | 'conflict';
type ReadProblem = Exclude<ArchiveStatus, 'complete'>;

interface ArchiveInspection {
  members: ZipMember[];
  status: ArchiveStatus;
  sampledBytes: number;
  inspectedCount: number;
}

interface MemberFields {
  flags: number;
  method: number;
  crc: number;
  compressedSize: number;
  size: number;
}

interface LocalRecord {
  start: number;
  end: number;
  member?: ZipMember;
}

class ZipReadError extends Error {
  constructor(readonly status: ReadProblem) {
    super(status);
  }
}

function requireRecord(condition: unknown, status: ReadProblem = 'incomplete'): asserts condition {
  if (!condition) throw new ZipReadError(status);
}

function boundedBudget(requested: number, maximum: number): number {
  return Math.min(maximum, Math.max(0, Math.floor(requested) || 0));
}

function u16(view: DataView, offset: number): number {
  return view.getUint16(offset, true);
}

function u32(view: DataView, offset: number): number {
  return view.getUint32(offset, true);
}

class ZipMetadata {
  readonly view: DataView;
  sampledBytes = 0;

  constructor(bytes: Uint8Array, private readonly maxBytes: number) {
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  use(bytes: number) {
    requireRecord(this.sampledBytes + bytes <= this.maxBytes, 'limit');
    this.sampledBytes += bytes;
  }

  read(start: number, length: number, end = this.view.byteLength): DataView {
    requireRecord(start >= 0 && start + length <= end);
    this.use(length);
    return new DataView(this.view.buffer, this.view.byteOffset + start, length);
  }

  directoryBounds() {
    const signature = u32(this.read(0, 4), 0);
    requireRecord(signature === LOCAL_HEADER || signature === DIRECTORY_END, 'unsupported');
    const end = this.findEnd();
    const disk = u16(this.view, end + 4);
    const directoryDisk = u16(this.view, end + 6);
    const diskCount = u16(this.view, end + 8);
    const count = u16(this.view, end + 10);
    const size = u32(this.view, end + 12);
    const start = u32(this.view, end + 16);
    requireRecord(!disk && !directoryDisk && diskCount === count && count !== MAX_UINT16, 'unsupported');
    requireRecord(size !== MAX_UINT32 && start !== MAX_UINT32, 'unsupported');
    if (start + size < end && end >= ZIP64_LOCATOR_BYTES) {
      const locator = this.read(end - ZIP64_LOCATOR_BYTES, 4);
      const locatorSignature = u32(locator, 0);
      requireRecord(locatorSignature !== ZIP64_LOCATOR && locatorSignature !== ZIP64_END, 'unsupported');
    }
    requireRecord(start + size === end);
    requireRecord(count ? count * DIRECTORY_HEADER_BYTES <= size : start === 0 && size === 0);
    return { start, end, count };
  }

  private findEnd(): number {
    const length = this.view.byteLength;
    requireRecord(length >= DIRECTORY_END_BYTES);
    this.use(DIRECTORY_END_BYTES);
    const lastCandidate = length - DIRECTORY_END_BYTES;
    const firstCandidate = Math.max(0, lastCandidate - MAX_UINT16);
    // Each step adds one byte to the searched tail. Candidate fields are inside that charged window.
    for (let offset = lastCandidate; offset >= firstCandidate; offset--) {
      if (offset !== lastCandidate) this.use(1);
      if (u32(this.view, offset) !== DIRECTORY_END) continue;
      if (u16(this.view, offset + 20) !== lastCandidate - offset) continue;
      if (u16(this.view, offset + 10) === 0 && offset !== 0 && u32(this.view, offset + 16) === 0) continue;
      return offset;
    }
    throw new ZipReadError('incomplete');
  }
}

function memberFields(header: DataView, flagsOffset: number): MemberFields {
  return {
    flags: u16(header, flagsOffset),
    method: u16(header, flagsOffset + 2),
    crc: u32(header, flagsOffset + 8),
    compressedSize: u32(header, flagsOffset + 12),
    size: u32(header, flagsOffset + 16),
  };
}

function validateMemberFields(member: MemberFields) {
  const { flags, method, compressedSize, size } = member;
  requireRecord(method === STORE || method === DEFLATE, 'unsupported');
  const supportedFlags = ENCRYPTED | HAS_DESCRIPTOR | UTF8_NAME | (method === DEFLATE ? 0x06 : 0);
  requireRecord(!(flags & ~supportedFlags), 'unsupported');
  requireRecord(compressedSize !== MAX_UINT32 && size !== MAX_UINT32, 'unsupported');
  const overhead = flags & ENCRYPTED ? TRADITIONAL_ENCRYPTION_HEADER_BYTES : 0;
  requireRecord(compressedSize >= overhead);
  requireRecord(method !== STORE || compressedSize === size + overhead, 'conflict');
}

function descriptorEnd(zip: ZipMetadata, start: number, end: number, fields: MemberFields): number {
  const header = zip.read(start, 12, end);
  const first = u32(header, 0);
  const second = u32(header, 4);
  const third = u32(header, 8);
  const unsigned = first === fields.crc && second === fields.compressedSize && third === fields.size;
  if (first === DESCRIPTOR_SIGNATURE && second === fields.crc && third === fields.compressedSize) {
    if (start + 16 <= end && u32(zip.read(start + 12, 4, end), 0) === fields.size) {
      requireRecord(!unsigned, 'conflict');
      return start + 16;
    }
  }
  requireRecord(unsigned, 'conflict');
  return start + 12;
}

function localRecord(zip: ZipMetadata, start: number, directoryStart: number, fields: MemberFields) {
  const header = zip.read(start, LOCAL_HEADER_BYTES, directoryStart);
  requireRecord(u32(header, 0) === LOCAL_HEADER, 'conflict');
  const local = memberFields(header, 6);
  requireRecord(local.flags === fields.flags && local.method === fields.method, 'conflict');
  const withDescriptor = Boolean(fields.flags & HAS_DESCRIPTOR);
  requireRecord(local.size !== MAX_UINT32 && local.compressedSize !== MAX_UINT32, 'unsupported');
  for (const field of ['crc', 'compressedSize', 'size'] as const) {
    requireRecord(local[field] === fields[field] || (withDescriptor && local[field] === 0), 'conflict');
  }
  const nameLength = u16(header, 26);
  const offset = start + LOCAL_HEADER_BYTES;
  const length = nameLength + u16(header, 28);
  const variable = readVariable(zip, offset, nameLength, length, directoryStart);
  const payloadEnd = offset + length + fields.compressedSize;
  requireRecord(payloadEnd <= directoryStart);
  const end = withDescriptor ? descriptorEnd(zip, payloadEnd, directoryStart, fields) : payloadEnd;
  return { ...variable, end };
}

function readVariable(zip: ZipMetadata, offset: number, nameLength: number, size: number, end: number) {
  requireRecord(nameLength > 0);
  const view = zip.read(offset, size, end);
  return { view, name: new Uint8Array(view.buffer, view.byteOffset, nameLength) };
}

function crc32(bytes: Uint8Array): number {
  let crc = -1;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return ~crc >>> 0;
}

function decodeUtf8(name: Uint8Array): string {
  try {
    return utf8.decode(name);
  } catch {
    throw new ZipReadError('incomplete');
  }
}

function validateExtras(view: DataView, rawName: Uint8Array, name: string) {
  let hasUnicodePath = false;
  for (let offset = rawName.length; offset < view.byteLength;) {
    requireRecord(offset + 4 <= view.byteLength);
    const id = u16(view, offset);
    const size = u16(view, offset + 2);
    offset += 4;
    requireRecord(offset + size <= view.byteLength);
    requireRecord(id !== 0x0001 && id !== 0x0008 && id !== 0x0017 && id !== 0x9901, 'unsupported');
    if (id === 0x7075) {
      requireRecord(!hasUnicodePath, 'conflict');
      requireRecord(size >= 6 && view.getUint8(offset) === 1);
      requireRecord(u32(view, offset + 1) === crc32(rawName), 'conflict');
      const alternate = new Uint8Array(view.buffer, view.byteOffset + offset + 5, size - 5);
      requireRecord(decodeUtf8(alternate) === name, 'conflict');
      hasUnicodePath = true;
    }
    offset += size;
  }
}

function readMember(
  zip: ZipMetadata,
  header: DataView,
  offset: number,
  variableLength: number,
  directoryStart: number,
  directoryEnd: number,
  records: LocalRecord[],
) {
  const fields = memberFields(header, 8);
  validateMemberFields(fields);
  const localOffset = u32(header, 42);
  requireRecord(!u16(header, 34) && localOffset !== MAX_UINT32, 'unsupported');
  const directory = readVariable(zip, offset, u16(header, 28), variableLength, directoryEnd);
  const local = localRecord(zip, localOffset, directoryStart, fields);
  const record: LocalRecord = { start: localOffset, end: local.end };
  records.push(record);
  requireRecord(local.name.length === directory.name.length
    && local.name.every((byte, index) => byte === directory.name[index]), 'conflict');
  requireRecord((fields.flags & UTF8_NAME) || directory.name.every(byte => byte < 0x80), 'unsupported');
  const name = decodeUtf8(directory.name);
  requireRecord(!name.includes('\0'));
  validateExtras(directory.view, directory.name, name);
  validateExtras(local.view, local.name, name);

  const attrs = u32(header, 38);
  const unixMode = u16(header, 4) >>> 8 === 3 ? (attrs >>> 16) & 0xf000 : 0;
  const directoryName = name.endsWith('/');
  const isDirectory = directoryName || Boolean(attrs & 0x10) || unixMode === 0x4000;
  requireRecord(!isDirectory || (fields.size === 0 && (!unixMode || unixMode === 0x4000)), 'conflict');
  record.member = {
    name,
    encrypted: Boolean(fields.flags & ENCRYPTED),
    directory: isDirectory,
    traversal: /^(?:[/\\]|[a-z]:)|(?:^|[/\\])\.\.(?:[/\\]|$)/i.test(name),
  };
}

function overlappingRecords(records: LocalRecord[]): { overlapping: Set<LocalRecord>; contiguousEnd: number } {
  const overlapping = new Set<LocalRecord>();
  const sorted = [...records].sort((left, right) => left.start - right.start);
  let furthest: LocalRecord | undefined;
  let contiguousEnd = 0;
  for (const record of sorted) {
    if (record.start === contiguousEnd) contiguousEnd = record.end;
    if (furthest && record.start < furthest.end) {
      overlapping.add(furthest);
      overlapping.add(record);
    }
    if (!furthest || record.end > furthest.end) furthest = record;
  }
  return { overlapping, contiguousEnd };
}

export function inspectZip(bytes: Uint8Array, maxMembers: number, maxBytes: number): ArchiveInspection {
  const zip = new ZipMetadata(bytes, boundedBudget(maxBytes, MAX_ARCHIVE_METADATA_BYTES));
  const memberBudget = boundedBudget(maxMembers, MAX_ARCHIVE_MEMBERS);
  const records: LocalRecord[] = [];
  const states = new Set<ReadProblem>();
  let inspectedCount = 0;
  let directoryStart = 0;
  try {
    const directory = zip.directoryBounds();
    directoryStart = directory.start;
    let offset = directory.start;
    for (let index = 0; index < directory.count; index++) {
      requireRecord(inspectedCount < memberBudget, 'limit');
      inspectedCount++;
      const header = zip.read(offset, DIRECTORY_HEADER_BYTES, directory.end);
      requireRecord(u32(header, 0) === DIRECTORY_HEADER);
      const variable = offset + DIRECTORY_HEADER_BYTES;
      const variableLength = u16(header, 28) + u16(header, 30);
      offset = variable + variableLength + u16(header, 32);
      requireRecord(offset <= directory.end);
      try {
        readMember(zip, header, variable, variableLength, directory.start, directory.end, records);
      } catch (error) {
        if (!(error instanceof ZipReadError) || error.status === 'limit') throw error;
        states.add(error.status);
      }
    }
    requireRecord(offset === directory.end);
  } catch (error) {
    if (!(error instanceof ZipReadError)) throw error;
    states.add(error.status);
  }

  const { overlapping, contiguousEnd } = overlappingRecords(records);
  if (overlapping.size) states.add('conflict');
  if (!states.size && contiguousEnd !== directoryStart) states.add('incomplete');
  const members = new Map<string, ZipMember>();
  for (const record of records) {
    if (!record.member || overlapping.has(record)) continue;
    const { name, directory, encrypted } = record.member;
    const earlier = members.get(name);
    if (earlier) {
      states.add('conflict');
      if (earlier.directory === directory) earlier.encrypted ||= encrypted;
      if (earlier.directory && !directory) members.set(name, record.member);
    } else {
      members.set(name, record.member);
    }
  }
  const status = (['conflict', 'limit', 'incomplete', 'unsupported'] as const)
    .find(state => states.has(state)) ?? 'complete';
  return { members: [...members.values()], status, sampledBytes: zip.sampledBytes, inspectedCount };
}
