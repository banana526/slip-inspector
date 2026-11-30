const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const cli = path.resolve(process.argv[2]);
const examples = path.join(__dirname, '..', 'examples');
const capture = path.join(examples, 'recovery.bin');
const expected = parseLines(fs.readFileSync(path.join(examples, 'recovery.jsonl'), 'utf8'));

function parseLines(text) {
  return text.trimEnd().split(/\r?\n/).map(line => JSON.parse(line));
}

function run(args, status, input) {
  const result = spawnSync(process.execPath, [cli, ...args], { input, encoding: 'utf8', timeout: 10000 });
  assert.ifError(result.error);
  assert.equal(result.status, status, result.stderr || result.stdout);
  return result;
}

test('fixture and stdin give the same diagnostics and absolute offsets', () => {
  assert.deepEqual(parseLines(run(['--jsonl', capture], 2).stdout), expected);
  assert.deepEqual(parseLines(run(['--jsonl', '-'], 2, fs.readFileSync(capture)).stdout), expected);
});

test('text mode preserves the original demo and exit status', () => {
  assert.deepEqual(run(['--demo'], 2).stdout.trimEnd().split(/\r?\n/), [
    'frame offset=1 length=2 hex=61c0', 'error offset=6 invalid escape byte=0x78',
    'frame offset=8 length=2 hex=6f6b', 'frames=2 errors=1',
  ]);
});

test('escape pair crosses a 4096-byte file read and the final frame lacks END', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'slip-'));
  const name = path.join(dir, '串口 抓包.bin');
  try {
    fs.writeFileSync(name, Buffer.concat([Buffer.alloc(4094, 0xc0), Buffer.from([0x41, 0xdb, 0xdc, 0xc0, 0x42])]));
    assert.deepEqual(parseLines(run(['--jsonl', name], 2).stdout), [
      { type: 'frame', offset: '4094', length: 2, hex: '41c0' },
      { type: 'error', offset: '4098', code: 'missing_delimiter' },
      { type: 'summary', frames: '1', errors: '1' },
    ]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('oversized frame is reported once and does not hide the next frame', () => {
  const wire = Buffer.concat([Buffer.alloc(1006, 65), Buffer.from([0xdb, 0xdc, 1, 0xc0, 0x42, 0xc0])]);
  assert.deepEqual(parseLines(run(['--jsonl', '-'], 2, wire).stdout), [
    { type: 'error', offset: '1007', code: 'too_long', limit: 1006 },
    { type: 'frame', offset: '1010', length: 1, hex: '42' },
    { type: 'summary', frames: '1', errors: '1' },
  ]);
});

test('empty input succeeds and missing input produces a read error', () => {
  assert.deepEqual(parseLines(run(['--jsonl', '-'], 0, Buffer.alloc(0)).stdout),
    [{ type: 'summary', frames: '0', errors: '0' }]);
  const result = run(['--jsonl', path.join(examples, 'missing.bin')], 1);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /Cannot read capture/);
});

test('help and malformed argument lists have different exit codes', () => {
  assert.match(run(['--help'], 0).stdout, /Usage/);
  for (const args of [[], ['--jsonl'], ['extra', '-']]) {
    assert.match(run(args, 64).stdout, /Usage/);
  }
});

test('custom decoded limit applies to escaped bytes and rejects invalid values', () => {
  const wire = Buffer.from([65, 219, 220, 192]);
  assert.equal(parseLines(run(['--jsonl', '--max-frame-size', '1', '-'], 2, wire).stdout)[0].limit, 1);
  assert.equal(parseLines(run(['--max-frame-size', '2', '--jsonl', '-'], 0, wire).stdout)[0].hex, '41c0');
  for (const value of ['0', '-1', '2x', '2147483648']) run(['--max-frame-size', value, '-'], 64);
});

test('mid-frame capture can synchronize at the first END', () => {
  const wire = Buffer.from([65, 192, 66, 192]);
  const records = parseLines(run(['--sync-on-end', '--jsonl', '-'], 0, wire).stdout);
  assert.deepEqual(records[0], {type: 'frame', offset: '2', length: 1, hex: '42'});
  assert.equal(records[1].frames, '1');
});

test('summary suppresses payload output and includes EOF diagnostics', () => {
  assert.deepEqual(parseLines(run(['--summary', '--jsonl', capture], 2).stdout), [expected.at(-1)]);
  const wire = Buffer.from([65, 192]);
  assert.equal(run(['--summary', '-'], 0, wire).stdout.trim(), 'frames=1 errors=0');
});

test('classifies every possible escape follower and recovers the next packet', () => {
  const bytes = [];
  const records = [];
  let good = 0;
  let bad = 0;
  for (let value = 0; value <= 255; value++) {
    const start = bytes.length;
    bytes.push(0x41, 0xdb, value, 0xc0);
    if (value === 0xdc || value === 0xdd) {
      const hex = value === 0xdc ? '41c0' : '41db';
      records.push({type: 'frame', offset: String(start), length: 2, hex});
      good++;
    } else {
      records.push({type: 'error', offset: String(start + 2), code: 'invalid_escape',
        byte_hex: value.toString(16).padStart(2, '0')});
      bad++;
    }
    records.push({type: 'frame', offset: String(bytes.length), length: 1, hex: '42'});
    bytes.push(0x42, 0xc0);
    good++;
  }
  records.push({type: 'summary', frames: String(good), errors: String(bad)});
  assert.deepEqual(parseLines(run(['--jsonl', '-'], 2, Buffer.from(bytes)).stdout), records);
});

test('text logs and binary captures agree on offsets and report grouped diagnostics', () => {
  const flags = ['--jsonl', '--capture-stats'];
  const hexLog = path.join(examples, 'recovery.hex');
  const result = parseLines(run([...flags, '--hex-input', hexLog], 2).stdout);
  assert.deepEqual(result, parseLines(run([...flags, capture], 2).stdout));
  assert.deepEqual(result.at(-2), {
    type: 'capture_stats', wire_bytes: '15', delimiters: '4',
    valid_frames: '2', payload_bytes: '4',
    errors: {
      invalid_escape: '1', too_long: '0', incomplete_escape: '1',
      missing_delimiter: '0', first_offset: '6', last_offset: '13',
    },
    lengths: { shortest: 2, longest: 2, '1_32': '2', '33_128': '0', '129_512': '0', '513_plus': '0' },
  });
  assert.deepEqual(parseLines(run([...flags, '--summary', capture], 2).stdout), result.slice(-2));
  const empty = parseLines(run([...flags, '-'], 0, '').stdout)[0];
  assert.equal(empty.lengths.shortest, null);
  assert.equal(empty.errors.first_offset, null);
});

test('hex input accepts split digits and reports the exact source position of malformed input', () => {
  const splitAtFirstDigit = ' '.repeat(4095) + '41C0';
  const flags = ['--hex-input', '--jsonl', '-'];
  assert.equal(parseLines(run(flags, 0, splitAtFirstDigit).stdout)[0].hex, '41');
  const invalid = run(flags, 1, '#x\r\n41C0 G0');
  assert.deepEqual(parseLines(invalid.stdout), [{ type: 'frame', offset: '0', length: 1, hex: '41' }]);
  assert.match(invalid.stderr, /line 2, column 6, source byte 9/);
  const dangling = run(flags, 1, '#x\n4');
  assert.equal(dangling.stdout, '');
  assert.match(dangling.stderr, /incomplete hexadecimal byte at line 2, column 1, source byte 3/);
  run(['--hex-input', '--demo'], 64);
  run(['--ipv4', '--summary', '-'], 64);
});

test('optional IPv4 decoding reports validated ICMP and does not change SLIP error counts', () => {
  const records = parseLines(run(['--ipv4', '--hex-input', '--jsonl',
    path.join(examples, 'ipv4.hex')], 0).stdout);
  const { ipv4 } = records[0];
  assert.equal(ipv4.source, '192.0.2.1');
  assert.equal(ipv4.destination, '198.51.100.2');
  assert.equal(ipv4.total_length, 29);
  assert.equal(ipv4.checksum_valid, true);
  assert.deepEqual(ipv4.transport, {
    kind: 'icmp', type: 8, code: 0, echo: { identifier: 0, sequence: 1 }, checksum_valid: true,
  });
  assert.deepEqual(records[1], { type: 'summary', frames: '1', errors: '0' });
  assert.equal(parseLines(run(['--ipv4', '--jsonl', '-'], 0, Buffer.from([0x60, 0xc0])).stdout)[0]
    .ipv4.error, 'wrong_version');
});

function internetChecksum(bytes) {
  let sum = 0;
  for (let i = 0; i < bytes.length; i++) {
    sum += bytes[i] << (i % 2 === 0 ? 8 : 0);
  }
  while (sum > 0xffff) sum = (sum % 0x10000) + Math.floor(sum / 0x10000);
  return 0xffff - sum;
}

function ipPacket(protocol, body, { options = [], fragment = 0, checksumAt } = {}) {
  const header = Buffer.from([
    0x45 + options.length / 4, 0, 0, 0, 0, 7, 0, 0, 64, protocol, 0, 0,
    192, 0, 2, 1, 198, 51, 100, 2, ...options,
  ]);
  header.writeUInt16BE(header.length + body.length, 2);
  header.writeUInt16BE(fragment, 6);
  header.writeUInt16BE(internetChecksum(header), 10);
  if (checksumAt !== undefined) {
    const tail = Buffer.from([0, protocol, 0, body.length]);
    body.writeUInt16BE(internetChecksum(Buffer.concat([header.subarray(12, 20), tail, body])), checksumAt);
  }
  return Buffer.concat([header, body]);
}

function inspectIp(packet) {
  const wire = [0xc0];
  for (const byte of packet) {
    if (byte === 0xc0) wire.push(0xdb, 0xdc);
    else if (byte === 0xdb) wire.push(0xdb, 0xdd);
    else wire.push(byte);
  }
  wire.push(0xc0);
  return parseLines(run(['--ipv4', '--jsonl', '-'], 0, Buffer.from(wire)).stdout)[0].ipv4;
}

test('IPv4 separates UDP checksum states, invalid lengths and fragmentation', () => {
  const udp = Buffer.from([0x01, 0x02, 0x01, 0x03, 0, 9, 0, 0, 0x41]);
  const noChecksum = inspectIp(ipPacket(17, udp));
  assert.deepEqual(noChecksum.transport, {
    kind: 'udp', source_port: 258, destination_port: 259, length: 9,
    trailing_bytes: 0, checksum_valid: null,
  });
  const good = ipPacket(17, udp, { checksumAt: 6 });
  assert.equal(inspectIp(good).transport.checksum_valid, true);
  good[good.length - 1] ^= 1;
  assert.equal(inspectIp(good).transport.checksum_valid, false);
  assert.equal(inspectIp(ipPacket(17, udp, { fragment: 0x2001 })).fragment_offset_bytes, 8);
  assert.deepEqual(inspectIp(ipPacket(17, udp, { fragment: 0x2000 })).transport, { kind: 'fragment' });
  udp[5] = 10;
  assert.equal(inspectIp(ipPacket(17, udp)).transport.error, 'invalid_udp_length');
  assert.equal(inspectIp(good.subarray(0, -1)).error, 'incomplete_ipv4_packet');
});

test('IPv4 validates TCP and diagnoses malformed options without discarding the frame', () => {
  const tcp = Buffer.from([
    0, 80, 0, 81, 255, 255, 255, 255, 0, 0, 0, 1, 0x60, 2, 0x12, 0x34, 0, 0, 0, 0,
    1, 2, 3, 99, 42,
  ]);
  const result = inspectIp(ipPacket(6, tcp, { options: [1, 0, 0, 0], checksumAt: 16 }));
  assert.equal(result.checksum_valid, true);
  assert.deepEqual(result.options, [{ kind: 1, offset: 20, length: 1 }, { kind: 0, offset: 21, length: 1 }]);
  assert.equal(result.transport.checksum_valid, true);
  assert.equal(result.transport.sequence, '4294967295');
  assert.equal(result.transport.data_length, 1);
  assert.deepEqual(result.transport.options, [{ kind: 1, offset: 44, length: 1 }, { kind: 2, offset: 45, length: 3 }]);
  const invalid = ipPacket(6, tcp, { options: [2, 6, 0, 0] });
  assert.equal(inspectIp(invalid).options.error, 'invalid_option_length');
  invalid[8] ^= 1;
  assert.equal(inspectIp(invalid).checksum_valid, false);
  tcp[12] = 0x70;
  assert.equal(inspectIp(ipPacket(6, tcp)).transport.error, 'invalid_tcp_header_length');
});
