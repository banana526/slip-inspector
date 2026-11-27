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
