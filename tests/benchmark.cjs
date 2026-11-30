const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const [baseline, candidate] = process.argv.slice(2).map(file => path.resolve(file));
if (!baseline || !candidate) {
  console.error('Usage: node tests/benchmark.cjs <baseline CLI> <candidate CLI>');
  process.exit(64);
}

const mebibyte = 1024 * 1024;
const repetitions = 7;
const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'slip-benchmark-'));
const runner = [
  'const [cli, ...args] = process.argv.slice(1);',
  'process.argv = [process.execPath, cli, ...args];',
  'require(cli);',
  'console.error(process.resourceUsage().maxRSS);',
].join('\n');

function run(cli, capture, flags) {
  const start = performance.now();
  const result = spawnSync(process.execPath, ['-e', runner, cli, ...flags, capture], {
    encoding: 'utf8', timeout: 15000,
  });
  const elapsed = performance.now() - start;
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const maxRss = Number(result.stderr.trim());
  assert.ok(Number.isFinite(maxRss) && maxRss > 0, result.stderr);
  return { stdout: result.stdout.trim(), elapsed, maxRss };
}

function median(samples, field) {
  const ordered = samples.map(sample => sample[field]).sort((a, b) => a - b);
  return ordered[Math.floor(ordered.length / 2)];
}

function compare(name, wire, flags, expectedOutput) {
  const capture = path.join(directory, name + '.bin');
  fs.writeFileSync(capture, wire);
  // Warm each entry once, then alternate order. Every measurement is a fresh
  // Node process and includes startup, disk reads and output validation.
  for (const cli of [baseline, candidate]) assert.equal(run(cli, capture, flags).stdout, expectedOutput);
  const results = { baseline: [], candidate: [] };
  for (let sample = 0; sample < repetitions; sample++) {
    const order = sample % 2 === 0 ? ['baseline', 'candidate'] : ['candidate', 'baseline'];
    for (const version of order) {
      const cli = version === 'baseline' ? baseline : candidate;
      const current = run(cli, capture, flags);
      assert.equal(current.stdout, expectedOutput);
      results[version].push(current);
    }
  }
  for (const [version, samples] of Object.entries(results)) {
    console.log(
      [name, version, (wire.length / mebibyte).toFixed(2) + ' MiB',
        median(samples, 'elapsed').toFixed(1) + ' ms',
        (median(samples, 'maxRss') / 1024).toFixed(1) + ' MiB peak RSS'].join('\t'),
    );
  }
}

try {
  const frameSize = 1024;
  const frameCount = 16 * 1024;
  const mixed = Buffer.alloc(frameCount * frameSize, 0x41);
  for (let end = frameSize - 1; end < mixed.length; end += frameSize) {
    mixed[end - 2] = 0xdb;
    mixed[end - 1] = 0xdc;
    mixed[end] = 0xc0;
  }
  compare('many-frames', mixed, ['--summary', '--max-frame-size', '1024'], 'frames=16384 errors=0');
  const long = Buffer.alloc(8 * mebibyte + 1, 0x42);
  long[long.length - 1] = 0xc0;
  compare('large-frame', long, ['--summary', '--max-frame-size', '8388608'], 'frames=1 errors=0');
} finally {
  fs.rmSync(directory, { recursive: true, force: true });
}
