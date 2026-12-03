'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash, randomUUID } = require('node:crypto');
const fs = require('node:fs');
const { builtinModules } = require('node:module');
const os = require('node:os');
const path = require('node:path');
const { ensureStateDir, resolveStatePaths } = require('../src/config');

const ROOT = path.resolve(__dirname, '..');
const FILES = [
  'CHANGELOG.md', 'LICENSE', 'README.md', 'ROADMAP.md', 'SECURITY.md', 'package.json',
  'bin/open-side.js', 'scripts/verify-release.js', 'types/index.d.ts', 'types/webrtc-browser.d.mts',
  'docs/designs/architecture.md', 'docs/designs/cli-and-types.md', 'docs/designs/SITEMAP.md',
  'docs/reports/competitive-benchmark-2026.md', 'docs/reports/scs-002-goldfish-review.md', 'docs/reports/v0.9.0-audit.md',
  'docs/specs/SCS-001-protocol.md', 'docs/specs/SCS-002-protocol.md',
  'src/README.md', 'src/checkpoint.js', 'src/config.js', 'src/crypto.js', 'src/daemon.js',
  'src/dht.js', 'src/gateway.js', 'src/gossip.js', 'src/index.js', 'src/ledger.js',
  'src/mcp.js', 'src/node.js', 'src/router.js', 'src/sandbox.js', 'src/soak.js',
  'src/transport/README.md', 'src/transport/invite.js', 'src/transport/nat.js',
  'src/transport/quic.js', 'src/transport/relay.js', 'src/transport/webrtc-browser.mjs',
  'src/transport/webrtc.js', 'src/transport/websocket.js', 'src/ui.js', 'src/wasm.js'
].sort();

const hash = (algorithm, data, encoding = 'hex') => createHash(algorithm).update(data).digest(encoding);

function npmCli() {
  const candidates = [];
  if (process.env.npm_execpath && path.basename(process.env.npm_execpath) === 'npm-cli.js') {
    candidates.push(process.env.npm_execpath);
  }
  for (const dir of [path.dirname(process.execPath), ...(process.env.PATH || '').split(path.delimiter)]) {
    if (!dir) continue;
    candidates.push(path.join(dir, 'node_modules', 'npm', 'bin', 'npm-cli.js'));
    if (process.platform !== 'win32') candidates.push(path.join(dir, 'npm'));
  }
  for (const candidate of candidates) {
    try {
      const resolved = fs.realpathSync(candidate);
      if (path.basename(resolved) === 'npm-cli.js') return resolved;
    } catch (err) {
      if (err.code !== 'ENOENT' && err.code !== 'ENOTDIR') throw err;
    }
  }
  throw new Error('Unable to locate npm-cli.js for release verification');
}

function runJson(args) {
  return JSON.parse(execFileSync(process.execPath, args, {
    cwd: ROOT, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024, timeout: 60000, windowsHide: true
  }));
}

function verifyRelease({ out, dataDir } = {}) {
  if (out !== undefined && (typeof out !== 'string' || !out.trim())) throw new TypeError('--out requires a file path');
  const manifestPath = path.resolve(out || path.join(resolveStatePaths({ dataDir }).dataDir, 'release-provenance.json'));
  const relativeOut = path.relative(ROOT, manifestPath).split(path.sep).join('/');
  assert.ok(!FILES.includes(relativeOut) && !/^(?:src|bin|docs|types|scripts)(?:\/|$)/.test(relativeOut),
    'Release manifest must be written outside the published package directories');
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  for (const key of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    assert.deepEqual(pkg[key] ?? {}, {}, `Unexpected ${key}`);
  }
  assert.ok(!pkg.bundleDependencies?.length && !pkg.bundledDependencies?.length, 'Bundled dependencies are forbidden');
  const packArgs = [npmCli(), 'pack', '--json', '--ignore-scripts'];
  const [dryRun] = runJson([...packArgs, '--dry-run']);
  assert.deepEqual(dryRun.files.map((file) => file.path).sort(), FILES, 'npm pack allowlist mismatch');
  assert.equal(dryRun.bundled.length, 0, 'npm pack unexpectedly bundled dependencies');

  const knownModules = new Set(builtinModules.map((name) => name.replace(/^node:/, '')));
  // Optional on the minimum runtime, and some built-ins require the node: prefix.
  for (const name of ['quic', 'wasi', 'test', 'test/reporters']) knownModules.add(name);
  const nativeModules = new Map();
  const files = FILES.map((file) => {
    const body = fs.readFileSync(path.join(ROOT, file));
    if (/\.[cm]?js$/.test(file)) {
      for (const [, specifier] of body.toString().matchAll(
        /(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s+|^\s*import\s+)['"]([^'"\s]+)['"]/gm)) {
        if (specifier.startsWith('./') || specifier.startsWith('../')) continue;
        assert.ok(specifier.startsWith('node:') && knownModules.has(specifier.slice(5)),
          `Non-native import in ${file}: ${specifier}`);
        if (!nativeModules.has(specifier)) nativeModules.set(specifier, new Set());
        nativeModules.get(specifier).add(file);
      }
    }
    return { path: file, size: body.length, sha256: hash('sha256', body) };
  });

  const services = {
    systemd: [/^\[Service\]$/m, /^ExecStart=.*openside|^ExecStart=.*open-side/m, /--preset.*strict/],
    launchd: [/<plist version="1.0">/, /<key>ProgramArguments<\/key>/, /<string>strict<\/string>/],
    windows: [/<Task\s+version=/, /<Command>.+<\/Command>/, /--preset.*strict/]
  };
  const temporaryDir = fs.mkdtempSync(path.join(os.tmpdir(), 'open-side-release-'));
  let tarballSha256;
  try {
    const [packed] = runJson([...packArgs, '--pack-destination', temporaryDir]);
    assert.equal(packed.filename, dryRun.filename);
    assert.match(packed.filename, /^[\w.-]+\.tgz$/);
    assert.deepEqual(packed.files, dryRun.files, 'Dry-run and real pack file lists differ');
    const archive = fs.readFileSync(path.join(temporaryDir, packed.filename));
    assert.equal(hash('sha1', archive), dryRun.shasum);
    assert.equal(`sha512-${hash('sha512', archive, 'base64')}`, dryRun.integrity);
    tarballSha256 = hash('sha256', archive);

    for (const [target, patterns] of Object.entries(services)) {
      const result = runJson([path.join(ROOT, 'bin', 'open-side.js'), 'service', 'render', '--target',
        target, '--preset', 'strict', '--data-dir', path.join(temporaryDir, 'path with spaces'), '--json']);
      assert.equal(result.ok, true);
      assert.equal(result.target, target);
      assert.match(result.content, /path with spaces/);
      for (const pattern of patterns) assert.match(result.content, pattern, `Invalid ${target} service render`);
    }
  } finally {
    fs.rmSync(temporaryDir, { recursive: true, force: true });
  }

  const manifest = {
    schemaVersion: 1,
    package: { name: pkg.name, version: pkg.version, node: pkg.engines.node },
    tarball: { file: dryRun.filename, sha256: tarballSha256, integrity: dryRun.integrity },
    dependencies: [],
    nativeModules: [...nativeModules.keys()].sort().map((specifier) => ({
      specifier, importedBy: [...nativeModules.get(specifier)].sort()
    })),
    files,
    serviceTargets: Object.keys(services)
  };
  ensureStateDir(path.dirname(manifestPath));
  // Refuse to write through a symlink or to overwrite a protected package file
  // reached via a directory alias on the local machine.
  const realOut = path.join(fs.realpathSync(path.dirname(manifestPath)), path.basename(manifestPath));
  assert.ok(!FILES.some((file) => path.join(fs.realpathSync(ROOT), file) === realOut), 'Cannot overwrite a package file');
  const staged = `${manifestPath}.${randomUUID()}.tmp`;
  const contents = `${JSON.stringify(manifest, null, 2)}\n`;
  fs.writeFileSync(staged, contents, { flag: 'wx', mode: 0o600 });
  try {
    fs.renameSync(staged, manifestPath);
  } finally {
    fs.rmSync(staged, { force: true });
  }
  return { ok: true, manifestPath, manifestSha256: hash('sha256', contents), tarballSha256,
    files: files.length, nativeModules: nativeModules.size, serviceTargets: manifest.serviceTargets };
}

module.exports = { verifyRelease };

if (require.main === module) {
  try {
    const args = process.argv.slice(2);
    const options = {};
    while (args.length) {
      const flag = args.shift();
      const value = args.shift();
      if (!['--out', '--data-dir'].includes(flag) || !value || value.startsWith('--')) {
        throw new Error('Usage: node scripts/verify-release.js [--out FILE] [--data-dir DIR]');
      }
      options[flag === '--out' ? 'out' : 'dataDir'] = value;
    }
    console.log(JSON.stringify(verifyRelease(options), null, 2));
  } catch (err) {
    console.error(`Release verification failed: ${err.message}`);
    process.exitCode = 1;
  }
}
