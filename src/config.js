'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

/**
 * Privacy Shield presets controlling network exposure, identity linkability,
 * telemetry granularity, and sandbox tenant isolation.
 */
const PRIVACY_PRESETS = Object.freeze({
  local: Object.freeze({
    id: 'local',
    label: 'Local-Only',
    summary: 'Air-gapped loopback/IPC only. Zero external P2P, DHT, STUN, or telemetry sharing.',
    enableP2P: true,
    allowLocalLoopback: true,
    strictTransport: false,
    failClosed: true,
    enableDht: false,
    enableStun: false,
    enableRelay: false,
    allowPex: false,
    bindHost: '127.0.0.1',
    advertiseHardwareModel: false,
    quantizeTelemetry: true,
    ephemeralIdentity: true,
    requireHandshakeSignature: true,
    isolatePerRequester: true,
    sandboxPrivacyMode: 'local'
  }),
  balanced: Object.freeze({
    id: 'balanced',
    label: 'Balanced',
    summary: 'Encrypted P2P + DHT/NAT with quantized hardware tiers and session-rotated peer IDs.',
    enableP2P: true,
    allowLocalLoopback: true,
    strictTransport: false,
    failClosed: false,
    enableDht: true,
    enableStun: true,
    enableRelay: true,
    allowPex: true,
    bindHost: '127.0.0.1',
    advertiseHardwareModel: false,
    quantizeTelemetry: true,
    ephemeralIdentity: true,
    requireHandshakeSignature: true,
    isolatePerRequester: false,
    sandboxPrivacyMode: 'balanced'
  }),
  strict: Object.freeze({
    id: 'strict',
    label: 'Strict',
    summary: 'Maximum privacy: blinded peer IDs, no STUN IP probing, invite/relay-only peers, per-requester worker isolation.',
    enableP2P: true,
    allowLocalLoopback: false,
    strictTransport: true,
    failClosed: true,
    enableDht: false,
    enableStun: false,
    enableRelay: true,
    allowPex: false,
    bindHost: '127.0.0.1',
    advertiseHardwareModel: false,
    quantizeTelemetry: true,
    ephemeralIdentity: true,
    requireHandshakeSignature: true,
    isolatePerRequester: true,
    sandboxPrivacyMode: 'strict'
  })
});

const DEFAULT_PRIVACY_PRESET = 'balanced';

const DEFAULT_GUARDRAILS = Object.freeze({
  maxCpuThreshold: 0.25,
  minFreeMemRatio: 0.10,
  maxMemoryMb: 64,
  maxConcurrentShards: Math.max(1, Math.min(4, (os.cpus() || []).length || 1)),
  maxUploadKbps: 0,
  maxDownloadKbps: 0,
  schedule: Object.freeze({
    enabled: false,
    startHour: 22,
    endHour: 7,
    idleOnly: true
  })
});

/**
 * Resolves the OS-standard per-user application data directory for Open-Side.
 * Respects `options.dataDir` or `OPENSIDE_HOME` for isolated/portable runs.
 * @param {object} [options]
 * @returns {string}
 */
function getAppDataDir(options = {}) {
  if (options && typeof options.dataDir === 'string' && options.dataDir.trim()) {
    return path.resolve(options.dataDir.trim());
  }
  if (process.env.OPENSIDE_HOME && process.env.OPENSIDE_HOME.trim()) {
    return path.resolve(process.env.OPENSIDE_HOME.trim());
  }

  const home = os.homedir();
  if (process.platform === 'win32') {
    const base = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
    return path.join(base, 'open-side');
  }
  if (process.platform === 'darwin') {
    return path.join(home, 'Library', 'Application Support', 'open-side');
  }
  const xdg = process.env.XDG_CONFIG_HOME || path.join(home, '.config');
  return path.join(xdg, 'open-side');
}

/**
 * Computes standard runtime file paths inside the Open-Side AppData directory.
 * @param {object} [options]
 * @returns {{ dataDir: string, logsDir: string, meshesDir: string, configPath: string, pidFile: string, logFile: string, ctlSocketPath: string }}
 */
function resolveStatePaths(options = {}) {
  const dataDir = getAppDataDir(options);
  const logsDir = path.join(dataDir, 'logs');
  const meshesDir = path.join(dataDir, 'meshes');
  const dirHash = crypto.createHash('sha256').update(dataDir).digest('hex').slice(0, 12);
  const ctlSocketPath = process.platform === 'win32'
    ? `\\\\.\\pipe\\openside-daemon-${dirHash}`
    : path.join(dataDir, 'daemon.sock');

  return {
    dataDir,
    logsDir,
    meshesDir,
    configPath: path.join(dataDir, 'config.json'),
    pidFile: path.join(dataDir, 'daemon.pid'),
    logFile: path.join(logsDir, 'daemon.log'),
    ctlSocketPath
  };
}

/**
 * Ensures the state directory exists with restrictive permissions where supported.
 * @param {string} dirPath
 * @returns {string}
 */
function ensureStateDir(dirPath) {
  if (!fs.existsSync(dirPath)) {
    fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  }
  return dirPath;
}

/**
 * Returns a validated Privacy Shield preset configuration object.
 * @param {string} [presetName='balanced']
 * @returns {object}
 */
function getPrivacyPreset(presetName = DEFAULT_PRIVACY_PRESET) {
  const key = String(presetName || DEFAULT_PRIVACY_PRESET).trim().toLowerCase();
  const normalized = key === 'local-only' ? 'local' : key;
  const preset = PRIVACY_PRESETS[normalized];
  if (!preset) {
    throw new RangeError(`Unknown privacy preset "${presetName}". Valid presets: local, balanced, strict`);
  }
  return { ...preset };
}

/**
 * Validates and normalizes resource, bandwidth, and schedule guardrails.
 * @param {object} [input]
 * @returns {object}
 */
function normalizeGuardrails(input = {}) {
  const src = input && typeof input === 'object' ? input : {};
  const clamp = (val, min, max, fallback) => {
    if (typeof val !== 'number' || !Number.isFinite(val)) return fallback;
    return Math.min(max, Math.max(min, val));
  };

  const maxCpuThreshold = clamp(src.maxCpuThreshold, 0.05, 0.95, DEFAULT_GUARDRAILS.maxCpuThreshold);
  const minFreeMemRatio = clamp(src.minFreeMemRatio, 0.05, 0.80, DEFAULT_GUARDRAILS.minFreeMemRatio);
  const maxMemoryMb = Math.round(clamp(src.maxMemoryMb, 16, 4096, DEFAULT_GUARDRAILS.maxMemoryMb));
  const maxConcurrentShards = Math.round(clamp(src.maxConcurrentShards, 1, 64, DEFAULT_GUARDRAILS.maxConcurrentShards));
  const maxUploadKbps = Math.round(clamp(src.maxUploadKbps, 0, 10_000_000, DEFAULT_GUARDRAILS.maxUploadKbps));
  const maxDownloadKbps = Math.round(clamp(src.maxDownloadKbps, 0, 10_000_000, DEFAULT_GUARDRAILS.maxDownloadKbps));

  const rawSched = src.schedule && typeof src.schedule === 'object' ? src.schedule : {};
  const schedule = {
    enabled: Boolean(rawSched.enabled),
    startHour: Math.round(clamp(rawSched.startHour, 0, 23, DEFAULT_GUARDRAILS.schedule.startHour)),
    endHour: Math.round(clamp(rawSched.endHour, 0, 23, DEFAULT_GUARDRAILS.schedule.endHour)),
    idleOnly: rawSched.idleOnly !== undefined ? Boolean(rawSched.idleOnly) : DEFAULT_GUARDRAILS.schedule.idleOnly
  };

  return {
    maxCpuThreshold: Number(maxCpuThreshold.toFixed(2)),
    minFreeMemRatio: Number(minFreeMemRatio.toFixed(2)),
    maxMemoryMb,
    maxConcurrentShards,
    maxUploadKbps,
    maxDownloadKbps,
    schedule
  };
}

/**
 * Checks whether the current local hour falls inside an active schedule window.
 * @param {object} schedule
 * @param {Date} [nowDate]
 * @returns {boolean}
 */
function isWithinSchedule(schedule, nowDate = new Date()) {
  if (!schedule || !schedule.enabled) return true;
  const hour = nowDate.getHours();
  const start = Number(schedule.startHour) || 0;
  const end = Number(schedule.endHour) || 0;
  if (start === end) return true;
  if (start < end) {
    return hour >= start && hour < end;
  }
  // Overnight window (e.g. 22:00 -> 07:00)
  return hour >= start || hour < end;
}

/**
 * Loads persisted Open-Side configuration from disk, returning sanitized defaults if missing.
 * @param {object} [options]
 * @returns {object}
 */
function loadConfig(options = {}) {
  const paths = resolveStatePaths(options);
  let persisted = {};
  if (fs.existsSync(paths.configPath)) {
    try {
      const raw = fs.readFileSync(paths.configPath, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        persisted = parsed;
      }
    } catch {
      persisted = {};
    }
  }

  const presetId = persisted.privacyPreset || options.privacyPreset || DEFAULT_PRIVACY_PRESET;
  const preset = getPrivacyPreset(presetId);
  const guardrails = normalizeGuardrails({ ...persisted.guardrails, ...(options.guardrails || {}) });

  return {
    version: 1,
    privacyPreset: preset.id,
    preset,
    guardrails,
    trustedMeshes: Array.isArray(persisted.trustedMeshes) ? persisted.trustedMeshes.slice(0, 64) : [],
    paths
  };
}

/**
 * Atomically saves Open-Side configuration into the OS AppData config file.
 * @param {object} configData
 * @param {object} [options]
 * @returns {object}
 */
function saveConfig(configData = {}, options = {}) {
  const paths = resolveStatePaths(options);
  ensureStateDir(paths.dataDir);
  const current = loadConfig(options);
  const nextPreset = getPrivacyPreset(configData.privacyPreset || current.privacyPreset);
  const nextGuardrails = normalizeGuardrails({ ...current.guardrails, ...(configData.guardrails || {}) });
  const nextTrusted = Array.isArray(configData.trustedMeshes)
    ? configData.trustedMeshes.slice(0, 64)
    : current.trustedMeshes;

  const payload = {
    version: 1,
    updatedAt: new Date().toISOString(),
    privacyPreset: nextPreset.id,
    guardrails: nextGuardrails,
    trustedMeshes: nextTrusted
  };

  const tmpPath = `${paths.configPath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
  try {
    fs.renameSync(tmpPath, paths.configPath);
  } catch {
    fs.writeFileSync(paths.configPath, JSON.stringify(payload, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
    try { fs.unlinkSync(tmpPath); } catch {}
  }

  return {
    ...payload,
    preset: nextPreset,
    paths
  };
}

module.exports = {
  PRIVACY_PRESETS,
  DEFAULT_PRIVACY_PRESET,
  DEFAULT_GUARDRAILS,
  getAppDataDir,
  resolveStatePaths,
  ensureStateDir,
  getPrivacyPreset,
  normalizeGuardrails,
  isWithinSchedule,
  loadConfig,
  saveConfig
};
