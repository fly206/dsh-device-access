/**
 * Pure policy helpers for `@fly206/dsh-device-access`.
 *
 * No DSH imports here: this file is unit-testable with plain Node and the
 * plugin stays loadable from any out-of-tree directory.
 *
 * @module @fly206/dsh-device-access/lib/policy
 */

import {
  accessSync,
  constants as fsConstants,
  lstatSync,
  readdirSync,
  realpathSync,
  statSync,
} from 'node:fs'
import path from 'node:path'

/** Character devices that are never approvable, whatever the config says. */
export const HARD_DENIED_DEVICES = Object.freeze([
  '/dev/mem',
  '/dev/kmem',
  '/dev/oldmem',
  '/dev/port',
])

/** Shipped defaults. User config is merged over these. */
export const DEFAULT_CONFIG = Object.freeze({
  deviceRoot: '/dev',
  allowedDevices: Object.freeze([
    '/dev/ttyUSB*',
    '/dev/ttyACM*',
    '/dev/ttyS*',
    '/dev/ttyAMA*',
    '/dev/ttyTHS*',
    '/dev/ttyRPMSG*',
    '/dev/rfcomm*',
    '/dev/bus/usb/**',
    '/dev/dri/*',
    '/dev/snd/*',
    '/dev/input/*',
    '/dev/hidraw*',
    '/dev/video*',
    '/dev/v4l/*',
    '/dev/i2c-*',
    '/dev/spidev*',
    '/dev/gpiochip*',
  ]),
  deniedDevices: Object.freeze([
    '/dev/console',
    '/dev/kmsg',
    '/dev/tty0*',
    '/dev/tty[1-9]*',
    '/dev/ptmx',
    '/dev/pts/**',
  ]),
  allowWriteAccess: true,
  maxDevicesPerSession: 8,
  commandTimeoutMs: 60_000,
  maxOutputBytes: 131_072,
  listDepth: 4,
  maxListEntries: 200,
})

/** Error thrown for a device path/config that is refused before approval. */
export class DeviceAccessError extends Error {
  /**
   * @param {string} message user/model-facing reason
   * @param {string} code stable machine-readable code
   */
  constructor(message, code) {
    super(message)
    this.name = 'DeviceAccessError'
    this.code = code
  }
}

/**
 * Convert one glob pattern to a RegExp anchored at both ends.
 * Supports `*` (not `/`), `**` (any), `?` (one non-`/`), and `[...]` classes.
 * @param {string} glob
 * @returns {RegExp}
 */
export function globToRegExp(glob) {
  let source = '^'
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i]
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        source += '.*'
        i++
      } else {
        source += '[^/]*'
      }
    } else if (ch === '?') {
      source += '[^/]'
    } else if (ch === '[') {
      const close = glob.indexOf(']', i + 1)
      if (close === -1) {
        source += '\\['
      } else {
        let body = glob.slice(i + 1, close)
        if (body.startsWith('!')) body = '^' + body.slice(1)
        source += '[' + body.replace(/\\/g, '\\\\') + ']'
        i = close
      }
    } else if ('\\.^$+{}()|'.includes(ch)) {
      source += '\\' + ch
    } else {
      source += ch
    }
  }
  source += '$'
  return new RegExp(source)
}

const matcherCache = new Map()

/**
 * @param {string} value
 * @param {readonly string[]} patterns
 * @returns {boolean}
 */
export function matchesAny(value, patterns) {
  for (const pattern of patterns) {
    let matcher = matcherCache.get(pattern)
    if (matcher === undefined) {
      matcher = globToRegExp(pattern)
      matcherCache.set(pattern, matcher)
    }
    if (matcher.test(value)) return true
  }
  return false
}

/**
 * Strictly inside `root` (the root itself does not count).
 * @param {string} candidate
 * @param {string} root
 * @returns {boolean}
 */
export function isWithinRoot(candidate, root) {
  const relative = path.relative(root, candidate)
  return relative !== ''
    && relative !== '..'
    && !relative.startsWith('..' + path.sep)
    && !path.isAbsolute(relative)
}

/**
 * @param {unknown} value
 * @param {string} field
 * @returns {string[]}
 */
function stringArray(value, field) {
  if (!Array.isArray(value) || value.some(item => typeof item !== 'string' || item.length === 0)) {
    throw new Error(`dsh-device-access: config.${field} must be an array of non-empty strings`)
  }
  for (const pattern of value) {
    if (!pattern.startsWith('/')) {
      throw new Error(`dsh-device-access: config.${field} entries must be absolute paths/globs (got ${JSON.stringify(pattern)})`)
    }
  }
  return [...value]
}

/**
 * @param {unknown} value
 * @param {string} field
 * @param {number} min
 * @param {number} max
 * @returns {number}
 */
function integerInRange(value, field, min, max) {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`dsh-device-access: config.${field} must be an integer in [${min}, ${max}]`)
  }
  return value
}

/**
 * Validate and merge user config over the shipped defaults.
 * @param {unknown} raw
 * @returns {{
 *   deviceRoot: string,
 *   allowedDevices: string[],
 *   deniedDevices: string[],
 *   allowWriteAccess: boolean,
 *   maxDevicesPerSession: number,
 *   commandTimeoutMs: number,
 *   maxOutputBytes: number,
 *   listDepth: number,
 *   maxListEntries: number,
 * }}
 */
export function normalizeConfig(raw) {
  const input = raw !== null && typeof raw === 'object' && !Array.isArray(raw) ? raw : {}
  const deviceRootRaw = input.deviceRoot ?? DEFAULT_CONFIG.deviceRoot
  if (typeof deviceRootRaw !== 'string' || !path.isAbsolute(deviceRootRaw) || deviceRootRaw.includes('\0')) {
    throw new Error('dsh-device-access: config.deviceRoot must be an absolute path without NUL bytes')
  }
  const deviceRoot = path.normalize(deviceRootRaw).replace(/\/+$/u, '') || '/'
  const allowWriteAccess = input.allowWriteAccess ?? DEFAULT_CONFIG.allowWriteAccess
  if (typeof allowWriteAccess !== 'boolean') {
    throw new Error('dsh-device-access: config.allowWriteAccess must be a boolean')
  }
  return {
    deviceRoot,
    allowedDevices: stringArray(input.allowedDevices ?? DEFAULT_CONFIG.allowedDevices, 'allowedDevices'),
    deniedDevices: stringArray(input.deniedDevices ?? DEFAULT_CONFIG.deniedDevices, 'deniedDevices'),
    allowWriteAccess,
    maxDevicesPerSession: integerInRange(input.maxDevicesPerSession ?? DEFAULT_CONFIG.maxDevicesPerSession, 'maxDevicesPerSession', 1, 1000),
    commandTimeoutMs: integerInRange(input.commandTimeoutMs ?? DEFAULT_CONFIG.commandTimeoutMs, 'commandTimeoutMs', 100, 600_000),
    maxOutputBytes: integerInRange(input.maxOutputBytes ?? DEFAULT_CONFIG.maxOutputBytes, 'maxOutputBytes', 1024, 16 * 1024 * 1024),
    listDepth: integerInRange(input.listDepth ?? DEFAULT_CONFIG.listDepth, 'listDepth', 1, 8),
    maxListEntries: integerInRange(input.maxListEntries ?? DEFAULT_CONFIG.maxListEntries, 'maxListEntries', 1, 5000),
  }
}

/**
 * @param {string} resolved
 * @param {number} flags
 * @returns {boolean}
 */
function canAccess(resolved, flags) {
  try {
    accessSync(resolved, flags)
    return true
  } catch {
    return false
  }
}

/**
 * Validate one requested host device and resolve symlinks to its canonical node.
 * Throws {@link DeviceAccessError} when not approvable.
 * @param {unknown} rawDevice model-supplied path
 * @param {ReturnType<typeof normalizeConfig>} config
 * @param {'read' | 'readwrite'} access
 * @returns {{ path: string, access: 'read' | 'readwrite', readable: boolean, writable: boolean }}
 */
export function resolveAllowedDevice(rawDevice, config, access) {
  if (typeof rawDevice !== 'string' || rawDevice.length === 0 || rawDevice.length > 1024) {
    throw new DeviceAccessError('device must be a non-empty path string (at most 1024 characters)', 'DEVICE_INVALID_ARGUMENT')
  }
  if (rawDevice.includes('\0')) {
    throw new DeviceAccessError('device path contains a NUL byte', 'DEVICE_INVALID_ARGUMENT')
  }
  if (!path.isAbsolute(rawDevice)) {
    throw new DeviceAccessError(`device must be an absolute path: ${rawDevice}`, 'DEVICE_INVALID_ARGUMENT')
  }
  if (access !== 'read' && access !== 'readwrite') {
    throw new DeviceAccessError('access must be "read" or "readwrite"', 'DEVICE_INVALID_ARGUMENT')
  }
  if (access === 'readwrite' && !config.allowWriteAccess) {
    throw new DeviceAccessError('read-write device access is disabled by config.allowWriteAccess=false', 'DEVICE_WRITE_DISABLED')
  }

  let root
  try {
    root = realpathSync(config.deviceRoot)
  } catch (error) {
    throw new DeviceAccessError(`deviceRoot is unavailable: ${config.deviceRoot} (${error?.message ?? error})`, 'DEVICE_ROOT_UNAVAILABLE')
  }
  let resolved
  try {
    resolved = realpathSync(rawDevice)
  } catch {
    throw new DeviceAccessError(`device does not exist or cannot be resolved: ${rawDevice}`, 'DEVICE_NOT_FOUND')
  }
  if (!isWithinRoot(resolved, root)) {
    throw new DeviceAccessError(`device resolves outside deviceRoot (${root}): ${rawDevice} -> ${resolved}`, 'DEVICE_OUTSIDE_ROOT')
  }
  if (matchesAny(resolved, HARD_DENIED_DEVICES) || matchesAny(resolved, config.deniedDevices)) {
    throw new DeviceAccessError(`device is denied by policy: ${resolved}`, 'DEVICE_DENIED')
  }
  let stat
  try {
    stat = statSync(resolved)
  } catch (error) {
    throw new DeviceAccessError(`cannot stat device ${resolved}: ${error?.message ?? error}`, 'DEVICE_NOT_FOUND')
  }
  if (stat.isBlockDevice()) {
    throw new DeviceAccessError(`block devices are never allowed: ${resolved}`, 'DEVICE_BLOCKED_TYPE')
  }
  if (!stat.isCharacterDevice()) {
    throw new DeviceAccessError(`only character device nodes are allowed (not directories/sockets/fifos): ${resolved}`, 'DEVICE_UNSUPPORTED_TYPE')
  }
  if (!matchesAny(resolved, config.allowedDevices)) {
    throw new DeviceAccessError(`device is not in allowedDevices: ${resolved}`, 'DEVICE_NOT_ALLOWED')
  }

  const readable = canAccess(resolved, fsConstants.R_OK)
  const writable = canAccess(resolved, fsConstants.W_OK)
  if (!readable) {
    throw new DeviceAccessError(`current user cannot read device ${resolved}`, 'DEVICE_PERMISSION')
  }
  if (access === 'readwrite' && !writable) {
    throw new DeviceAccessError(`current user cannot write device ${resolved}`, 'DEVICE_PERMISSION')
  }
  return { path: resolved, access, readable, writable }
}

/**
 * List host device nodes matching the current policy, without approving anything.
 * @param {ReturnType<typeof normalizeConfig>} config
 * @returns {{ root: string, devices: Array<{ path: string, access: 'read' | 'readwrite' }>, truncated: boolean }}
 */
export function listAllowedDevices(config) {
  let root
  try {
    root = realpathSync(config.deviceRoot)
  } catch (error) {
    throw new DeviceAccessError(`deviceRoot is unavailable: ${config.deviceRoot} (${error?.message ?? error})`, 'DEVICE_ROOT_UNAVAILABLE')
  }
  const found = new Map()
  const maxDepth = config.listDepth

  /**
   * @param {string} dir canonical directory
   * @param {number} depth segments below root
   */
  const walk = (dir, depth) => {
    let entries
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch {
      return
    }
    for (const entry of entries) {
      const childDepth = depth + 1
      if (childDepth > maxDepth) continue
      const full = path.join(dir, entry.name)
      let entryStat
      try {
        entryStat = lstatSync(full)
      } catch {
        continue
      }
      if (entryStat.isSymbolicLink()) continue
      if (entryStat.isDirectory()) {
        walk(full, childDepth)
        continue
      }
      if (!entryStat.isCharacterDevice() && !entryStat.isBlockDevice()) continue
      if (found.has(full)) continue
      if (matchesAny(full, HARD_DENIED_DEVICES) || matchesAny(full, config.deniedDevices)) continue
      if (!matchesAny(full, config.allowedDevices)) continue
      if (!entryStat.isCharacterDevice()) continue
      const writable = canAccess(full, fsConstants.R_OK | fsConstants.W_OK)
      const readable = canAccess(full, fsConstants.R_OK)
      if (!readable) continue
      const access = config.allowWriteAccess && writable ? 'readwrite' : 'read'
      found.set(full, { path: full, access })
    }
  }

  walk(root, 0)
  const sorted = [...found.values()].sort((a, b) => a.path.localeCompare(b.path))
  const truncated = sorted.length > config.maxListEntries
  return {
    root,
    devices: truncated ? sorted.slice(0, config.maxListEntries) : sorted,
    truncated,
  }
}

/**
 * Insert per-device mount arguments into an already-confined bwrap argv.
 * The mounts are appended after all existing profile mounts (right before the
 * `--` separator) so they bind on top of the fresh `/dev` mount.
 * @param {readonly string[]} argv confined argv returned by ctx.sandbox.confine
 * @param {ReadonlyArray<{ device: string, access: 'read' | 'readwrite' }>} mounts
 * @returns {string[]}
 */
export function insertDeviceMounts(argv, mounts) {
  if (!Array.isArray(argv) || argv.length === 0 || argv.some(item => typeof item !== 'string')) {
    throw new Error('dsh-device-access: invalid confined argv')
  }
  const separator = argv.indexOf('--')
  if (separator < 1) {
    throw new Error('dsh-device-access: confined argv has no "--" command separator')
  }
  if (path.basename(argv[0]) !== 'bwrap') {
    throw new Error(`dsh-device-access: the active sandbox runner is "${path.basename(argv[0])}", not bwrap; cannot add device mounts (fail-closed)`)
  }
  const devIndex = argv.indexOf('--dev')
  if (devIndex === -1 || argv[devIndex + 1] !== '/dev') {
    throw new Error('dsh-device-access: bwrap profile has no "--dev /dev" mount; refusing to guess where devices belong')
  }
  const extra = []
  const seen = new Set()
  for (const mount of mounts) {
    if (mount === null || typeof mount !== 'object'
      || typeof mount.device !== 'string' || mount.device.length === 0
      || (mount.access !== 'read' && mount.access !== 'readwrite')) {
      throw new Error('dsh-device-access: invalid device mount descriptor')
    }
    if (seen.has(mount.device)) continue
    seen.add(mount.device)
    extra.push(mount.access === 'readwrite' ? '--dev-bind' : '--ro-bind', mount.device, mount.device)
  }
  if (extra.length === 0) return [...argv]
  return [...argv.slice(0, separator), ...extra, ...argv.slice(separator)]
}
