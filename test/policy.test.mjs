import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, symlinkSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import path from 'node:path'

import {
  DEFAULT_CONFIG,
  DeviceAccessError,
  globToRegExp,
  insertDeviceMounts,
  isWithinRoot,
  listAllowedDevices,
  matchesAny,
  normalizeConfig,
  resolveAllowedDevice,
} from '../lib/policy.js'

const dshRequire = createRequire(`${process.env.DSH_INSTALL_DIR ?? '/usr/lib/node_modules/@deepseek-ai/dsh'}/package.json`)
const { bwrapProfileArgs } = await import('@deepseek-ai/dsh-util-bwrap').catch(async () => {
  const resolved = dshRequire.resolve('@deepseek-ai/dsh-util-bwrap')
  return import(resolved)
})

test('glob matching: *, **, ?, and character classes', () => {
  assert.equal(globToRegExp('/dev/ttyUSB*').test('/dev/ttyUSB0'), true)
  assert.equal(globToRegExp('/dev/ttyUSB*').test('/dev/ttyUSB/sub'), false)
  assert.equal(globToRegExp('/dev/bus/usb/**').test('/dev/bus/usb/001/002'), true)
  assert.equal(matchesAny('/dev/tty1', ['/dev/tty[1-9]*']), true)
  assert.equal(matchesAny('/dev/ttyUSB0', ['/dev/tty[1-9]*']), false)
  assert.equal(matchesAny('/dev/tty12', ['/dev/tty?']), false)
})

test('normalizeConfig merges defaults, copies arrays, and validates types', () => {
  const defaults = normalizeConfig({})
  assert.equal(defaults.deviceRoot, '/dev')
  assert.equal(defaults.maxDevicesPerSession, DEFAULT_CONFIG.maxDevicesPerSession)
  assert.ok(defaults.allowedDevices.includes('/dev/ttyUSB*'))

  const custom = normalizeConfig({
    allowedDevices: ['/dev/null'],
    deniedDevices: [],
    allowWriteAccess: false,
    maxDevicesPerSession: 2,
    listDepth: 2,
  })
  assert.deepEqual(custom.allowedDevices, ['/dev/null'])
  assert.equal(custom.allowWriteAccess, false)
  assert.equal(custom.maxDevicesPerSession, 2)

  assert.throws(() => normalizeConfig({ allowedDevices: 'dev/null' }), /allowedDevices/)
  assert.throws(() => normalizeConfig({ allowedDevices: ['dev/null'] }), /absolute/)
  assert.throws(() => normalizeConfig({ maxDevicesPerSession: 0 }), /maxDevicesPerSession/)
  assert.throws(() => normalizeConfig({ deviceRoot: 'dev' }), /deviceRoot/)
  assert.throws(() => normalizeConfig({ allowWriteAccess: 'yes' }), /allowWriteAccess/)
})

test('isWithinRoot rejects root itself, parents, and siblings', () => {
  assert.equal(isWithinRoot('/dev/ttyUSB0', '/dev'), true)
  assert.equal(isWithinRoot('/dev/bus/usb/001/002', '/dev'), true)
  assert.equal(isWithinRoot('/dev', '/dev'), false)
  assert.equal(isWithinRoot('/device/x', '/dev'), false)
  assert.equal(isWithinRoot('/dev/../etc/passwd', '/dev'), false)
})

test('resolveAllowedDevice accepts allow-listed char devices and resolves symlinks', () => {
  const config = normalizeConfig({ allowedDevices: ['/dev/null', '/dev/zero'], deniedDevices: [] })
  const result = resolveAllowedDevice('/dev/null', config, 'readwrite')
  assert.equal(result.path, '/dev/null')
  assert.equal(result.access, 'readwrite')
  assert.equal(result.readable, true)
  assert.equal(result.writable, true)

  const dir = mkdtempSync(path.join(tmpdir(), 'dsh-device-test-'))
  try {
    const alias = path.join(dir, 'null-alias')
    symlinkSync('/dev/null', alias)
    const viaLink = resolveAllowedDevice(alias, config, 'read')
    assert.equal(viaLink.path, '/dev/null')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('resolveAllowedDevice refuses disallowed paths, directories, outside root, and write when disabled', () => {
  const config = normalizeConfig({ allowedDevices: ['/dev/null'], deniedDevices: [] })
  assert.throws(() => resolveAllowedDevice('/dev/zero', config, 'read'), error => {
    assert.ok(error instanceof DeviceAccessError)
    assert.equal(error.code, 'DEVICE_NOT_ALLOWED')
    return true
  })
  assert.throws(() => resolveAllowedDevice('/dev', config, 'read'), /outside deviceRoot|not in allowedDevices/)
  assert.throws(() => resolveAllowedDevice('dev/null', config, 'read'), /absolute/)
  assert.throws(() => resolveAllowedDevice('/dev/null', config, 'write'), /access must be/)
  assert.throws(() => resolveAllowedDevice('/dev/null', normalizeConfig({ allowedDevices: ['/dev/null'], allowWriteAccess: false }), 'readwrite'), error => error.code === 'DEVICE_WRITE_DISABLED')
})

test('listAllowedDevices lists only allow-listed, non-denied char devices', () => {
  const config = normalizeConfig({
    allowedDevices: ['/dev/null', '/dev/zero', '/dev/tty*'],
    deniedDevices: ['/dev/tty'],
    maxListEntries: 10,
  })
  const listing = listAllowedDevices(config)
  const paths = listing.devices.map(d => d.path)
  assert.ok(paths.includes('/dev/null'))
  assert.ok(paths.includes('/dev/zero'))
  assert.ok(!paths.includes('/dev/tty'))
  assert.ok(paths.every(p => p.startsWith('/dev/')))
})

test('insertDeviceMounts appends mounts before the separator in bwrap argv', () => {
  const policy = { mode: 'workspace-write', workspaceRoot: process.cwd() }
  const base = ['bwrap', ...bwrapProfileArgs(policy), '--', 'bash', '-c', 'true']
  const mounts = [
    { device: '/dev/ttyUSB0', access: 'readwrite' },
    { device: '/dev/zero', access: 'read' },
    { device: '/dev/ttyUSB0', access: 'read' },
  ]
  const result = insertDeviceMounts(base, mounts)
  const sep = result.indexOf('--')
  const extra = result.slice(sep - 6, sep)
  assert.deepEqual(extra, ['--dev-bind', '/dev/ttyUSB0', '/dev/ttyUSB0', '--ro-bind', '/dev/zero', '/dev/zero'])
  assert.deepEqual(result.slice(sep), base.slice(base.indexOf('--')))
  assert.equal(result.filter(arg => arg === '/dev/ttyUSB0').length, 2)
})

test('insertDeviceMounts refuses non-bwrap argv and profiles without --dev /dev', () => {
  assert.throws(() => insertDeviceMounts(['landlock-run', '--', 'bash', '-c', 'true'], [{ device: '/dev/null', access: 'read' }]), /not bwrap/)
  assert.throws(() => insertDeviceMounts(['bwrap', '--ro-bind', '/', '/', '--', 'bash', '-c', 'true'], [{ device: '/dev/null', access: 'read' }]), /--dev \/dev/)
  assert.deepEqual(insertDeviceMounts(['bwrap', '--dev', '/dev', '--', 'true'], []), ['bwrap', '--dev', '/dev', '--', 'true'])
})

test('real bwrap probe: --ro-bind of a char device preserves device type and destination creation', t => {
  const probe = spawnSync('bwrap', [
    '--ro-bind', '/', '/', '--dev', '/dev', '--unshare-pid', '--proc', '/proc', '--die-with-parent',
    '--ro-bind', '/dev/null', '/dev/dsh-device-probe',
    '--', 'bash', '-c', 'test -c /dev/dsh-device-probe && stat -c "%F" /dev/dsh-device-probe',
  ], { encoding: 'utf8' })
  if (probe.error) {
    t.skip(`bwrap unavailable: ${probe.error.message}`)
    return
  }
  assert.equal(probe.status, 0, probe.stderr)
  assert.match(probe.stdout, /character special file/)
})
