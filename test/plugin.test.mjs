import test from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'

import { apply } from '../index.js'

const dshRequire = createRequire(`${process.env.DSH_INSTALL_DIR ?? '/usr/lib/node_modules/@deepseek-ai/dsh'}/package.json`)
const resolvedBwrap = dshRequire.resolve('@deepseek-ai/dsh-util-bwrap')
const { bwrapProfileArgs } = await import(resolvedBwrap)

function makeHarness({ approvalOutcome = 'allowed-once', policyMode = 'workspace-write', config = {}, withApproval = true } = {}) {
  const tools = new Map()
  const approvalRequests = []
  const confineCalls = []
  const handlers = new Map()
  const state = { approvalOutcome, policyMode }
  const services = {
    approval: withApproval ? {
      request: async (request) => {
        approvalRequests.push(request)
        return typeof state.approvalOutcome === 'function' ? state.approvalOutcome(request) : state.approvalOutcome
      },
    } : undefined,
    sandboxPolicy: {
      resolve: () => ({ mode: state.policyMode, workspaceRoot: process.cwd() }),
    },
    sandbox: {
      confine: async (argv, policy) => {
        confineCalls.push({ argv, policy })
        return {
          argv: ['bwrap', ...bwrapProfileArgs(policy), '--', ...argv],
          enforcement: 'full',
          denialSignatures: ['read-only file system'],
          runnerFailureRules: [{ fatalSignatures: ['bwrap: '] }],
        }
      },
    },
  }
  const ctx = {
    tools: {
      register(tool) {
        tools.set(tool.name, tool)
        return () => tools.delete(tool.name)
      },
    },
    effect(fn) {
      const disposer = fn()
      return disposer
    },
    on(event, fn) {
      const list = handlers.get(event) ?? []
      list.push(fn)
      handlers.set(event, list)
      return () => {}
    },
    get(name) {
      return services[name]
    },
    logger: { info() {}, warn() {}, error() {} },
  }
  apply(ctx, config)
  return {
    tools,
    approvalRequests,
    confineCalls,
    state,
    disposeSession(id) {
      for (const fn of handlers.get('session/disposed') ?? []) fn({ id })
    },
  }
}

function makeExec(sessionId = 'session-1', callId = 'call-1') {
  return {
    name: 'test',
    agent: { session: { id: sessionId } },
    callId,
    signal: new AbortController().signal,
  }
}

test('apply registers the four tools', () => {
  const h = makeHarness()
  assert.deepEqual([...h.tools.keys()].sort(), [
    'device_bash',
    'host_devices',
    'request_device_access',
    'revoke_device_access',
  ])
  for (const tool of h.tools.values()) {
    assert.deepEqual(tool.output.render({}, '示例'), [{ type: 'text', text: '示例' }])
  }
})

test('host_devices lists allow-listed char devices and current grants', async () => {
  const h = makeHarness({ config: { allowedDevices: ['/dev/null', '/dev/zero'], deniedDevices: [] } })
  const exec = makeExec()
  const listing = await h.tools.get('host_devices').execute({}, exec)
  assert.match(listing, /\/dev\/null/)
  assert.match(listing, /\/dev\/zero/)
  assert.match(listing, /Current session device grants: none/)
})

test('approval is requested in-session with a visible localized prompt; rejected approval grants nothing', async () => {
  const h = makeHarness({ approvalOutcome: 'rejected', config: { allowedDevices: ['/dev/null'], deniedDevices: [] } })
  const exec = makeExec('s-reject', 'call-9')
  await assert.rejects(
    h.tools.get('request_device_access').execute(
      { device: '/dev/null', access: 'readwrite', justification: '测试写入空设备' },
      exec,
    ),
    /用户拒绝了设备访问请求/,
  )
  assert.equal(h.approvalRequests.length, 1)
  const request = h.approvalRequests[0]
  assert.equal(request.toolName, 'request_device_access')
  assert.equal(request.callId, 'call-9')
  assert.equal(request.agent, exec.agent)
  assert.match(request.reason, /\/dev\/null/)
  assert.match(request.displayReason.zh, /允许本会话访问宿主设备 \/dev\/null（读写，直到会话结束）/)
  assert.match(request.displayReason.zh, /测试写入空设备/)
  assert.match(request.displayReason.en, /Allow this session to access host device/)

  const listing = await h.tools.get('host_devices').execute({}, exec)
  assert.match(listing, /Current session device grants: none/)
  await assert.rejects(
    h.tools.get('device_bash').execute({ command: 'true' }, exec),
    /尚未授权任何设备/,
  )
})

test('approved device grants are session-scoped and used by device_bash under the real bwrap profile', async () => {
  const h = makeHarness({ config: { allowedDevices: ['/dev/null', '/dev/zero'], deniedDevices: [], maxDevicesPerSession: 1 } })
  const exec = makeExec('s-allow', 'call-1')

  const grantText = await h.tools.get('request_device_access').execute(
    { device: '/dev/null', access: 'readwrite', justification: '需要向 /dev/null 写入测试输出' },
    exec,
  )
  assert.match(grantText, /用户已批准/)
  assert.match(grantText, /\/dev\/null/)
  assert.equal(h.approvalRequests.length, 1)

  // Second device hits the per-session limit without asking the user.
  await assert.rejects(
    h.tools.get('request_device_access').execute(
      { device: '/dev/zero', access: 'read', justification: '读取零设备' },
      exec,
    ),
    /上限 1/,
  )
  assert.equal(h.approvalRequests.length, 1)

  const exec2 = makeExec('s-allow', 'call-2')
  const result = await h.tools.get('device_bash').execute(
    { command: 'echo hello; echo err >&2; test -c /dev/null && echo char-ok; exit 3' },
    exec2,
  )
  assert.match(result, /^\[device_bash mounted: \/dev\/null \(readwrite\)\]/)
  assert.match(result, /hello/)
  assert.match(result, /char-ok/)
  assert.match(result, /\[stderr\]\nerr/)
  assert.match(result, /\[exit code: 3\]/)
  assert.equal(h.confineCalls.length, 1)
  assert.equal(h.confineCalls[0].policy.mode, 'workspace-write')
  assert.deepEqual(h.confineCalls[0].argv, ['bash', '-c', 'echo hello; echo err >&2; test -c /dev/null && echo char-ok; exit 3'])

  // Another session must not inherit the grant.
  const other = makeExec('s-other')
  await assert.rejects(
    h.tools.get('device_bash').execute({ command: 'true' }, other),
    /尚未授权任何设备/,
  )

  // Session disposal drops the grant.
  h.disposeSession('s-allow')
  await assert.rejects(
    h.tools.get('device_bash').execute({ command: 'true' }, makeExec('s-allow')),
    /尚未授权任何设备/,
  )
})

test('read-only grants mount with --ro-bind and revoke works', async () => {
  const h = makeHarness({ config: { allowedDevices: ['/dev/null', '/dev/zero'], deniedDevices: [] } })
  const exec = makeExec('s-ro', 'call-1')
  await h.tools.get('request_device_access').execute(
    { device: '/dev/zero', access: 'read', justification: '只读取零设备' },
    exec,
  )
  const result = await h.tools.get('device_bash').execute({ command: 'echo ok' }, makeExec('s-ro', 'call-2'))
  assert.match(result, /^\[device_bash mounted: \/dev\/zero \(read\)\]/)

  const revoked = await h.tools.get('revoke_device_access').execute({ device: '/dev/zero' }, makeExec('s-ro', 'call-3'))
  assert.match(revoked, /已撤销设备授权：\/dev\/zero/)
  await assert.rejects(
    h.tools.get('device_bash').execute({ command: 'true' }, makeExec('s-ro', 'call-4')),
    /尚未授权任何设备/,
  )
})

test('read-only session refuses readwrite device requests; danger-full-access reports device access is unnecessary', async () => {
  const h = makeHarness({ config: { allowedDevices: ['/dev/null'], deniedDevices: [] } })
  const exec = makeExec('s-mode', 'call-1')
  h.state.policyMode = 'read-only'
  await assert.rejects(
    h.tools.get('request_device_access').execute(
      { device: '/dev/null', access: 'readwrite', justification: '写入' },
      exec,
    ),
    /read-only 模式，只能申请只读设备访问/,
  )
  assert.equal(h.approvalRequests.length, 0)

  h.state.policyMode = 'danger-full-access'
  await assert.rejects(
    h.tools.get('request_device_access').execute(
      { device: '/dev/null', access: 'read', justification: '读取' },
      exec,
    ),
    /danger-full-access/,
  )
})

test('missing approval service fails closed and grants nothing', async () => {
  const h = makeHarness({ withApproval: false, config: { allowedDevices: ['/dev/null'], deniedDevices: [] } })
  await assert.rejects(
    h.tools.get('request_device_access').execute(
      { device: '/dev/null', access: 'read', justification: '测试审批服务缺失' },
      makeExec('s-no-approval', 'call-1'),
    ),
    /审批服务不可用/,
  )
  assert.equal(h.approvalRequests.length, 0)
  const listing = await h.tools.get('host_devices').execute({}, makeExec('s-no-approval', 'call-2'))
  assert.match(listing, /Current session device grants: none/)
})

test('workdir validation and command argument validation', async () => {
  const h = makeHarness({ config: { allowedDevices: ['/dev/null'], deniedDevices: [] } })
  const exec = makeExec('s-args', 'call-1')
  await h.tools.get('request_device_access').execute(
    { device: '/dev/null', access: 'read', justification: '测试' },
    exec,
  )
  await assert.rejects(
    h.tools.get('device_bash').execute({ command: '' }, makeExec('s-args', 'call-2')),
    /command 必须是非空字符串/,
  )
  await assert.rejects(
    h.tools.get('device_bash').execute({ command: 'true', workdir: '/definitely/not/here' }, makeExec('s-args', 'call-3')),
    /workdir 不可用/,
  )
  await assert.rejects(
    h.tools.get('request_device_access').execute(
      { device: '/dev/null', access: 'read', justification: '   ' },
      makeExec('s-args', 'call-4'),
    ),
    /justification 必须是一句非空的说明/,
  )
})
