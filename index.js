/**
 * dsh-device-access: session-scoped, user-approved access to host device nodes.
 *
 * The sandbox hides host `/dev` nodes (bwrap mounts a fresh minimal `/dev`), so
 * a model neither sees devices nor receives a denial marker to escalate from.
 * This plugin keeps the standing sandbox provider untouched and instead adds:
 *
 *   - `host_devices`: Host-side listing of allow-listed, approvable devices.
 *   - `request_device_access`: asks the user through the existing approval
 *     channel (visible in the session UI); `allowed-once` grants that device to
 *     the current session in plugin memory only.
 *   - `device_bash`: runs one foreground command under the session's normal
 *     file sandbox, calling the active `ctx.sandbox.confine()` and appending
 *     `--dev-bind` / `--ro-bind` arguments for this session's granted devices.
 *   - `revoke_device_access`: drops one or all session grants.
 *
 * Why not replace the `sandbox` service like dsh-tmp-shared? The web profile
 * already mounts dsh-tmp-shared, which occupies the single `ctx.sandbox` slot.
 * Composing at the tool layer works with any provider and any DSH upgrade that
 * keeps `ctx.sandbox.confine()` returning bwrap argv.
 *
 * Fail-closed rules: unknown/non-bwrap runners, invalid paths, block devices,
 * unapproved devices, missing approval service, or rejected approval never run
 * the command. Grants are in-memory only and die with the session or process.
 *
 * @module @fly206/dsh-device-access
 */

import { spawn } from 'node:child_process'
import { realpathSync, statSync } from 'node:fs'
import path from 'node:path'

import {
  DeviceAccessError,
  insertDeviceMounts,
  listAllowedDevices,
  normalizeConfig,
  resolveAllowedDevice,
} from './lib/policy.js'

export const name = '@fly206/dsh-device-access'
/** The tool registry must exist before `apply` runs. Other services are read at call time. */
export const inject = ['tools']

const MAX_JUSTIFICATION_CHARS = 500
const ACCESS_LABEL = { read: '只读', readwrite: '读写' }

/**
 * @param {unknown} error
 * @returns {string}
 */
function errorMessage(error) {
  return error instanceof Error ? error.message : String(error)
}

/**
 * Terminate the spawned sandbox process group.
 * @param {import('node:child_process').ChildProcess} child
 */
function killTree(child) {
  if (child.pid === undefined) return
  try {
    process.kill(-child.pid, 'SIGKILL')
  } catch {
    try {
      child.kill('SIGKILL')
    } catch {
      // The process already exited.
    }
  }
}

/**
 * Spawn one command and collect bounded stdout/stderr until close, timeout, or abort.
 * @param {readonly string[]} argv
 * @param {{ cwd: string, timeoutMs: number, maxOutputBytes: number, signal?: AbortSignal }} options
 * @returns {Promise<{
 *   stdout: string, stderr: string, code: number | null, signal: NodeJS.Signals | null,
 *   timedOut: boolean, aborted: boolean, stdoutTruncated: boolean, stderrTruncated: boolean,
 * }>}
 */
function runConfined(argv, options) {
  return new Promise((resolve, reject) => {
    if (options.signal?.aborted) {
      reject(new Error('device_bash: command aborted before start'))
      return
    }
    let child
    try {
      child = spawn(argv[0], argv.slice(1), {
        cwd: options.cwd,
        env: { ...process.env },
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: true,
      })
    } catch (error) {
      reject(new Error(`device_bash: failed to spawn sandbox runner: ${errorMessage(error)}`))
      return
    }

    const out = { chunks: [], bytes: 0, truncated: false }
    const err = { chunks: [], bytes: 0, truncated: false }
    const collect = (state, chunk) => {
      if (state.bytes >= options.maxOutputBytes) {
        state.truncated = true
        return
      }
      const remaining = options.maxOutputBytes - state.bytes
      const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk
      state.chunks.push(slice)
      state.bytes += slice.length
      if (slice.length < chunk.length) state.truncated = true
    }
    child.stdout?.on('data', chunk => collect(out, chunk))
    child.stderr?.on('data', chunk => collect(err, chunk))

    let settled = false
    let timedOut = false
    let aborted = false
    let timer
    let abortListener

    const cleanup = () => {
      if (timer !== undefined) clearTimeout(timer)
      if (abortListener !== undefined) options.signal?.removeEventListener('abort', abortListener)
    }
    const settle = (fn, value) => {
      if (settled) return
      settled = true
      cleanup()
      fn(value)
    }

    timer = setTimeout(() => {
      timedOut = true
      killTree(child)
    }, options.timeoutMs)
    timer.unref?.()

    abortListener = () => {
      aborted = true
      killTree(child)
    }
    options.signal?.addEventListener('abort', abortListener, { once: true })

    child.once('error', error => {
      settle(reject, new Error(`device_bash: failed to start sandbox runner: ${errorMessage(error)}`))
    })
    child.once('close', (code, signal) => {
      settle(resolve, {
        stdout: Buffer.concat(out.chunks).toString('utf8'),
        stderr: Buffer.concat(err.chunks).toString('utf8'),
        code,
        signal,
        timedOut,
        aborted,
        stdoutTruncated: out.truncated,
        stderrTruncated: err.truncated,
      })
    })
  })
}

/**
 * @param {import('@deepseek-ai/cordis').Context} ctx
 * @param {Record<string, unknown>} [rawConfig]
 */
export function apply(ctx, rawConfig = {}) {
  const config = normalizeConfig(rawConfig)
  /** @type {Map<string, Map<string, { access: 'read' | 'readwrite' }>>} */
  const grants = new Map()

  const sessionOf = exec => exec?.agent?.session
  const sessionIdOf = exec => {
    const session = sessionOf(exec)
    return session?.id ?? session?.sessionId
  }
  const grantsOf = sessionId => grants.get(sessionId)
  const grantListOf = sessionId => {
    const map = grantsOf(sessionId)
    return map === undefined ? [] : [...map.entries()].map(([device, g]) => ({ device, access: g.access }))
  }
  const fail = (message, code = 'DEVICE_ACCESS_ERROR') => {
    throw new DeviceAccessError(message, code)
  }

  /**
   * Resolve the calling session's current sandbox policy, or fail closed when
   * the service is unavailable.
   * @param {any} exec
   */
  const policyOf = exec => {
    const session = sessionOf(exec)
    if (session === undefined) fail('当前调用没有会话上下文，无法解析沙箱策略', 'DEVICE_NO_SESSION')
    const policyService = ctx.get('sandboxPolicy')
    if (policyService === undefined) fail('sandboxPolicy 服务不可用，无法解析当前会话沙箱策略', 'DEVICE_POLICY_UNAVAILABLE')
    return policyService.resolve({ session })
  }

  /**
   * Ask the user through the existing approval seam. Resolves only on allowed-once.
   * @param {any} exec
   * @param {string} device canonical device path
   * @param {'read' | 'readwrite'} access
   * @param {string} justification model-supplied reason sentence
   */
  const askApproval = async (exec, device, access, justification) => {
    const approval = ctx.get('approval')
    if (approval === undefined) {
      fail('审批服务不可用（approval service missing），设备访问未授予（fail-closed）', 'DEVICE_APPROVAL_UNAVAILABLE')
    }
    if (exec?.agent === undefined) {
      fail('当前调用没有 Agent 身份，无法发起会话内审批（fail-closed）', 'DEVICE_APPROVAL_UNAVAILABLE')
    }
    const accessLabel = ACCESS_LABEL[access]
    const reason = `Allow this session to access host device ${device} (${access === 'readwrite' ? 'read/write' : 'read-only'}) until the session ends: ${justification}`
    const displayReason = {
      en: `Allow this session to access host device ${device} (${access === 'readwrite' ? 'read/write' : 'read-only'}) until the session ends?\n${justification}`,
      zh: `允许本会话访问宿主设备 ${device}（${accessLabel}，直到会话结束）？\n理由：${justification}`,
    }
    let outcome
    try {
      outcome = await approval.request({
        agent: exec.agent,
        toolName: 'request_device_access',
        callId: exec.callId,
        reason,
        displayReason,
        signal: exec.signal,
      })
    } catch (error) {
      fail(`设备访问审批请求失败（未授权）：${errorMessage(error)}`, 'DEVICE_APPROVAL_FAILED')
    }
    if (outcome === 'allowed-once') return
    if (outcome === 'rejected') {
      fail(`用户拒绝了设备访问请求：${device}（${accessLabel}）。未授予任何权限。`, 'DEVICE_APPROVAL_REJECTED')
    }
    if (outcome === 'cancelled') {
      fail(`设备访问审批已取消：${device}。未授予任何权限。`, 'DEVICE_APPROVAL_CANCELLED')
    }
    fail(`没有可用的审批通道（或会话审批策略禁止询问），设备访问未授予：${device}`, 'DEVICE_APPROVAL_UNAVAILABLE')
  }

  const tools = [
    {
      name: 'host_devices',
      description:
        'List host device nodes outside the sandbox that this deployment allows requesting '
        + '(the allowedDevices config, excluding denied/block devices), plus the devices currently granted '
        + 'to this session. The sandbox hides host /dev nodes; use this to discover what exists before '
        + 'calling request_device_access.',
      parameters: {
        type: 'object',
        properties: {},
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      async execute(_args, exec) {
        let listing
        try {
          listing = listAllowedDevices(config)
        } catch (error) {
          throw new Error(`host_devices: ${errorMessage(error)}`)
        }
        const sessionId = sessionIdOf(exec)
        const granted = new Map(grantListOf(sessionId).map(g => [g.device, g.access]))
        const lines = []
        lines.push(
          `Host devices under ${listing.root} allowed by config (${listing.devices.length}${listing.truncated ? `, truncated to ${config.maxListEntries}` : ''}):`,
        )
        if (listing.devices.length === 0) {
          lines.push('  (none)')
        } else {
          for (const device of listing.devices) {
            const grant = granted.get(device.path)
            const caps = device.access === 'readwrite' ? 'read/write permitted' : 'read-only'
            lines.push(`  - ${device.path} [${caps}]${grant === undefined ? '' : ` [granted: ${grant}]`}`)
          }
        }
        const sessionGrants = grantListOf(sessionId)
        lines.push(
          sessionGrants.length === 0
            ? 'Current session device grants: none'
            : `Current session device grants: ${sessionGrants.map(g => `${g.device} (${g.access})`).join(', ')}`,
        )
        lines.push('To use a device, call request_device_access; approved devices run through device_bash.')
        return lines.join('\n')
      },
    },
    {
      name: 'request_device_access',
      description:
        'Ask the user, through the visible in-session approval prompt, to allow this session to access one '
        + 'host character device. On approval the device is granted for the rest of this session (in memory '
        + 'only; restarting or disposing the session drops it) and can be used with device_bash. The device '
        + 'must be found by host_devices and match the deployment allow-list; block devices are always refused.',
      parameters: {
        type: 'object',
        properties: {
          device: {
            type: 'string',
            description: 'Absolute host device path, e.g. /dev/ttyUSB0. Symlinks are resolved to the canonical node.',
          },
          access: {
            type: 'string',
            enum: ['read', 'readwrite'],
            description: 'read mounts the device read-only; readwrite mounts it read/write. Choose the least needed.',
          },
          justification: {
            type: 'string',
            description: 'One sentence shown to the user explaining why this session needs the device; use the language of the current user request (at most 500 characters).',
          },
        },
        required: ['device', 'access', 'justification'],
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      async execute(args, exec) {
        const sessionId = sessionIdOf(exec)
        if (sessionId === undefined) fail('当前调用没有会话上下文，无法授权设备', 'DEVICE_NO_SESSION')
        const { device: rawDevice, access, justification } = args ?? {}
        if (typeof justification !== 'string' || justification.trim().length === 0) {
          fail('justification 必须是一句非空的说明', 'DEVICE_INVALID_ARGUMENT')
        }
        if (justification.length > MAX_JUSTIFICATION_CHARS) {
          fail(`justification 过长（${justification.length} > ${MAX_JUSTIFICATION_CHARS} 字符）`, 'DEVICE_INVALID_ARGUMENT')
        }
        const policy = policyOf(exec)
        if (policy.mode === 'danger-full-access') {
          fail('当前会话处于 danger-full-access，宿主设备已经直接可见，无需申请或使用 device_bash；请直接使用 bash。', 'DEVICE_NOT_NEEDED')
        }
        if (access === 'readwrite' && policy.mode === 'read-only') {
          fail('当前会话处于 read-only 模式，只能申请只读设备访问；如需读写请先把会话权限切到 workspace-write，或改用 access=read。', 'DEVICE_SESSION_READ_ONLY')
        }
        const resolved = resolveAllowedDevice(rawDevice, config, access)

        const current = grantsOf(sessionId)
        const existing = current?.get(resolved.path)
        if (existing !== undefined) {
          if (existing.access === resolved.access || existing.access === 'readwrite') {
            return `本会话已获授权访问设备 ${resolved.path}（${ACCESS_LABEL[existing.access]}）；可直接使用 device_bash。`
          }
          // Existing read grant upgraded to readwrite: fall through to approval.
        } else if ((current?.size ?? 0) >= config.maxDevicesPerSession) {
          fail(`本会话设备授权已达上限 ${config.maxDevicesPerSession}；先用 revoke_device_access 释放旧设备。`, 'DEVICE_LIMIT_REACHED')
        }

        await askApproval(exec, resolved.path, resolved.access, justification.trim())
        let next = current
        if (next === undefined) {
          next = new Map()
          grants.set(sessionId, next)
        }
        next.set(resolved.path, { access: resolved.access })
        const scope = resolved.access === 'readwrite' ? '读写（--dev-bind）' : '只读（--ro-bind）'
        return `用户已批准：本会话可使用设备 ${resolved.path}，访问级别 ${ACCESS_LABEL[resolved.access]}${scope}。请通过 device_bash 执行需要该设备的命令；该授权仅本会话有效。`
      },
    },
    {
      name: 'device_bash',
      description:
        'Run one foreground bash command inside the session\'s normal file sandbox with this session\'s '
        + 'user-approved host devices mounted. Requires at least one device granted via request_device_access; '
        + 'mounts each granted device read-only or read/write exactly as approved. The session file policy '
        + 'still applies to ordinary files; the command runs via bash -c and output is capped.',
      parameters: {
        type: 'object',
        properties: {
          command: {
            type: 'string',
            description: 'Bash command text (run as bash -c) that needs the session\'s approved host devices.',
          },
          workdir: {
            type: 'string',
            description: 'Optional working directory; relative paths resolve against the session workspace root.',
          },
        },
        required: ['command'],
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      async execute(args, exec) {
        const sessionId = sessionIdOf(exec)
        if (sessionId === undefined) fail('当前调用没有会话上下文，无法执行 device_bash', 'DEVICE_NO_SESSION')
        const { command, workdir } = args ?? {}
        if (typeof command !== 'string' || command.length === 0) {
          fail('command 必须是非空字符串', 'DEVICE_INVALID_ARGUMENT')
        }
        const grantList = grantListOf(sessionId)
        if (grantList.length === 0) {
          fail('本会话尚未授权任何设备。请先调用 host_devices 查看并以 request_device_access 获得用户批准。', 'DEVICE_NO_GRANTS')
        }
        const policy = policyOf(exec)
        if (policy.mode === 'danger-full-access') {
          fail('当前会话处于 danger-full-access，设备已直接可见；请直接用 bash，而不是 device_bash。', 'DEVICE_NOT_NEEDED')
        }
        const mounts = []
        for (const grant of grantList) {
          try {
            const validated = resolveAllowedDevice(grant.device, config, grant.access)
            if (policy.mode === 'read-only' && validated.access === 'readwrite') {
              fail(`当前会话为 read-only，但已授权设备 ${grant.device} 是读写；拒绝执行。请切换会话模式或 revoke 后重新只读授权。`, 'DEVICE_SESSION_READ_ONLY')
            }
            mounts.push({ device: validated.path, access: validated.access })
          } catch (error) {
            fail(`设备授权复核失败，未执行命令：${errorMessage(error)}`, error instanceof DeviceAccessError ? error.code : 'DEVICE_REVALIDATION_FAILED')
          }
        }

        let cwd = policy.workspaceRoot
        if (typeof workdir === 'string' && workdir.length > 0) {
          if (workdir.includes('\0')) fail('workdir 含 NUL 字节', 'DEVICE_INVALID_ARGUMENT')
          cwd = path.isAbsolute(workdir) ? workdir : path.resolve(policy.workspaceRoot, workdir)
        }
        try {
          if (!statSync(cwd).isDirectory()) fail(`workdir 不是目录：${cwd}`, 'DEVICE_INVALID_WORKDIR')
        } catch (error) {
          if (error instanceof DeviceAccessError) throw error
          fail(`workdir 不可用：${cwd}（${errorMessage(error)}）`, 'DEVICE_INVALID_WORKDIR')
        }

        const sandbox = ctx.get('sandbox')
        if (sandbox === undefined) fail('sandbox 服务不可用，无法在沙箱中执行设备命令（fail-closed）', 'DEVICE_SANDBOX_UNAVAILABLE')
        let argv
        try {
          const confined = await sandbox.confine(['bash', '-c', command], policy, exec.signal)
          argv = insertDeviceMounts(confined.argv, mounts)
        } catch (error) {
          fail(`无法为本次命令注入设备挂载（未执行）：${errorMessage(error)}`, 'DEVICE_MOUNT_FAILED')
        }

        const result = await runConfined(argv, {
          cwd,
          timeoutMs: config.commandTimeoutMs,
          maxOutputBytes: config.maxOutputBytes,
          signal: exec.signal,
        })

        const parts = []
        parts.push(`[device_bash mounted: ${mounts.map(m => `${m.device} (${m.access})`).join(', ')}]`)
        if (result.stdout.length > 0) parts.push(result.stdout)
        if (result.stderr.length > 0) parts.push(`[stderr]\n${result.stderr}`)
        if (result.stdout.length === 0 && result.stderr.length === 0) parts.push('(no output)')
        if (result.stdoutTruncated) parts.push(`[stdout truncated at ${config.maxOutputBytes} bytes]`)
        if (result.stderrTruncated) parts.push(`[stderr truncated at ${config.maxOutputBytes} bytes]`)
        if (result.timedOut) parts.push(`[timed out after ${config.commandTimeoutMs}ms]`)
        if (result.aborted) parts.push('[aborted]')
        if (result.signal !== null) parts.push(`[killed by signal: ${result.signal}]`)
        if (result.code !== null && result.code !== 0) parts.push(`[exit code: ${result.code}]`)
        return parts.join('\n')
      },
    },
    {
      name: 'revoke_device_access',
      description:
        'Drop one device grant, or all device grants, from the current session. Does not require approval; '
        + 'reduces this session\'s device access immediately for subsequent device_bash calls.',
      parameters: {
        type: 'object',
        properties: {
          device: {
            type: 'string',
            description: 'Optional device path to revoke (symlinks resolve to the canonical node). Omit to revoke all grants for this session.',
          },
        },
      },
      output: {
        schema: { type: 'string' },
        render: (_args, value) => [{ type: 'text', text: String(value) }],
      },
      async execute(args, exec) {
        const sessionId = sessionIdOf(exec)
        if (sessionId === undefined) fail('当前调用没有会话上下文，无法撤销设备授权', 'DEVICE_NO_SESSION')
        const current = grantsOf(sessionId)
        if (current === undefined || current.size === 0) return '本会话当前没有设备授权。'
        const rawDevice = args?.device
        if (typeof rawDevice === 'string' && rawDevice.length > 0) {
          let key = rawDevice
          try {
            key = realpathSync(rawDevice)
          } catch {
            // Keep the supplied path so unknown entries can still be reported/cleaned.
          }
          if (current.delete(key)) return `已撤销设备授权：${key}`
          if (current.delete(rawDevice)) return `已撤销设备授权：${rawDevice}`
          return `本会话没有设备 ${rawDevice} 的授权；当前授权：${grantListOf(sessionId).map(g => g.device).join(', ') || '无'}`
        }
        const removed = [...current.keys()]
        grants.delete(sessionId)
        return `已撤销本会话全部设备授权：${removed.join(', ')}`
      },
    },
  ]

  for (const tool of tools) {
    ctx.effect(() => ctx.tools.register(tool))
  }

  ctx.on('session/disposed', session => {
    const id = session?.id ?? session?.sessionId
    if (id !== undefined) grants.delete(id)
  })
}
