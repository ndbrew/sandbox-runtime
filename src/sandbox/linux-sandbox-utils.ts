import shellquote from 'shell-quote'
import { logForDebugging } from '../utils/debug.js'
import { randomBytes } from 'node:crypto'
import * as fs from 'fs'
import { spawn, spawnSync } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  generateProxyEnvVars,
  normalizePathForSandbox,
  getMandatoryDenyWithinAllow,
  containsGlobChars,
} from './sandbox-utils.js'
import type {
  FsReadRestrictionConfig,
  FsWriteRestrictionConfig,
} from './sandbox-schemas.js'
import {
  generateSeccompFilter,
  cleanupSeccompFilter,
  getPreGeneratedBpfPath,
  getApplySeccompBinaryPath,
} from './generate-seccomp-filter.js'
import { ripGrep } from '../utils/ripgrep.js'

export interface LinuxNetworkBridgeContext {
  httpSocketPath: string
  socksSocketPath: string
  httpBridgeProcess: ChildProcess
  socksBridgeProcess: ChildProcess
  httpProxyPort: number
  socksProxyPort: number
}

export interface LinuxSandboxParams {
  command: string
  hasNetworkRestrictions: boolean
  hasFilesystemRestrictions: boolean
  httpSocketPath?: string
  socksSocketPath?: string
  httpProxyPort?: number
  socksProxyPort?: number
  readConfig?: FsReadRestrictionConfig
  writeConfig?: FsWriteRestrictionConfig
  enableWeakerNestedSandbox?: boolean
  allowAllUnixSockets?: boolean
  binShell?: string
  ripgrepConfig?: { command: string; args?: string[] }
}

// Track generated seccomp filters for cleanup on process exit
const generatedSeccompFilters: Set<string> = new Set()
let exitHandlerRegistered = false

/**
 * Expand a glob pattern to concrete file/directory paths using ripgrep
 *
 * @param globPattern - Glob pattern (e.g., '/tmp/**/*.txt', '~/src/*.js')
 * @param ripgrepConfig - Ripgrep configuration (command and optional args)
 * @returns Array of absolute paths matching the pattern
 */
async function expandGlobPattern(
  globPattern: string,
  ripgrepConfig: { command: string; args?: string[] } = { command: 'rg' },
): Promise<string[]> {
  try {
    // First normalize the pattern to expand ~ and resolve relative paths
    const normalizedPattern = normalizePathForSandbox(globPattern)

    // Extract the base directory (non-glob prefix) for searching
    // Find the first glob character position
    const globCharMatch = normalizedPattern.match(/[*?[\]]/)
    if (!globCharMatch) {
      // No glob characters - shouldn't happen, but handle gracefully
      return []
    }

    const firstGlobPos = globCharMatch.index!
    const staticPrefix = normalizedPattern.slice(0, firstGlobPos)

    // Determine the base directory to search from
    let baseDir: string
    let relativePattern: string

    if (staticPrefix === '' || staticPrefix === '/') {
      // Pattern starts with glob (e.g., '*.txt' or '/**/*.txt')
      baseDir = '/'
      relativePattern = normalizedPattern.slice(1) // Remove leading /
    } else {
      // Extract directory from static prefix
      // If prefix ends with /, remove it; otherwise get the directory
      const prefixDir = staticPrefix.endsWith('/')
        ? staticPrefix.slice(0, -1)
        : staticPrefix.split('/').slice(0, -1).join('/')

      baseDir = prefixDir || '/'

      // Get the pattern relative to baseDir
      relativePattern = normalizedPattern.slice(baseDir.length)
      if (relativePattern.startsWith('/')) {
        relativePattern = relativePattern.slice(1)
      }
    }

    // Check if base directory exists
    if (!fs.existsSync(baseDir)) {
      logForDebugging(
        `[Sandbox Linux] Base directory does not exist for glob pattern: ${baseDir}`,
      )
      return []
    }

    logForDebugging(
      `[Sandbox Linux] Expanding glob pattern: ${globPattern} (normalized: ${normalizedPattern}, base: ${baseDir}, pattern: ${relativePattern})`,
    )

    // Use ripgrep to find files matching the glob pattern
    // --files: List files (don't search content)
    // --hidden: Include hidden files/directories
    // --no-follow: Don't follow symlinks (security consideration)
    // --glob <pattern>: Include files matching this pattern
    // -g '!**/node_modules/**': Exclude node_modules for performance
    const abortController = new AbortController()
    const matches = await ripGrep(
      [
        '--files',
        '--hidden',
        '--no-follow',
        '--glob',
        relativePattern,
        '-g',
        '!**/node_modules/**',
      ],
      baseDir,
      abortController.signal,
      ripgrepConfig,
    )

    // Convert relative paths to absolute paths
    const absolutePaths = matches.map(match => {
      // ripgrep returns paths relative to baseDir
      const absolutePath = match.startsWith('/')
        ? match
        : join(baseDir, match)
      return absolutePath
    })

    if (absolutePaths.length > 1000) {
      logForDebugging(
        `[Sandbox Linux] Warning: Glob pattern matched ${absolutePaths.length} files, which may impact performance: ${globPattern}`,
        { level: 'warn' },
      )
    }

    logForDebugging(
      `[Sandbox Linux] Glob pattern ${globPattern} matched ${absolutePaths.length} files`,
    )

    return absolutePaths
  } catch (error) {
    logForDebugging(
      `[Sandbox Linux] Failed to expand glob pattern ${globPattern}: ${error}`,
      { level: 'warn' },
    )
    return []
  }
}

/**
 * Expand a path pattern (glob or literal) to concrete file/directory paths
 *
 * @param pathPattern - Path pattern (can be literal or glob)
 * @param ripgrepConfig - Ripgrep configuration (command and optional args)
 * @returns Array of absolute paths (single path for literals, multiple for globs)
 */
async function expandPathPattern(
  pathPattern: string,
  ripgrepConfig: { command: string; args?: string[] } = { command: 'rg' },
): Promise<string[]> {
  // Check if pattern contains glob characters
  if (containsGlobChars(pathPattern)) {
    // Expand glob pattern using ripgrep
    return await expandGlobPattern(pathPattern, ripgrepConfig)
  } else {
    // Literal path - normalize and check existence
    const normalizedPath = normalizePathForSandbox(pathPattern)

    if (!fs.existsSync(normalizedPath)) {
      return []
    }

    return [normalizedPath]
  }
}

/**
 * Register cleanup handler for generated seccomp filters
 */
function registerSeccompCleanupHandler(): void {
  if (exitHandlerRegistered) {
    return
  }

  process.on('exit', () => {
    for (const filterPath of generatedSeccompFilters) {
      try {
        cleanupSeccompFilter(filterPath)
      } catch {
        // Ignore cleanup errors during exit
      }
    }
  })

  exitHandlerRegistered = true
}

/**
 * Check if Linux sandbox dependencies are available (synchronous)
 * Returns true if bwrap and socat are installed.
 * Unless allowAllUnixSockets is enabled, also requires seccomp dependencies:
 * - On x64/arm64: Pre-generated BPF filters and apply-seccomp binaries available
 * - On other architectures: Not currently supported (no apply-seccomp binary available)
 */
export function hasLinuxSandboxDependenciesSync(
  allowAllUnixSockets = false,
): boolean {
  try {
    const bwrapResult = spawnSync('which', ['bwrap'], {
      stdio: 'ignore',
      timeout: 1000,
    })
    const socatResult = spawnSync('which', ['socat'], {
      stdio: 'ignore',
      timeout: 1000,
    })

    const hasBasicDeps = bwrapResult.status === 0 && socatResult.status === 0

    // Also require seccomp dependencies unless allowAllUnixSockets is enabled
    if (!allowAllUnixSockets) {
      // Check if we have a pre-generated BPF filter for this architecture
      const hasPreGeneratedBpf = getPreGeneratedBpfPath() !== null

      // Check if we have the apply-seccomp binary for this architecture
      const hasApplySeccompBinary = getApplySeccompBinaryPath() !== null

      if (hasPreGeneratedBpf && hasApplySeccompBinary) {
        // Pre-generated BPF and apply-seccomp binary available (x64/arm64)
        return hasBasicDeps
      } else {
        // Architecture not supported - no pre-built apply-seccomp binary available
        // Note: We cannot fall back to runtime BPF compilation because we need
        // the apply-seccomp binary to actually apply the filter
        logForDebugging(
          `[Sandbox Linux] Architecture ${process.arch} is not supported for seccomp filtering. ` +
            `Only x64 and arm64 are currently supported. To disable Unix socket blocking, ` +
            `set allowAllUnixSockets: true in your configuration.`,
          { level: 'warn' },
        )
        return false
      }
    }

    return hasBasicDeps
  } catch {
    return false
  }
}

/**
 * Initialize the Linux network bridge for sandbox networking
 *
 * ARCHITECTURE NOTE:
 * Linux network sandboxing uses bwrap --unshare-net which creates a completely isolated
 * network namespace with NO network access. To enable network access, we:
 *
 * 1. Host side: Run socat bridges that listen on Unix sockets and forward to host proxy servers
 *    - HTTP bridge: Unix socket -> host HTTP proxy (for HTTP/HTTPS traffic)
 *    - SOCKS bridge: Unix socket -> host SOCKS5 proxy (for SSH/git traffic)
 *
 * 2. Sandbox side: Bind the Unix sockets into the isolated namespace and run socat listeners
 *    - HTTP listener on port 3128 -> HTTP Unix socket -> host HTTP proxy
 *    - SOCKS listener on port 1080 -> SOCKS Unix socket -> host SOCKS5 proxy
 *
 * 3. Configure environment:
 *    - HTTP_PROXY=http://localhost:3128 for HTTP/HTTPS tools
 *    - GIT_SSH_COMMAND with socat for SSH through SOCKS5
 *
 * LIMITATION: Unlike macOS sandbox which can enforce domain-based allowlists at the kernel level,
 * Linux's --unshare-net provides only all-or-nothing network isolation. Domain filtering happens
 * at the host proxy level, not the sandbox boundary. This means network restrictions on Linux
 * depend on the proxy's filtering capabilities.
 *
 * DEPENDENCIES: Requires bwrap (bubblewrap) and socat
 */
export async function initializeLinuxNetworkBridge(
  httpProxyPort: number,
  socksProxyPort: number,
): Promise<LinuxNetworkBridgeContext> {
  const socketId = randomBytes(8).toString('hex')
  const httpSocketPath = join(tmpdir(), `claude-http-${socketId}.sock`)
  const socksSocketPath = join(tmpdir(), `claude-socks-${socketId}.sock`)

  // Start HTTP bridge
  const httpSocatArgs = [
    `UNIX-LISTEN:${httpSocketPath},fork,reuseaddr`,
    `TCP:localhost:${httpProxyPort},keepalive,keepidle=10,keepintvl=5,keepcnt=3`,
  ]

  logForDebugging(`Starting HTTP bridge: socat ${httpSocatArgs.join(' ')}`)

  const httpBridgeProcess = spawn('socat', httpSocatArgs, {
    stdio: 'ignore',
  })

  if (!httpBridgeProcess.pid) {
    throw new Error('Failed to start HTTP bridge process')
  }

  // Start SOCKS bridge
  const socksSocatArgs = [
    `UNIX-LISTEN:${socksSocketPath},fork,reuseaddr`,
    `TCP:localhost:${socksProxyPort},keepalive,keepidle=10,keepintvl=5,keepcnt=3`,
  ]

  logForDebugging(`Starting SOCKS bridge: socat ${socksSocatArgs.join(' ')}`)

  const socksBridgeProcess = spawn('socat', socksSocatArgs, {
    stdio: 'ignore',
  })

  if (!socksBridgeProcess.pid) {
    // Clean up HTTP bridge
    if (httpBridgeProcess.pid) {
      try {
        process.kill(httpBridgeProcess.pid, 'SIGTERM')
      } catch {
        // Ignore errors
      }
    }
    throw new Error('Failed to start SOCKS bridge process')
  }

  // Wait for both sockets to be ready
  const maxAttempts = 5
  for (let i = 0; i < maxAttempts; i++) {
    if (
      !httpBridgeProcess.pid ||
      httpBridgeProcess.killed ||
      !socksBridgeProcess.pid ||
      socksBridgeProcess.killed
    ) {
      throw new Error('Linux bridge process died unexpectedly')
    }

    try {
      // fs already imported
      if (fs.existsSync(httpSocketPath) && fs.existsSync(socksSocketPath)) {
        logForDebugging(`Linux bridges ready after ${i + 1} attempts`)
        break
      }
    } catch (err) {
      logForDebugging(`Error checking sockets (attempt ${i + 1}): ${err}`, {
        level: 'error',
      })
    }

    if (i === maxAttempts - 1) {
      // Clean up both processes
      if (httpBridgeProcess.pid) {
        try {
          process.kill(httpBridgeProcess.pid, 'SIGTERM')
        } catch {
          // Ignore errors
        }
      }
      if (socksBridgeProcess.pid) {
        try {
          process.kill(socksBridgeProcess.pid, 'SIGTERM')
        } catch {
          // Ignore errors
        }
      }
      throw new Error(
        `Failed to create bridge sockets after ${maxAttempts} attempts`,
      )
    }

    await new Promise(resolve => setTimeout(resolve, i * 100))
  }

  return {
    httpSocketPath,
    socksSocketPath,
    httpBridgeProcess,
    socksBridgeProcess,
    httpProxyPort,
    socksProxyPort,
  }
}

/**
 * Build the command that runs inside the sandbox.
 * Sets up HTTP proxy on port 3128 and SOCKS proxy on port 1080
 */
function buildSandboxCommand(
  httpSocketPath: string,
  socksSocketPath: string,
  userCommand: string,
  seccompFilterPath: string | undefined,
  shell?: string,
): string {
  // Default to bash for backward compatibility
  const shellPath = shell || 'bash'
  const socatCommands = [
    `socat TCP-LISTEN:3128,fork,reuseaddr UNIX-CONNECT:${httpSocketPath} >/dev/null 2>&1 &`,
    `socat TCP-LISTEN:1080,fork,reuseaddr UNIX-CONNECT:${socksSocketPath} >/dev/null 2>&1 &`,
    'trap "kill %1 %2 2>/dev/null; exit" EXIT',
  ]

  // If seccomp filter is provided, use apply-seccomp to apply it
  if (seccompFilterPath) {
    // apply-seccomp approach:
    // 1. Outer bwrap/bash: starts socat processes (can use Unix sockets)
    // 2. apply-seccomp: applies seccomp filter and execs user command
    // 3. User command runs with seccomp active (Unix sockets blocked)
    //
    // apply-seccomp is a simple C program that:
    // - Sets PR_SET_NO_NEW_PRIVS
    // - Applies the seccomp BPF filter via prctl(PR_SET_SECCOMP)
    // - Execs the user command
    //
    // This is simpler and more portable than nested bwrap, with no FD redirects needed.
    const applySeccompBinary = getApplySeccompBinaryPath()
    if (!applySeccompBinary) {
      throw new Error(
        'apply-seccomp binary not found. This should have been caught earlier. ' +
          'Ensure vendor/seccomp/{x64,arm64}/apply-seccomp binaries are included in the package.',
      )
    }

    const applySeccompCmd = shellquote.quote([
      applySeccompBinary,
      seccompFilterPath,
      shellPath,
      '-c',
      userCommand,
    ])

    const innerScript = [...socatCommands, applySeccompCmd].join('\n')
    return `${shellPath} -c ${shellquote.quote([innerScript])}`
  } else {
    // No seccomp filter - run user command directly
    const innerScript = [
      ...socatCommands,
      `eval ${shellquote.quote([userCommand])}`,
    ].join('\n')

    return `${shellPath} -c ${shellquote.quote([innerScript])}`
  }
}

/**
 * Generate filesystem bind mount arguments for bwrap
 */
async function generateFilesystemArgs(
  readConfig: FsReadRestrictionConfig | undefined,
  writeConfig: FsWriteRestrictionConfig | undefined,
  ripgrepConfig: { command: string; args?: string[] } = { command: 'rg' },
): Promise<string[]> {
  const args: string[] = []
  // fs already imported

  // Determine initial root mount based on write restrictions
  if (writeConfig) {
    // Write restrictions: Start with read-only root, then allow writes to specific paths
    args.push('--ro-bind', '/', '/')

    // Collect normalized allowed write paths for later checking
    const allowedWritePaths: string[] = []

    // Allow writes to specific paths (supports glob patterns)
    for (const pathPattern of writeConfig.allowOnly || []) {
      logForDebugging(
        `[Sandbox Linux] Processing write path pattern: ${pathPattern}`,
      )

      // Expand glob pattern or normalize literal path
      const matchedPaths = await expandPathPattern(pathPattern, ripgrepConfig)

      for (const normalizedPath of matchedPaths) {
        // Skip /dev/* paths since --dev /dev already handles them
        if (normalizedPath.startsWith('/dev/')) {
          logForDebugging(`[Sandbox Linux] Skipping /dev path: ${normalizedPath}`)
          continue
        }

        args.push('--bind', normalizedPath, normalizedPath)
        allowedWritePaths.push(normalizedPath)
      }
    }

    // Deny writes within allowed paths (user-specified + mandatory denies)
    const denyPaths = [
      ...(writeConfig.denyWithinAllow || []),
      ...(await getMandatoryDenyWithinAllow(ripgrepConfig)),
    ]

    for (const pathPattern of denyPaths) {
      // Expand glob pattern or normalize literal path
      const matchedPaths = await expandPathPattern(pathPattern, ripgrepConfig)

      for (const normalizedPath of matchedPaths) {
        // Skip /dev/* paths since --dev /dev already handles them
        if (normalizedPath.startsWith('/dev/')) {
          continue
        }

        // Only add deny binding if this path is within an allowed write path
        // Otherwise it's already read-only from the initial --ro-bind / /
        const isWithinAllowedPath = allowedWritePaths.some(
          allowedPath =>
            normalizedPath.startsWith(allowedPath + '/') ||
            normalizedPath === allowedPath,
        )

        if (isWithinAllowedPath) {
          args.push('--ro-bind', normalizedPath, normalizedPath)
        } else {
          logForDebugging(
            `[Sandbox Linux] Skipping deny path not within allowed paths: ${normalizedPath}`,
          )
        }
      }
    }
  } else {
    // No write restrictions: Allow all writes
    args.push('--bind', '/', '/')
  }

  // Handle read restrictions by mounting tmpfs over denied paths
  const readDenyPaths = [...(readConfig?.denyOnly || [])]

  // Always hide /etc/ssh/ssh_config.d to avoid permission issues with OrbStack
  // SSH is very strict about config file permissions and ownership, and they can
  // appear wrong inside the sandbox causing "Bad owner or permissions" errors
  if (fs.existsSync('/etc/ssh/ssh_config.d')) {
    readDenyPaths.push('/etc/ssh/ssh_config.d')
  }

  for (const pathPattern of readDenyPaths) {
    // Expand glob pattern or normalize literal path
    const matchedPaths = await expandPathPattern(pathPattern, ripgrepConfig)

    for (const normalizedPath of matchedPaths) {
      const readDenyStat = fs.statSync(normalizedPath)
      if (readDenyStat.isDirectory()) {
        args.push('--tmpfs', normalizedPath)
      } else {
        // For files, bind /dev/null instead of tmpfs
        args.push('--ro-bind', '/dev/null', normalizedPath)
      }
    }
  }

  return args
}

/**
 * Wrap a command with sandbox restrictions on Linux
 *
 * UNIX SOCKET BLOCKING (APPLY-SECCOMP):
 * This implementation uses a custom apply-seccomp binary to block Unix domain socket
 * creation for user commands while allowing network infrastructure:
 *
 * Stage 1: Outer bwrap - Network and filesystem isolation (NO seccomp)
 *   - Bubblewrap starts with isolated network namespace (--unshare-net)
 *   - Bubblewrap applies PID namespace isolation (--unshare-pid and --proc)
 *   - Filesystem restrictions are applied (read-only mounts, bind mounts, etc.)
 *   - Socat processes start and connect to Unix socket bridges (can use socket(AF_UNIX, ...))
 *
 * Stage 2: apply-seccomp - Seccomp filter application (ONLY seccomp)
 *   - apply-seccomp binary applies seccomp filter via prctl(PR_SET_SECCOMP)
 *   - Sets PR_SET_NO_NEW_PRIVS to allow seccomp without root
 *   - Execs user command with seccomp active (cannot create new Unix sockets)
 *
 * This solves the conflict between:
 * - Security: Blocking arbitrary Unix socket creation in user commands
 * - Functionality: Network sandboxing requires socat to call socket(AF_UNIX, ...) for bridge connections
 *
 * The seccomp-bpf filter blocks socket(AF_UNIX, ...) syscalls, preventing:
 * - Creating new Unix domain socket file descriptors
 *
 * Security limitations:
 * - Does NOT block operations (bind, connect, sendto, etc.) on inherited Unix socket FDs
 * - Does NOT prevent passing Unix socket FDs via SCM_RIGHTS
 * - For most sandboxing use cases, blocking socket creation is sufficient
 *
 * The filter allows:
 * - All TCP/UDP sockets (AF_INET, AF_INET6) for normal network operations
 * - All other syscalls
 *
 * PLATFORM NOTE:
 * The allowUnixSockets configuration is not path-based on Linux (unlike macOS)
 * because seccomp-bpf cannot inspect user-space memory to read socket paths.
 *
 * Requirements for seccomp filtering:
 * - Pre-built apply-seccomp binaries are included for x64 and ARM64
 * - Pre-generated BPF filters are included for x64 and ARM64
 * - Other architectures are not currently supported (no apply-seccomp binary available)
 * - To use sandboxing without Unix socket blocking on unsupported architectures,
 *   set allowAllUnixSockets: true in your configuration
 * Dependencies are checked by hasLinuxSandboxDependenciesSync() before enabling the sandbox.
 */
export async function wrapCommandWithSandboxLinux(
  params: LinuxSandboxParams,
): Promise<string> {
  const {
    command,
    hasNetworkRestrictions,
    hasFilesystemRestrictions,
    httpSocketPath,
    socksSocketPath,
    httpProxyPort,
    socksProxyPort,
    readConfig,
    writeConfig,
    enableWeakerNestedSandbox,
    allowAllUnixSockets,
    binShell,
    ripgrepConfig = { command: 'rg' },
  } = params

  // Check if we need any sandboxing
  if (!hasNetworkRestrictions && !hasFilesystemRestrictions) {
    return command
  }

  const bwrapArgs: string[] = []
  let seccompFilterPath: string | undefined = undefined

  try {
    // ========== SECCOMP FILTER (Unix Socket Blocking) ==========
    // Use bwrap's --seccomp flag to apply BPF filter that blocks Unix socket creation
    //
    // NOTE: Seccomp filtering is only enabled when allowAllUnixSockets is false
    // (when true, Unix sockets are allowed)
    if (!allowAllUnixSockets) {
      seccompFilterPath = generateSeccompFilter() ?? undefined
      if (!seccompFilterPath) {
        // Fail loudly - seccomp filtering is required for security
        throw new Error(
          'Failed to generate seccomp filter for Unix socket blocking. ' +
            'This may occur on unsupported architectures (only x64 and arm64 are currently supported). ' +
            'To disable Unix socket blocking, set allowAllUnixSockets: true in your configuration.',
        )
      }

      // Track filter for cleanup and register exit handler
      // Only track runtime-generated filters (not pre-generated ones from vendor/)
      if (!seccompFilterPath.includes('/vendor/seccomp/')) {
        generatedSeccompFilters.add(seccompFilterPath)
        registerSeccompCleanupHandler()
      }

      logForDebugging(
        '[Sandbox Linux] Generated seccomp BPF filter for Unix socket blocking',
      )
    } else if (allowAllUnixSockets) {
      logForDebugging(
        '[Sandbox Linux] Skipping seccomp filter - allowAllUnixSockets is enabled',
      )
    }

    // ========== NETWORK RESTRICTIONS ==========
    if (hasNetworkRestrictions) {
      // Only sandbox if we have network config and Linux bridges
      if (!httpSocketPath || !socksSocketPath) {
        throw new Error(
          'Linux network sandboxing was requested but bridge socket paths are not available',
        )
      }

      bwrapArgs.push('--unshare-net')

      // Bind both sockets into the sandbox
      bwrapArgs.push('--bind', httpSocketPath, httpSocketPath)
      bwrapArgs.push('--bind', socksSocketPath, socksSocketPath)

      // Add proxy environment variables
      // HTTP_PROXY points to the socat listener inside the sandbox (port 3128)
      // which forwards to the Unix socket that bridges to the host's proxy server
      const proxyEnv = generateProxyEnvVars(
        3128, // Internal HTTP listener port
        1080, // Internal SOCKS listener port
      )
      bwrapArgs.push(
        ...proxyEnv.flatMap((env: string) => {
          const firstEq = env.indexOf('=')
          const key = env.slice(0, firstEq)
          const value = env.slice(firstEq + 1)
          return ['--setenv', key, value]
        }),
      )

      // Add host proxy port environment variables for debugging/transparency
      // These show which host ports the Unix socket bridges connect to
      if (httpProxyPort !== undefined) {
        bwrapArgs.push(
          '--setenv',
          'CLAUDE_CODE_HOST_HTTP_PROXY_PORT',
          String(httpProxyPort),
        )
      }
      if (socksProxyPort !== undefined) {
        bwrapArgs.push(
          '--setenv',
          'CLAUDE_CODE_HOST_SOCKS_PROXY_PORT',
          String(socksProxyPort),
        )
      }
    }

    // ========== FILESYSTEM RESTRICTIONS ==========
    const fsArgs = await generateFilesystemArgs(
      readConfig,
      writeConfig,
      ripgrepConfig,
    )
    bwrapArgs.push(...fsArgs)

    // Always bind /dev
    bwrapArgs.push('--dev', '/dev')

    // ========== PID NAMESPACE ISOLATION ==========
    // IMPORTANT: These must come AFTER filesystem binds for nested bwrap to work
    // By default, always unshare PID namespace and mount fresh /proc.
    // If we don't have --unshare-pid, it is possible to escape the sandbox.
    // If we don't have --proc, it is possible to read host /proc and leak information about code running
    // outside the sandbox. But, --proc is not available when running in unprivileged docker containers
    // so we support running without it if explicitly requested.
    bwrapArgs.push('--unshare-pid')
    if (!enableWeakerNestedSandbox) {
      // Mount fresh /proc if PID namespace is isolated (secure mode)
      bwrapArgs.push('--proc', '/proc')
    }

    // ========== COMMAND ==========
    // Use the user's shell (zsh, bash, etc.) to ensure aliases/snapshots work
    // Resolve the full path to the shell binary since bwrap doesn't use $PATH
    const shellName = binShell || 'bash'
    const shellPathResult = spawnSync('which', [shellName], {
      encoding: 'utf8',
    })
    if (shellPathResult.status !== 0) {
      throw new Error(`Shell '${shellName}' not found in PATH`)
    }
    const shell = shellPathResult.stdout.trim()
    bwrapArgs.push('--', shell, '-c')

    // If we have network restrictions, use the network bridge setup with apply-seccomp for seccomp
    // Otherwise, just run the command directly with apply-seccomp if needed
    if (hasNetworkRestrictions && httpSocketPath && socksSocketPath) {
      // Pass seccomp filter to buildSandboxCommand for apply-seccomp application
      // This allows socat to start before seccomp is applied
      const sandboxCommand = buildSandboxCommand(
        httpSocketPath,
        socksSocketPath,
        command,
        seccompFilterPath,
        shell,
      )
      bwrapArgs.push(sandboxCommand)
    } else if (seccompFilterPath) {
      // No network restrictions but we have seccomp - use apply-seccomp directly
      // apply-seccomp is a simple C program that applies the seccomp filter and execs the command
      const applySeccompBinary = getApplySeccompBinaryPath()
      if (!applySeccompBinary) {
        throw new Error(
          'apply-seccomp binary not found. This should have been caught earlier. ' +
            'Ensure vendor/seccomp/{x64,arm64}/apply-seccomp binaries are included in the package.',
        )
      }

      const applySeccompCmd = shellquote.quote([
        applySeccompBinary,
        seccompFilterPath,
        shell,
        '-c',
        command,
      ])
      bwrapArgs.push(applySeccompCmd)
    } else {
      bwrapArgs.push(command)
    }

    // Build the outer bwrap command
    const wrappedCommand = shellquote.quote(['bwrap', ...bwrapArgs])

    const restrictions = []
    if (hasNetworkRestrictions) restrictions.push('network')
    if (hasFilesystemRestrictions) restrictions.push('filesystem')
    if (seccompFilterPath) restrictions.push('seccomp(unix-block)')

    logForDebugging(
      `[Sandbox Linux] Wrapped command with bwrap (${restrictions.join(', ')} restrictions)`,
    )
    logForDebugging(`[Sandbox Linux] Full bwrap command: ${wrappedCommand}`)
    
    return wrappedCommand
  } catch (error) {
    // Clean up seccomp filter on error
    if (seccompFilterPath && !seccompFilterPath.includes('/vendor/seccomp/')) {
      generatedSeccompFilters.delete(seccompFilterPath)
      try {
        cleanupSeccompFilter(seccompFilterPath)
      } catch (cleanupError) {
        logForDebugging(
          `[Sandbox Linux] Failed to clean up seccomp filter on error: ${cleanupError}`,
          { level: 'error' },
        )
      }
    }
    // Re-throw the original error
    throw error
  }
}
