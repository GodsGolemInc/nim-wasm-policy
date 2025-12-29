## Sandbox Module
##
## Provides secure sandboxed execution environment for WASM modules.
## Implements capability-based security and resource limits.

import std/[options, tables, sets, strformat, times, strutils]
import runtime

type
  SandboxError* = object of CatchableError

  Permission* = enum
    permRead          ## Read file system
    permWrite         ## Write file system
    permNetwork       ## Network access
    permEnv           ## Environment variables
    permClock         ## System clock access
    permRandom        ## Random number generation
    permStdin         ## Standard input
    permStdout        ## Standard output
    permStderr        ## Standard error

  ResourceLimit* = object
    maxMemory*: uint64          ## Max memory in bytes
    maxCpuTime*: Duration       ## Max CPU time
    maxFuel*: Option[uint64]    ## Max fuel for metering
    maxCallDepth*: int          ## Max call stack depth
    maxTableSize*: int          ## Max table elements
    maxGlobals*: int            ## Max global variables
    maxExports*: int            ## Max exports
    maxImports*: int            ## Max imports

  PathPermission* = object
    path*: string
    canRead*: bool
    canWrite*: bool
    canExecute*: bool

  NetworkPermission* = object
    host*: string
    port*: int
    canConnect*: bool
    canListen*: bool

  Capability* = object
    name*: string
    permissions*: HashSet[Permission]
    pathPerms*: seq[PathPermission]
    networkPerms*: seq[NetworkPermission]

  SandboxPolicy* = object
    name*: string
    capabilities*: seq[Capability]
    resourceLimits*: ResourceLimit
    allowedImports*: HashSet[string]
    blockedImports*: HashSet[string]
    allowedExports*: HashSet[string]

  ViolationType* = enum
    vtPermissionDenied    ## Permission not granted
    vtResourceExceeded    ## Resource limit exceeded
    vtBlockedImport       ## Import blocked by policy
    vtBlockedExport       ## Export blocked by policy
    vtCallDepthExceeded   ## Call stack too deep
    vtTimeout             ## Execution timeout

  SecurityViolation* = object
    violationType*: ViolationType
    message*: string
    timestamp*: Time
    context*: Table[string, string]

  SandboxState* = enum
    ssIdle            ## Not running
    ssRunning         ## Executing code
    ssSuspended       ## Paused
    ssTerminated      ## Forcefully stopped
    ssCompleted       ## Finished successfully
    ssFailed          ## Finished with error

  SandboxMetrics* = object
    memoryUsed*: uint64
    cpuTimeUsed*: Duration
    fuelConsumed*: uint64
    callCount*: int
    maxCallDepth*: int
    violations*: seq[SecurityViolation]

  ImportHandler* = proc(module, name: string, args: seq[WasmValue]): Option[seq[WasmValue]]

  Sandbox* = ref object
    policy*: SandboxPolicy
    instance*: Option[WasmInstance]
    state*: SandboxState
    metrics*: SandboxMetrics
    importHandlers*: Table[string, ImportHandler]
    startTime*: Time
    callStack*: seq[string]

# Resource Limit

proc newResourceLimit*(maxMemory: uint64 = 16 * 1024 * 1024,
                       maxCpuTime: Duration = initDuration(seconds = 30),
                       maxFuel: Option[uint64] = some(1_000_000'u64),
                       maxCallDepth: int = 100,
                       maxTableSize: int = 10000,
                       maxGlobals: int = 1000,
                       maxExports: int = 100,
                       maxImports: int = 100): ResourceLimit =
  ResourceLimit(
    maxMemory: maxMemory,
    maxCpuTime: maxCpuTime,
    maxFuel: maxFuel,
    maxCallDepth: maxCallDepth,
    maxTableSize: maxTableSize,
    maxGlobals: maxGlobals,
    maxExports: maxExports,
    maxImports: maxImports
  )

proc defaultResourceLimit*(): ResourceLimit =
  newResourceLimit()

proc restrictedResourceLimit*(): ResourceLimit =
  ## Very restricted limits for untrusted code
  newResourceLimit(
    maxMemory = 4 * 1024 * 1024,  # 4MB
    maxCpuTime = initDuration(seconds = 5),
    maxFuel = some(100_000'u64),
    maxCallDepth = 50,
    maxTableSize = 1000,
    maxGlobals = 100,
    maxExports = 10,
    maxImports = 10
  )

proc summary*(limit: ResourceLimit): string =
  let mem = limit.maxMemory div (1024 * 1024)
  fmt"ResourceLimit: {mem}MB, {limit.maxCpuTime.inSeconds}s"

# Path Permission

proc newPathPermission*(path: string,
                        canRead: bool = true,
                        canWrite: bool = false,
                        canExecute: bool = false): PathPermission =
  PathPermission(
    path: path,
    canRead: canRead,
    canWrite: canWrite,
    canExecute: canExecute
  )

proc matches*(perm: PathPermission, targetPath: string): bool =
  ## Check if permission applies to path (prefix match)
  targetPath.startsWith(perm.path)

proc allows*(perm: PathPermission, targetPath: string, op: Permission): bool =
  if not perm.matches(targetPath):
    return false
  case op
  of permRead: perm.canRead
  of permWrite: perm.canWrite
  else: false

# Network Permission

proc newNetworkPermission*(host: string,
                           port: int = 0,
                           canConnect: bool = true,
                           canListen: bool = false): NetworkPermission =
  NetworkPermission(
    host: host,
    port: port,
    canConnect: canConnect,
    canListen: canListen
  )

proc matches*(perm: NetworkPermission, targetHost: string, targetPort: int): bool =
  if perm.host != "*" and perm.host != targetHost:
    return false
  if perm.port != 0 and perm.port != targetPort:
    return false
  true

# Capability

proc newCapability*(name: string,
                    permissions: openArray[Permission] = [],
                    pathPerms: seq[PathPermission] = @[],
                    networkPerms: seq[NetworkPermission] = @[]): Capability =
  Capability(
    name: name,
    permissions: toHashSet(permissions),
    pathPerms: pathPerms,
    networkPerms: networkPerms
  )

proc hasPermission*(cap: Capability, perm: Permission): bool =
  perm in cap.permissions

proc canAccessPath*(cap: Capability, path: string, op: Permission): bool =
  for p in cap.pathPerms:
    if p.allows(path, op):
      return true
  false

proc canAccessNetwork*(cap: Capability, host: string, port: int, connect: bool): bool =
  for n in cap.networkPerms:
    if n.matches(host, port):
      if connect:
        return n.canConnect
      else:
        return n.canListen
  false

proc summary*(cap: Capability): string =
  fmt"Capability[{cap.name}] perms={cap.permissions.len}"

# Standard capabilities

proc readOnlyCapability*(): Capability =
  newCapability("read-only", @[permRead, permStdout])

proc networkCapability*(): Capability =
  newCapability("network", @[permNetwork],
                networkPerms = @[newNetworkPermission("*", 0, true, false)])

proc fullCapability*(): Capability =
  newCapability("full", @[
    permRead, permWrite, permNetwork, permEnv,
    permClock, permRandom, permStdin, permStdout, permStderr
  ])

# Sandbox Policy

proc newSandboxPolicy*(name: string,
                       capabilities: seq[Capability] = @[],
                       resourceLimits: ResourceLimit = defaultResourceLimit(),
                       allowedImports: openArray[string] = [],
                       blockedImports: openArray[string] = [],
                       allowedExports: openArray[string] = []): SandboxPolicy =
  SandboxPolicy(
    name: name,
    capabilities: capabilities,
    resourceLimits: resourceLimits,
    allowedImports: toHashSet(allowedImports),
    blockedImports: toHashSet(blockedImports),
    allowedExports: toHashSet(allowedExports)
  )

proc hasPermission*(policy: SandboxPolicy, perm: Permission): bool =
  for cap in policy.capabilities:
    if cap.hasPermission(perm):
      return true
  false

proc canImport*(policy: SandboxPolicy, moduleName, funcName: string): bool =
  let fullName = fmt"{moduleName}:{funcName}"
  if fullName in policy.blockedImports:
    return false
  if policy.allowedImports.len == 0:
    return true  # Allow all if no whitelist
  fullName in policy.allowedImports

proc canExport*(policy: SandboxPolicy, funcName: string): bool =
  if policy.allowedExports.len == 0:
    return true  # Allow all if no whitelist
  funcName in policy.allowedExports

proc restrictedPolicy*(): SandboxPolicy =
  ## Minimal permissions for untrusted code
  newSandboxPolicy(
    name = "restricted",
    capabilities = @[readOnlyCapability()],
    resourceLimits = restrictedResourceLimit(),
    blockedImports = @["wasi_snapshot_preview1:*"]
  )

proc standardPolicy*(): SandboxPolicy =
  ## Standard permissions for trusted code
  newSandboxPolicy(
    name = "standard",
    capabilities = @[readOnlyCapability(), networkCapability()],
    resourceLimits = defaultResourceLimit()
  )

proc summary*(policy: SandboxPolicy): string =
  fmt"SandboxPolicy[{policy.name}] caps={policy.capabilities.len}"

# Security Violation

proc newSecurityViolation*(violationType: ViolationType,
                           message: string,
                           context: Table[string, string] = initTable[string, string]()): SecurityViolation =
  SecurityViolation(
    violationType: violationType,
    message: message,
    timestamp: getTime(),
    context: context
  )

proc summary*(violation: SecurityViolation): string =
  fmt"Violation[{violation.violationType}]: {violation.message}"

# Sandbox Metrics

proc newSandboxMetrics*(): SandboxMetrics =
  SandboxMetrics(
    memoryUsed: 0,
    cpuTimeUsed: initDuration(),
    fuelConsumed: 0,
    callCount: 0,
    maxCallDepth: 0,
    violations: @[]
  )

proc addViolation*(metrics: var SandboxMetrics, violation: SecurityViolation) =
  metrics.violations.add(violation)

proc hasViolations*(metrics: SandboxMetrics): bool =
  metrics.violations.len > 0

proc summary*(metrics: SandboxMetrics): string =
  let memKb = metrics.memoryUsed div 1024
  fmt"SandboxMetrics: {memKb}KB, {metrics.callCount} calls, {metrics.violations.len} violations"

# Sandbox

proc newSandbox*(policy: SandboxPolicy): Sandbox =
  Sandbox(
    policy: policy,
    instance: none(WasmInstance),
    state: ssIdle,
    metrics: newSandboxMetrics(),
    importHandlers: initTable[string, ImportHandler](),
    startTime: getTime(),
    callStack: @[]
  )

proc isRunning*(sandbox: Sandbox): bool =
  sandbox.state == ssRunning

proc isSuspended*(sandbox: Sandbox): bool =
  sandbox.state == ssSuspended

proc isTerminated*(sandbox: Sandbox): bool =
  sandbox.state in {ssTerminated, ssCompleted, ssFailed}

proc registerImportHandler*(sandbox: Sandbox,
                            key: string,
                            handler: ImportHandler) =
  sandbox.importHandlers[key] = handler

proc getImportHandler*(sandbox: Sandbox, module, name: string): Option[ImportHandler] =
  let key = fmt"{module}:{name}"
  if key in sandbox.importHandlers:
    some(sandbox.importHandlers[key])
  else:
    none(ImportHandler)

proc checkResourceLimits*(sandbox: Sandbox): Option[SecurityViolation] =
  ## Check if any resource limits are exceeded
  let limits = sandbox.policy.resourceLimits

  if sandbox.instance.isSome:
    let inst = sandbox.instance.get
    if inst.getMemorySize().uint64 > limits.maxMemory:
      return some(newSecurityViolation(
        vtResourceExceeded,
        fmt"Memory limit exceeded: {inst.getMemorySize()} > {limits.maxMemory}"
      ))

  let elapsed = getTime() - sandbox.startTime
  if elapsed > limits.maxCpuTime:
    return some(newSecurityViolation(
      vtTimeout,
      fmt"CPU time limit exceeded: {elapsed.inSeconds}s > {limits.maxCpuTime.inSeconds}s"
    ))

  if sandbox.callStack.len > limits.maxCallDepth:
    return some(newSecurityViolation(
      vtCallDepthExceeded,
      fmt"Call depth exceeded: {sandbox.callStack.len} > {limits.maxCallDepth}"
    ))

  none(SecurityViolation)

proc checkImport*(sandbox: Sandbox, module, name: string): Option[SecurityViolation] =
  if not sandbox.policy.canImport(module, name):
    some(newSecurityViolation(
      vtBlockedImport,
      fmt"Import blocked: {module}:{name}"
    ))
  else:
    none(SecurityViolation)

proc checkExport*(sandbox: Sandbox, name: string): Option[SecurityViolation] =
  if not sandbox.policy.canExport(name):
    some(newSecurityViolation(
      vtBlockedExport,
      fmt"Export blocked: {name}"
    ))
  else:
    none(SecurityViolation)

proc checkPermission*(sandbox: Sandbox, perm: Permission): Option[SecurityViolation] =
  if not sandbox.policy.hasPermission(perm):
    some(newSecurityViolation(
      vtPermissionDenied,
      fmt"Permission denied: {perm}"
    ))
  else:
    none(SecurityViolation)

proc load*(sandbox: Sandbox, module: WasmModule, store: WasmStore): bool =
  ## Load a WASM module into the sandbox
  if sandbox.state != ssIdle:
    return false

  # Check imports
  for imp in module.imports:
    let violation = sandbox.checkImport(imp.moduleName, imp.name)
    if violation.isSome:
      sandbox.metrics.addViolation(violation.get)
      return false

  # Check exports
  for exp in module.exports:
    let violation = sandbox.checkExport(exp.name)
    if violation.isSome:
      sandbox.metrics.addViolation(violation.get)
      return false

  # Check resource limits
  let limits = sandbox.policy.resourceLimits
  if module.exports.len > limits.maxExports:
    sandbox.metrics.addViolation(newSecurityViolation(
      vtResourceExceeded,
      fmt"Too many exports: {module.exports.len} > {limits.maxExports}"
    ))
    return false

  if module.imports.len > limits.maxImports:
    sandbox.metrics.addViolation(newSecurityViolation(
      vtResourceExceeded,
      fmt"Too many imports: {module.imports.len} > {limits.maxImports}"
    ))
    return false

  # Create instance with limited memory
  let memSize = min(limits.maxMemory, 64'u64 * 1024).int
  sandbox.instance = some(newWasmInstance(module, store, memSize))
  sandbox.startTime = getTime()
  true

proc start*(sandbox: Sandbox): bool =
  if sandbox.instance.isNone:
    return false
  if sandbox.state != ssIdle:
    return false
  sandbox.state = ssRunning
  sandbox.startTime = getTime()
  true

proc suspend*(sandbox: Sandbox): bool =
  if sandbox.state != ssRunning:
    return false
  sandbox.state = ssSuspended
  true

proc resume*(sandbox: Sandbox): bool =
  if sandbox.state != ssSuspended:
    return false
  sandbox.state = ssRunning
  true

proc terminate*(sandbox: Sandbox, reason: string = "User requested") =
  sandbox.state = ssTerminated
  sandbox.metrics.addViolation(newSecurityViolation(
    vtTimeout,
    reason
  ))

proc call*(sandbox: Sandbox, funcName: string, args: seq[WasmValue]): CallResult =
  ## Call a function in the sandbox
  if sandbox.instance.isNone:
    return newCallError("Sandbox has no loaded instance")

  if sandbox.state != ssRunning:
    return newCallError(fmt"Sandbox not running (state={sandbox.state})")

  # Check export permission
  let expViolation = sandbox.checkExport(funcName)
  if expViolation.isSome:
    sandbox.metrics.addViolation(expViolation.get)
    return newCallError(expViolation.get.message)

  # Check resource limits before call
  let limViolation = sandbox.checkResourceLimits()
  if limViolation.isSome:
    sandbox.metrics.addViolation(limViolation.get)
    sandbox.state = ssFailed
    return newCallError(limViolation.get.message)

  # Push to call stack
  sandbox.callStack.add(funcName)
  sandbox.metrics.callCount += 1
  if sandbox.callStack.len > sandbox.metrics.maxCallDepth:
    sandbox.metrics.maxCallDepth = sandbox.callStack.len

  # Check call depth
  let depthViolation = sandbox.checkResourceLimits()
  if depthViolation.isSome:
    sandbox.callStack.setLen(sandbox.callStack.len - 1)
    sandbox.metrics.addViolation(depthViolation.get)
    return newCallError(depthViolation.get.message)

  # Make the actual call
  let callResult = sandbox.instance.get.call(funcName, args)

  # Pop from call stack
  sandbox.callStack.setLen(sandbox.callStack.len - 1)

  # Update metrics
  sandbox.metrics.fuelConsumed += callResult.fuelUsed
  if sandbox.instance.isSome:
    sandbox.metrics.memoryUsed = sandbox.instance.get.getMemorySize().uint64

  if callResult.success:
    if sandbox.callStack.len == 0:
      sandbox.state = ssCompleted
  else:
    sandbox.state = ssFailed

  callResult

proc getMetrics*(sandbox: Sandbox): SandboxMetrics =
  sandbox.metrics

proc reset*(sandbox: Sandbox) =
  ## Reset sandbox to idle state
  sandbox.instance = none(WasmInstance)
  sandbox.state = ssIdle
  sandbox.metrics = newSandboxMetrics()
  sandbox.callStack = @[]

proc summary*(sandbox: Sandbox): string =
  fmt"Sandbox[{sandbox.policy.name}] state={sandbox.state}"

