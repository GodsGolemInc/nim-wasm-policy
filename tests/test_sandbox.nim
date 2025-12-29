## Tests for sandbox module

import unittest
import std/[options, tables, sets, times, strutils]
import ../src/wasm_policy/[runtime, sandbox]

suite "ResourceLimit":
  test "default limits":
    let limit = defaultResourceLimit()
    check limit.maxMemory == 16'u64 * 1024 * 1024
    check limit.maxCallDepth == 100
    check limit.maxFuel.isSome

  test "restricted limits":
    let limit = restrictedResourceLimit()
    check limit.maxMemory == 4'u64 * 1024 * 1024
    check limit.maxCallDepth == 50
    check limit.maxFuel.get == 100_000'u64

  test "custom limits":
    let limit = newResourceLimit(
      maxMemory = 8 * 1024 * 1024,
      maxCpuTime = initDuration(seconds = 10),
      maxCallDepth = 25
    )
    check limit.maxMemory == 8'u64 * 1024 * 1024
    check limit.maxCpuTime.inSeconds == 10
    check limit.maxCallDepth == 25

  test "limit summary":
    let limit = defaultResourceLimit()
    let s = limit.summary()
    check "16MB" in s

suite "PathPermission":
  test "create path permission":
    let perm = newPathPermission("/data", canRead = true, canWrite = false)
    check perm.path == "/data"
    check perm.canRead
    check not perm.canWrite

  test "matches path":
    let perm = newPathPermission("/data")
    check perm.matches("/data")
    check perm.matches("/data/file.txt")
    check not perm.matches("/other")

  test "allows read":
    let perm = newPathPermission("/data", canRead = true, canWrite = false)
    check perm.allows("/data/file.txt", permRead)
    check not perm.allows("/data/file.txt", permWrite)

suite "NetworkPermission":
  test "create network permission":
    let perm = newNetworkPermission("localhost", 8080, true, false)
    check perm.host == "localhost"
    check perm.port == 8080
    check perm.canConnect
    check not perm.canListen

  test "matches any host":
    let perm = newNetworkPermission("*", 0, true, true)
    check perm.matches("localhost", 80)
    check perm.matches("example.com", 443)

  test "matches specific host":
    let perm = newNetworkPermission("api.example.com", 443)
    check perm.matches("api.example.com", 443)
    check not perm.matches("other.com", 443)

suite "Capability":
  test "create capability":
    let cap = newCapability("test", @[permRead, permStdout])
    check cap.name == "test"
    check cap.hasPermission(permRead)
    check cap.hasPermission(permStdout)
    check not cap.hasPermission(permWrite)

  test "read only capability":
    let cap = readOnlyCapability()
    check cap.hasPermission(permRead)
    check cap.hasPermission(permStdout)
    check not cap.hasPermission(permWrite)
    check not cap.hasPermission(permNetwork)

  test "network capability":
    let cap = networkCapability()
    check cap.hasPermission(permNetwork)
    check cap.canAccessNetwork("localhost", 80, connect = true)

  test "full capability":
    let cap = fullCapability()
    check cap.hasPermission(permRead)
    check cap.hasPermission(permWrite)
    check cap.hasPermission(permNetwork)
    check cap.hasPermission(permEnv)

  test "path access":
    let cap = newCapability("files", @[permRead],
                            pathPerms = @[newPathPermission("/data", canRead = true)])
    check cap.canAccessPath("/data/file.txt", permRead)
    check not cap.canAccessPath("/other/file.txt", permRead)

  test "capability summary":
    let cap = newCapability("test", @[permRead, permWrite])
    let s = cap.summary()
    check "test" in s
    check "perms=2" in s

suite "SandboxPolicy":
  test "create policy":
    let policy = newSandboxPolicy("test")
    check policy.name == "test"
    check policy.capabilities.len == 0

  test "restricted policy":
    let policy = restrictedPolicy()
    check policy.name == "restricted"
    check policy.hasPermission(permRead)
    check not policy.hasPermission(permNetwork)

  test "standard policy":
    let policy = standardPolicy()
    check policy.name == "standard"
    check policy.hasPermission(permRead)
    check policy.hasPermission(permNetwork)

  test "import blocking":
    let policy = newSandboxPolicy("test",
                                  blockedImports = @["dangerous:func"])
    check policy.canImport("safe", "func")
    check not policy.canImport("dangerous", "func")

  test "import whitelist":
    let policy = newSandboxPolicy("test",
                                  allowedImports = @["allowed:func"])
    check policy.canImport("allowed", "func")
    check not policy.canImport("other", "func")

  test "export whitelist":
    let policy = newSandboxPolicy("test",
                                  allowedExports = @["main", "run"])
    check policy.canExport("main")
    check policy.canExport("run")
    check not policy.canExport("internal")

  test "policy summary":
    let policy = restrictedPolicy()
    let s = policy.summary()
    check "restricted" in s

suite "SecurityViolation":
  test "create violation":
    let v = newSecurityViolation(vtPermissionDenied, "Network access denied")
    check v.violationType == vtPermissionDenied
    check v.message == "Network access denied"

  test "violation with context":
    var ctx = initTable[string, string]()
    ctx["function"] = "connect"
    let v = newSecurityViolation(vtBlockedImport, "Import blocked", ctx)
    check v.context["function"] == "connect"

  test "violation summary":
    let v = newSecurityViolation(vtTimeout, "Timeout")
    let s = v.summary()
    check "vtTimeout" in s
    check "Timeout" in s

suite "SandboxMetrics":
  test "create metrics":
    let m = newSandboxMetrics()
    check m.memoryUsed == 0
    check m.callCount == 0
    check not m.hasViolations()

  test "add violation":
    var m = newSandboxMetrics()
    m.addViolation(newSecurityViolation(vtTimeout, "test"))
    check m.hasViolations()
    check m.violations.len == 1

  test "metrics summary":
    var m = newSandboxMetrics()
    m.memoryUsed = 4096
    m.callCount = 10
    let s = m.summary()
    check "4KB" in s
    check "10 calls" in s

suite "Sandbox":
  test "create sandbox":
    let policy = restrictedPolicy()
    let sandbox = newSandbox(policy)
    check sandbox.state == ssIdle
    check not sandbox.isRunning()
    check sandbox.instance.isNone

  test "load module":
    let policy = standardPolicy()
    let sandbox = newSandbox(policy)

    let engine = newWasmEngine()
    let store = newWasmStore(engine)
    let module = newWasmModule("test")

    check sandbox.load(module, store)
    check sandbox.instance.isSome

  test "load blocked import":
    let policy = newSandboxPolicy("test",
                                  blockedImports = @["env:dangerous"])
    let sandbox = newSandbox(policy)

    let engine = newWasmEngine()
    let store = newWasmStore(engine)

    let imp = newFuncImport("env", "dangerous", newFuncSignature())
    let module = newWasmModule("test", imports = @[imp])

    check not sandbox.load(module, store)
    check sandbox.metrics.hasViolations()

  test "start and suspend":
    let sandbox = newSandbox(standardPolicy())
    let engine = newWasmEngine()
    let store = newWasmStore(engine)
    let module = newWasmModule("test")

    discard sandbox.load(module, store)
    check sandbox.start()
    check sandbox.isRunning()

    check sandbox.suspend()
    check sandbox.isSuspended()

    check sandbox.resume()
    check sandbox.isRunning()

  test "call function":
    let sandbox = newSandbox(standardPolicy())
    let engine = newWasmEngine()
    let store = newWasmStore(engine)

    let sig = newFuncSignature(@[wvtI32], @[wvtI32])
    let exports = @[newFuncExport("add", sig)]
    let module = newWasmModule("math", exports = exports)

    discard sandbox.load(module, store)
    discard sandbox.start()

    let result = sandbox.call("add", @[newI32(1)])
    check result.success

  test "call blocked export":
    # Policy allows only "public" exports, but module exports "public" and "internal"
    # The module loads (has allowed export), but calling "internal" is blocked
    let policy = newSandboxPolicy("test", allowedExports = @["public", "internal"])
    let sandbox = newSandbox(policy)

    let engine = newWasmEngine()
    let store = newWasmStore(engine)

    let sig = newFuncSignature()
    let exports = @[newFuncExport("public", sig), newFuncExport("internal", sig)]
    let module = newWasmModule("test", exports = exports)

    check sandbox.load(module, store)
    check sandbox.start()

    # Now use a policy that blocks at call time
    # We need to adjust the policy after loading
    sandbox.policy = newSandboxPolicy("test", allowedExports = @["public"])
    let result = sandbox.call("internal", @[])
    check not result.success
    check "blocked" in result.error

  test "terminate sandbox":
    let sandbox = newSandbox(standardPolicy())
    let engine = newWasmEngine()
    let store = newWasmStore(engine)
    let module = newWasmModule("test")

    discard sandbox.load(module, store)
    discard sandbox.start()

    sandbox.terminate("Test termination")
    check sandbox.isTerminated()

  test "reset sandbox":
    let sandbox = newSandbox(standardPolicy())
    let engine = newWasmEngine()
    let store = newWasmStore(engine)
    let module = newWasmModule("test")

    discard sandbox.load(module, store)
    discard sandbox.start()

    sandbox.reset()
    check sandbox.state == ssIdle
    check sandbox.instance.isNone

  test "register import handler":
    let sandbox = newSandbox(standardPolicy())

    let handler: ImportHandler = proc(m, n: string, args: seq[WasmValue]): Option[seq[WasmValue]] =
      some(@[newI32(42)])

    sandbox.registerImportHandler("env:get_value", handler)
    check sandbox.getImportHandler("env", "get_value").isSome
    check sandbox.getImportHandler("env", "other").isNone

  test "check permission":
    let sandbox = newSandbox(restrictedPolicy())

    check sandbox.checkPermission(permRead).isNone  # Allowed
    check sandbox.checkPermission(permNetwork).isSome  # Denied

  test "metrics tracking":
    let sandbox = newSandbox(standardPolicy())
    let engine = newWasmEngine()
    let store = newWasmStore(engine)

    let sig = newFuncSignature()
    let exports = @[newFuncExport("run", sig)]
    let module = newWasmModule("test", exports = exports)

    discard sandbox.load(module, store)
    discard sandbox.start()
    discard sandbox.call("run", @[])

    let metrics = sandbox.getMetrics()
    check metrics.callCount >= 1

  test "sandbox summary":
    let sandbox = newSandbox(restrictedPolicy())
    let s = sandbox.summary()
    check "restricted" in s
    check "ssIdle" in s

suite "Resource Limit Enforcement":
  test "too many exports":
    let policy = newSandboxPolicy("test",
                                  resourceLimits = newResourceLimit(maxExports = 2))
    let sandbox = newSandbox(policy)

    let engine = newWasmEngine()
    let store = newWasmStore(engine)

    let sig = newFuncSignature()
    let exports = @[
      newFuncExport("a", sig),
      newFuncExport("b", sig),
      newFuncExport("c", sig)
    ]
    let module = newWasmModule("test", exports = exports)

    check not sandbox.load(module, store)
    check sandbox.metrics.hasViolations()

  test "too many imports":
    let policy = newSandboxPolicy("test",
                                  resourceLimits = newResourceLimit(maxImports = 1))
    let sandbox = newSandbox(policy)

    let engine = newWasmEngine()
    let store = newWasmStore(engine)

    let sig = newFuncSignature()
    let imports = @[
      newFuncImport("env", "a", sig),
      newFuncImport("env", "b", sig)
    ]
    let module = newWasmModule("test", imports = imports)

    check not sandbox.load(module, store)

