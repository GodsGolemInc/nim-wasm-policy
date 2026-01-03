## Tests for UDF policy module

import unittest
import std/[options, tables, sets, times, strutils]
import ../src/wasm_policy/[runtime, sandbox, udf]

suite "UdfParameter":
  test "create parameter":
    let param = newUdfParameter("x", dtInt32)
    check param.name == "x"
    check param.dataType == dtInt32
    check not param.nullable

  test "nullable parameter":
    let param = newUdfParameter("x", dtString, nullable = true)
    check param.nullable

  test "parameter with default":
    let param = newUdfParameter("x", dtInt64, defaultValue = some("0"))
    check param.defaultValue.isSome
    check param.defaultValue.get == "0"

  test "to wasm val type":
    check dtInt32.toWasmValType() == wvtI32
    check dtInt64.toWasmValType() == wvtI64
    check dtFloat32.toWasmValType() == wvtF32
    check dtFloat64.toWasmValType() == wvtF64

suite "UdfSignature":
  test "create signature":
    let sig = newUdfSignature("add")
    check sig.name == "add"
    check sig.parameters.len == 0
    check sig.returnType == dtInt64

  test "signature with parameters":
    let params = @[
      newUdfParameter("a", dtInt32),
      newUdfParameter("b", dtInt32)
    ]
    let sig = newUdfSignature("add", params, dtInt32)
    check sig.parameters.len == 2
    check sig.returnType == dtInt32

  test "to func signature":
    let params = @[
      newUdfParameter("a", dtInt32),
      newUdfParameter("b", dtFloat64)
    ]
    let sig = newUdfSignature("calc", params, dtFloat64)
    let funcSig = sig.toFuncSignature()
    check funcSig.params.len == 2
    check funcSig.params[0] == wvtI32
    check funcSig.params[1] == wvtF64
    check funcSig.results[0] == wvtF64

  test "signature summary":
    let params = @[newUdfParameter("x", dtInt32)]
    let sig = newUdfSignature("square", params, dtInt64)
    let s = sig.summary()
    check "square" in s
    check "x" in s

suite "UdfMetadata":
  test "create metadata":
    let meta = newUdfMetadata(author = "test", version = "1.0.0")
    check meta.author == "test"
    check meta.version == "1.0.0"

  test "default metadata":
    let meta = newUdfMetadata()
    check meta.version == "1.0.0"

  test "metadata with tags":
    let meta = newUdfMetadata(tags = @["math", "utility"])
    check meta.tags.len == 2
    check "math" in meta.tags

suite "UdfDefinition":
  test "create definition":
    let sig = newUdfSignature("add")
    let def = newUdfDefinition("my_add", ukScalar, sig)
    check def.id == "my_add"
    check def.kind == ukScalar
    check def.entryPoint == "main"

  test "definition with wasm bytes":
    let sig = newUdfSignature("run")
    let bytes = @[0x00'u8, 0x61, 0x73, 0x6D]  # WASM magic
    let def = newUdfDefinition("my_func", ukScalar, sig, wasmBytes = bytes)
    check def.wasmBytes.len == 4

  test "definition summary":
    let sig = newUdfSignature("calc")
    let def = newUdfDefinition("calculator", ukScalar, sig)
    let s = def.summary()
    check "calculator" in s
    check "ukScalar" in s

suite "UdfValidationResult":
  test "valid result":
    let validationResult = newUdfValidationResult()
    check validationResult.isValid()
    check not validationResult.hasWarnings()

  test "add error":
    var validationResult = newUdfValidationResult()
    validationResult.addError("Size too large")
    check not validationResult.isValid()
    check validationResult.errors.len == 1

  test "add warning":
    var validationResult = newUdfValidationResult()
    validationResult.addWarning("Deprecated feature")
    check validationResult.isValid()
    check validationResult.hasWarnings()

suite "UdfExecutionResult":
  test "success result":
    let execResult = newUdfExecutionResult(newI32(42))
    check execResult.success
    check execResult.value.isSome

  test "error result":
    let execResult = newUdfExecutionError("Function failed")
    check not execResult.success
    check execResult.value.isNone
    check execResult.error == "Function failed"

  test "result summary":
    let execResult = newUdfExecutionResult(newI32(42))
    let s = execResult.summary()
    check "success" in s

suite "UdfStats":
  test "new stats":
    let stats = newUdfStats()
    check stats.totalCalls == 0
    check stats.successRate == 1.0  # No failures when no calls

  test "record success":
    var stats = newUdfStats()
    let execResult = newUdfExecutionResult(newI32(1))
    stats.recordExecution(execResult)
    check stats.totalCalls == 1
    check stats.successfulCalls == 1
    check stats.successRate == 1.0

  test "record failure":
    var stats = newUdfStats()
    stats.recordExecution(newUdfExecutionResult(newI32(1)))
    stats.recordExecution(newUdfExecutionError("error"))
    check stats.totalCalls == 2
    check stats.successfulCalls == 1
    check stats.failedCalls == 1
    check stats.successRate == 0.5

  test "stats summary":
    var stats = newUdfStats()
    stats.recordExecution(newUdfExecutionResult(newI32(1)))
    let s = stats.summary()
    check "1 calls" in s

suite "UdfEntry":
  test "create entry":
    let sig = newUdfSignature("test")
    let def = newUdfDefinition("test_func", ukScalar, sig)
    let entry = newUdfEntry(def)
    check entry.state == usRegistered
    check not entry.isUsable()

  test "entry states":
    let sig = newUdfSignature("test")
    let def = newUdfDefinition("test_func", ukScalar, sig)
    var entry = newUdfEntry(def)

    entry.state = usCompiled
    check entry.isUsable()

    entry.state = usActive
    check entry.isUsable()

    entry.state = usDeprecated
    check entry.isDeprecated()

  test "entry summary":
    let sig = newUdfSignature("test")
    let def = newUdfDefinition("my_udf", ukScalar, sig)
    let entry = newUdfEntry(def)
    let s = entry.summary()
    check "my_udf" in s

suite "UdfValidationPolicy":
  test "default policy":
    let policy = defaultValidationPolicy()
    check policy.maxWasmSize == 10 * 1024 * 1024
    check policy.requireEntryPoint

  test "strict policy":
    let policy = strictValidationPolicy()
    check policy.maxWasmSize == 1 * 1024 * 1024
    check policy.maxParameters == 8

  test "custom policy":
    let policy = newUdfValidationPolicy(
      maxWasmSize = 5 * 1024 * 1024,
      maxParameters = 16
    )
    check policy.maxWasmSize == 5 * 1024 * 1024
    check policy.maxParameters == 16

suite "UdfRegistry":
  test "create registry":
    let registry = newUdfRegistry()
    check registry.entries.len == 0

  test "register udf":
    let registry = newUdfRegistry()
    let sig = newUdfSignature("add")
    let def = newUdfDefinition("my_add", ukScalar, sig)

    check registry.register(def)
    check registry.exists("my_add")

  test "duplicate registration":
    let registry = newUdfRegistry()
    let sig = newUdfSignature("add")
    let def = newUdfDefinition("my_add", ukScalar, sig)

    check registry.register(def)
    check not registry.register(def)  # Duplicate

  test "get udf":
    let registry = newUdfRegistry()
    let sig = newUdfSignature("add")
    let def = newUdfDefinition("my_add", ukScalar, sig)

    discard registry.register(def)
    let entry = registry.get("my_add")
    check entry.isSome
    check entry.get.definition.id == "my_add"

  test "get nonexistent":
    let registry = newUdfRegistry()
    let entry = registry.get("nonexistent")
    check entry.isNone

  test "unregister udf":
    let registry = newUdfRegistry()
    let sig = newUdfSignature("add")
    let def = newUdfDefinition("my_add", ukScalar, sig)

    discard registry.register(def)
    check registry.unregister("my_add")
    check not registry.exists("my_add")

  test "list udfs":
    let registry = newUdfRegistry()

    let sig1 = newUdfSignature("add")
    let def1 = newUdfDefinition("add", ukScalar, sig1)
    discard registry.register(def1)

    let sig2 = newUdfSignature("sum")
    let def2 = newUdfDefinition("sum", ukAggregate, sig2)
    discard registry.register(def2)

    let all = registry.list()
    check all.len == 2

  test "list by kind":
    let registry = newUdfRegistry()

    let sig1 = newUdfSignature("add")
    let def1 = newUdfDefinition("add", ukScalar, sig1)
    discard registry.register(def1)

    let sig2 = newUdfSignature("sum")
    let def2 = newUdfDefinition("sum", ukAggregate, sig2)
    discard registry.register(def2)

    let scalars = registry.listByKind(ukScalar)
    check scalars.len == 1
    check "add" in scalars

  test "validate udf":
    let registry = newUdfRegistry()
    let params = @[newUdfParameter("x", dtInt32)]
    let sig = newUdfSignature("square", params, dtInt64)
    let def = newUdfDefinition("square", ukScalar, sig, entryPoint = "main")

    let validationResult = registry.validate(def)
    check validationResult.isValid()

  test "validate - too many parameters":
    let registry = newUdfRegistry()
    var params: seq[UdfParameter] = @[]
    for i in 0..50:
      params.add(newUdfParameter("p" & $i, dtInt32))

    let sig = newUdfSignature("many_params", params)
    let def = newUdfDefinition("many", ukScalar, sig)

    let validationResult = registry.validate(def)
    check not validationResult.isValid()

  test "validate - wasm too large":
    let registry = newUdfRegistry()
    let sig = newUdfSignature("large")
    let bytes = newSeq[byte](20 * 1024 * 1024)  # 20MB
    let def = newUdfDefinition("large", ukScalar, sig, wasmBytes = bytes)

    let validationResult = registry.validate(def)
    check not validationResult.isValid()

  test "compile udf":
    let registry = newUdfRegistry()
    let sig = newUdfSignature("run")
    let def = newUdfDefinition("my_run", ukScalar, sig)

    discard registry.register(def)
    check registry.compile("my_run")

    let entry = registry.get("my_run")
    check entry.get.state == usCompiled

  test "activate udf":
    let registry = newUdfRegistry()
    let sig = newUdfSignature("run")
    let def = newUdfDefinition("my_run", ukScalar, sig)

    discard registry.register(def)
    discard registry.compile("my_run")
    check registry.activate("my_run")

    let entry = registry.get("my_run")
    check entry.get.state == usActive

  test "deprecate udf":
    let registry = newUdfRegistry()
    let sig = newUdfSignature("old")
    let def = newUdfDefinition("old_func", ukScalar, sig)

    discard registry.register(def)
    check registry.deprecate("old_func")

    let entry = registry.get("old_func")
    check entry.get.isDeprecated()

  test "disable udf":
    let registry = newUdfRegistry()
    let sig = newUdfSignature("bad")
    let def = newUdfDefinition("bad_func", ukScalar, sig)

    discard registry.register(def)
    check registry.disable("bad_func")

    let entry = registry.get("bad_func")
    check entry.get.state == usDisabled

  test "execute udf":
    let registry = newUdfRegistry()
    let params = @[newUdfParameter("x", dtInt32)]
    let sig = newUdfSignature("square", params, dtInt32)
    let def = newUdfDefinition("square", ukScalar, sig, entryPoint = "square")

    discard registry.register(def)
    discard registry.compile("square")
    discard registry.activate("square")

    let execResult = registry.execute("square", @[newI32(5)])
    check execResult.success

  test "execute nonexistent":
    let registry = newUdfRegistry()
    let execResult = registry.execute("nonexistent", @[])
    check not execResult.success
    check "not found" in execResult.error

  test "execute disabled":
    let registry = newUdfRegistry()
    let sig = newUdfSignature("run")
    let def = newUdfDefinition("my_run", ukScalar, sig)

    discard registry.register(def)
    discard registry.disable("my_run")

    let execResult = registry.execute("my_run", @[])
    check not execResult.success
    check "not usable" in execResult.error

  test "get stats":
    let registry = newUdfRegistry()
    let sig = newUdfSignature("run")
    let def = newUdfDefinition("my_run", ukScalar, sig)

    discard registry.register(def)
    discard registry.compile("my_run")
    discard registry.activate("my_run")
    discard registry.execute("my_run", @[])

    let stats = registry.getStats("my_run")
    check stats.isSome
    check stats.get.totalCalls == 1

  test "reset stats":
    let registry = newUdfRegistry()
    let sig = newUdfSignature("run")
    let def = newUdfDefinition("my_run", ukScalar, sig)

    discard registry.register(def)
    discard registry.compile("my_run")
    discard registry.activate("my_run")
    discard registry.execute("my_run", @[])

    check registry.resetStats("my_run")

    let stats = registry.getStats("my_run")
    check stats.get.totalCalls == 0

  test "registry summary":
    let registry = newUdfRegistry()
    let sig = newUdfSignature("add")
    let def = newUdfDefinition("add", ukScalar, sig)
    discard registry.register(def)

    let s = registry.summary()
    check "1 UDFs" in s

