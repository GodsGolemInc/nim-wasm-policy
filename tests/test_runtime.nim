## Tests for WASM runtime module

import unittest
import std/[options, tables, strutils]
import ../src/wasm_policy/runtime

suite "WasmValue":
  test "create i32":
    let v = newI32(42)
    check v.kind == wvtI32
    check v.toInt32() == 42

  test "create i64":
    let v = newI64(9999999999'i64)
    check v.kind == wvtI64
    check v.toInt64() == 9999999999'i64

  test "create f32":
    let v = newF32(3.14'f32)
    check v.kind == wvtF32
    check v.toFloat32() == 3.14'f32

  test "create f64":
    let v = newF64(3.14159265359)
    check v.kind == wvtF64
    check v.toFloat64() == 3.14159265359

  test "type mismatch error":
    let v = newI32(42)
    expect(WasmError):
      discard v.toInt64()

suite "FuncSignature":
  test "create signature":
    let sig = newFuncSignature(@[wvtI32, wvtI32], @[wvtI32])
    check sig.params.len == 2
    check sig.results.len == 1

  test "empty signature":
    let sig = newFuncSignature()
    check sig.params.len == 0
    check sig.results.len == 0

  test "matches - correct":
    let sig = newFuncSignature(@[wvtI32, wvtF32], @[wvtI64])
    let args = @[newI32(1), newF32(2.0)]
    check sig.matches(args)

  test "matches - wrong count":
    let sig = newFuncSignature(@[wvtI32, wvtI32], @[])
    let args = @[newI32(1)]
    check not sig.matches(args)

  test "matches - wrong type":
    let sig = newFuncSignature(@[wvtI32], @[])
    let args = @[newF64(1.0)]
    check not sig.matches(args)

  test "signature summary":
    let sig = newFuncSignature(@[wvtI32, wvtF32], @[wvtI64])
    let s = sig.summary()
    check "wvtI32" in s
    check "wvtI64" in s

suite "WasmExport":
  test "create func export":
    let sig = newFuncSignature(@[wvtI32], @[wvtI32])
    let exp = newFuncExport("add", sig)
    check exp.name == "add"
    check exp.kind == ekFunc
    check exp.signature.isSome

  test "create memory export":
    let exp = newMemoryExport("memory")
    check exp.name == "memory"
    check exp.kind == ekMemory

suite "WasmImport":
  test "create func import":
    let sig = newFuncSignature(@[], @[wvtI64])
    let imp = newFuncImport("env", "get_time", sig)
    check imp.moduleName == "env"
    check imp.name == "get_time"
    check imp.kind == ekFunc

suite "WasmConfig":
  test "default config":
    let config = defaultConfig()
    check config.maxMemory == 64'u64 * 1024 * 1024
    check not config.enableSIMD
    check not config.enableThreads

  test "restricted config":
    let config = restrictedConfig()
    check config.maxMemory == 16'u64 * 1024 * 1024
    check config.fuelLimit.isSome

  test "custom config":
    let config = newWasmConfig(
      maxMemory = 128'u64 * 1024 * 1024,
      enableSIMD = true,
      fuelLimit = some(1000000'u64)
    )
    check config.maxMemory == 128'u64 * 1024 * 1024
    check config.enableSIMD
    check config.fuelLimit.get == 1000000'u64

  test "config summary":
    let config = defaultConfig()
    let s = config.summary()
    check "64MB" in s

suite "WasmEngine":
  test "create engine":
    let engine = newWasmEngine()
    check engine.isActive()
    check engine.modules.len == 0

  test "create with config":
    let config = restrictedConfig()
    let engine = newWasmEngine(config)
    check engine.config.maxMemory == 16'u64 * 1024 * 1024

  test "shutdown engine":
    let engine = newWasmEngine()
    check engine.isActive()
    engine.shutdown()
    check not engine.isActive()

  test "engine summary":
    let engine = newWasmEngine()
    let s = engine.summary()
    check "modules=0" in s
    check "active=true" in s

suite "WasmStore":
  test "create store":
    let engine = newWasmEngine()
    let store = newWasmStore(engine)
    check store.engine == engine

  test "fuel management":
    let config = newWasmConfig(fuelLimit = some(1000'u64))
    let engine = newWasmEngine(config)
    let store = newWasmStore(engine)

    check store.getFuel() == 1000'u64
    store.setFuel(500)
    check store.getFuel() == 500'u64

  test "consume fuel":
    let config = newWasmConfig(fuelLimit = some(100'u64))
    let engine = newWasmEngine(config)
    let store = newWasmStore(engine)

    check store.consumeFuel(30)
    check store.getFuel() == 70'u64
    check store.consumeFuel(70)
    check store.getFuel() == 0'u64
    check not store.consumeFuel(1)  # Out of fuel

  test "reset fuel":
    let config = newWasmConfig(fuelLimit = some(100'u64))
    let engine = newWasmEngine(config)
    let store = newWasmStore(engine)

    discard store.consumeFuel(50)
    store.resetFuel()
    check store.getFuel() == 100'u64

suite "WasmModule":
  test "create module":
    let module = newWasmModule("test_module")
    check module.name == "test_module"
    check module.exports.len == 0
    check not module.compiled

  test "module with exports":
    let sig = newFuncSignature(@[wvtI32], @[wvtI32])
    let exports = @[newFuncExport("add", sig)]
    let module = newWasmModule("math", exports = exports)
    check module.exports.len == 1

  test "get export":
    let sig = newFuncSignature(@[wvtI32], @[wvtI32])
    let exports = @[
      newFuncExport("add", sig),
      newFuncExport("sub", sig)
    ]
    let module = newWasmModule("math", exports = exports)

    check module.getExport("add").isSome
    check module.getExport("mul").isNone
    check module.hasExport("sub")
    check not module.hasExport("div")

  test "mark compiled":
    let module = newWasmModule("test")
    check not module.compiled
    module.markCompiled()
    check module.compiled

  test "module summary":
    let sig = newFuncSignature()
    let module = newWasmModule("test", exports = @[newFuncExport("run", sig)])
    let s = module.summary()
    check "test" in s
    check "exports=1" in s

suite "WasmInstance":
  test "create instance":
    let engine = newWasmEngine()
    let store = newWasmStore(engine)
    let module = newWasmModule("test")
    let instance = newWasmInstance(module, store)

    check instance.active
    check instance.getMemorySize() == 64 * 1024

  test "custom memory size":
    let engine = newWasmEngine()
    let store = newWasmStore(engine)
    let module = newWasmModule("test")
    let instance = newWasmInstance(module, store, memorySize = 1024)

    check instance.getMemorySize() == 1024

  test "read write memory":
    let engine = newWasmEngine()
    let store = newWasmStore(engine)
    let module = newWasmModule("test")
    let instance = newWasmInstance(module, store, memorySize = 1024)

    instance.writeMemory(0, @[1'u8, 2, 3, 4])
    let data = instance.readMemory(0, 4)
    check data == @[1'u8, 2, 3, 4]

  test "memory out of bounds":
    let engine = newWasmEngine()
    let store = newWasmStore(engine)
    let module = newWasmModule("test")
    let instance = newWasmInstance(module, store, memorySize = 100)

    expect(WasmError):
      discard instance.readMemory(90, 20)

  test "grow memory":
    let engine = newWasmEngine()
    let store = newWasmStore(engine)
    let module = newWasmModule("test")
    let instance = newWasmInstance(module, store, memorySize = 65536)

    let initialSize = instance.getMemorySize()
    check instance.growMemory(1)  # Grow by 1 page (64KB)
    check instance.getMemorySize() == initialSize + 65536

  test "grow memory limit":
    let config = newWasmConfig(maxMemory = 128 * 1024)  # 128KB max
    let engine = newWasmEngine(config)
    let store = newWasmStore(engine)
    let module = newWasmModule("test")
    let instance = newWasmInstance(module, store, memorySize = 65536)

    check instance.growMemory(1)  # Should work (128KB total)
    check not instance.growMemory(1)  # Should fail (would exceed limit)

  test "instance summary":
    let engine = newWasmEngine()
    let store = newWasmStore(engine)
    let module = newWasmModule("mymod")
    let instance = newWasmInstance(module, store)
    let s = instance.summary()
    check "mymod" in s
    check "active=true" in s

suite "CallResult":
  test "success result":
    let result = newCallResult(@[newI32(42)], 100'u64)
    check result.success
    check result.values.len == 1
    check result.fuelUsed == 100'u64

  test "error result":
    let result = newCallError("Function not found")
    check not result.success
    check result.error == "Function not found"

suite "Function Call":
  test "call function - not found":
    let engine = newWasmEngine()
    let store = newWasmStore(engine)
    let module = newWasmModule("test")
    let instance = newWasmInstance(module, store)

    let result = instance.call("nonexistent", @[])
    check not result.success
    check "not found" in result.error

  test "call function - exists":
    let engine = newWasmEngine()
    let store = newWasmStore(engine)

    let sig = newFuncSignature(@[wvtI32, wvtI32], @[wvtI32])
    let exports = @[newFuncExport("add", sig)]
    let module = newWasmModule("math", exports = exports)

    let instance = newWasmInstance(module, store)
    let result = instance.call("add", @[newI32(1), newI32(2)])
    check result.success

  test "call function - type mismatch":
    let engine = newWasmEngine()
    let store = newWasmStore(engine)

    let sig = newFuncSignature(@[wvtI32], @[wvtI32])
    let exports = @[newFuncExport("func", sig)]
    let module = newWasmModule("test", exports = exports)

    let instance = newWasmInstance(module, store)
    let result = instance.call("func", @[newF64(1.0)])  # Wrong type
    check not result.success
    check "mismatch" in result.error

  test "call function - out of fuel":
    let config = newWasmConfig(fuelLimit = some(50'u64))
    let engine = newWasmEngine(config)
    let store = newWasmStore(engine)

    let sig = newFuncSignature()
    let exports = @[newFuncExport("run", sig)]
    let module = newWasmModule("test", exports = exports)

    let instance = newWasmInstance(module, store)
    let result = instance.call("run", @[])
    check not result.success
    check "fuel" in result.error

