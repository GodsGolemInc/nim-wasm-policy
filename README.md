# nim-wasm-policy

WASM policy and UDF sandbox execution for Nim.

## Overview

nim-wasm-policy provides secure sandboxed execution for user-defined functions:

- **WASM Runtime** - WebAssembly runtime abstractions
- **Sandbox** - Capability-based security with resource limits
- **UDF Management** - User-defined function registry and execution

## Installation

```bash
nimble install wasm_policy
```

## Modules

| Module | Description | Tests |
|--------|-------------|-------|
| runtime | WASM types, values, memory management | 44 |
| sandbox | Capability-based security, resource limits | 43 |
| udf | UDF registry, validation, execution | 51 |

**Total: 138 tests passing**

## Usage

### WASM Runtime

```nim
import wasm_policy

# Create engine with configuration
let config = newWasmConfig(
  maxMemory = 64 * 1024 * 1024,  # 64MB
  enableSIMD = true,
  fuelLimit = some(1_000_000'u64)
)
let engine = newWasmEngine(config)

# Create store with fuel metering
let store = newWasmStore(engine)

# Load module
let module = newWasmModule("my_module", wasmBytes)

# Create instance
let instance = newWasmInstance(module, store)

# Call function
let result = instance.call("process", @[newI32(42)])
```

### Sandbox

```nim
# Create sandbox with restricted policy
let policy = restrictedPolicy()
let sandbox = newSandbox(policy)

# Load module with security checks
sandbox.load(wasmBytes)

# Execute with resource limits
let result = sandbox.call("compute", @[newF32(3.14)])
check result.success
check result.fuelUsed < 10000
```

### UDF Management

```nim
# Create UDF registry
let registry = newUdfRegistry()

# Define UDF signature
let sig = UdfSignature(
  params: @[UdfParameter(name: "x", dataType: dtFloat32)],
  returnType: dtFloat32
)

# Register UDF
let udf = UdfDefinition(
  name: "my_udf",
  kind: ukScalar,
  signature: sig,
  wasmBytes: wasmBytes
)
registry.register(udf)

# Compile and activate
registry.compile("my_udf")
registry.activate("my_udf")

# Execute
let result = registry.execute("my_udf", @[newF32(2.0)])
```

## Security Features

- **Capability-based permissions**: Read, Write, Network, Env, Clock, Random
- **Resource limits**: Memory, CPU time, fuel, call depth
- **Import/export blocking**: Whitelist allowed WASM imports
- **Sandboxed memory**: Isolated linear memory per instance

## License

Apache-2.0
