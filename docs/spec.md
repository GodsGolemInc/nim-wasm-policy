# nim-wasm-policy Specification

## Overview

WASM Policy/UDF Sandboxを提供する。
ルール、ポリシー、ユーザー定義関数をWASMサンドボックス内で安全に実行。

---

## Module Structure

```
nim-wasm-policy/
├── src/
│   ├── wasm_policy.nim          # エントリポイント
│   └── wasm_policy/
│       ├── runtime.nim          # WASM runtime wrapper
│       ├── sandbox.nim          # サンドボックス実行
│       └── modules.nim          # Policy/UDFモジュール管理
└── wasm_policy.nimble
```

---

## 1. Runtime Module (`wasm_policy/runtime.nim`)

### Purpose

WASMランタイム（wasmtime/wasmer）のラッパー。

### Types

```nim
type
  WasmEngine* = ref object
    handle*: pointer          # wasmtime_engine_t*
    config*: WasmConfig

  WasmConfig* = object
    maxMemory*: uint64        # Max memory in bytes
    maxTableElements*: int
    maxInstances*: int
    enableSIMD*: bool
    enableThreads*: bool
    fuelLimit*: Option[uint64]  # For metering

  WasmStore* = ref object
    handle*: pointer          # wasmtime_store_t*
    engine*: WasmEngine
    data*: pointer            # User data

  WasmModule* = ref object
    handle*: pointer          # wasmtime_module_t*
    name*: string
    exports*: seq[WasmExport]
    imports*: seq[WasmImport]

  WasmInstance* = ref object
    handle*: pointer          # wasmtime_instance_t*
    module*: WasmModule
    store*: WasmStore

  WasmExport* = object
    name*: string
    kind*: ExportKind
    signature*: Option[FuncSignature]

  WasmImport* = object
    module*: string
    name*: string
    kind*: ExportKind
    signature*: Option[FuncSignature]

  ExportKind* = enum
    ekFunc, ekGlobal, ekTable, ekMemory

  FuncSignature* = object
    params*: seq[WasmValType]
    results*: seq[WasmValType]

  WasmValType* = enum
    wvtI32, wvtI64, wvtF32, wvtF64, wvtExternRef, wvtFuncRef

  WasmValue* = object
    case kind*: WasmValType
    of wvtI32: i32*: int32
    of wvtI64: i64*: int64
    of wvtF32: f32*: float32
    of wvtF64: f64*: float64
    of wvtExternRef, wvtFuncRef: ref*: pointer
```

### API

```nim
# Engine
proc newWasmEngine*(config: WasmConfig = WasmConfig()): WasmEngine
proc shutdown*(e: WasmEngine): void

# Store
proc newWasmStore*(engine: WasmEngine): WasmStore
proc setFuel*(store: WasmStore, fuel: uint64): void
proc getFuel*(store: WasmStore): uint64

# Module
proc compileModule*(engine: WasmEngine, name: string,
                    wasm: openArray[byte]): WasmModule
proc compileWat*(engine: WasmEngine, name: string,
                 wat: string): WasmModule
proc getExports*(module: WasmModule): seq[WasmExport]
proc getImports*(module: WasmModule): seq[WasmImport]

# Instance
proc instantiate*(store: WasmStore, module: WasmModule,
                  imports: Table[string, WasmValue]): WasmInstance
proc getExport*(instance: WasmInstance, name: string): Option[WasmValue]

# Function calls
proc call*(instance: WasmInstance, funcName: string,
           args: seq[WasmValue]): seq[WasmValue]
proc callTyped*[T](instance: WasmInstance, funcName: string,
                   args: varargs[WasmValue]): T

# Memory access
proc getMemory*(instance: WasmInstance): ptr UncheckedArray[byte]
proc getMemorySize*(instance: WasmInstance): int
proc readMemory*(instance: WasmInstance, offset, length: int): seq[byte]
proc writeMemory*(instance: WasmInstance, offset: int, data: openArray[byte]): void
```

---

## 2. Sandbox Module (`wasm_policy/sandbox.nim`)

### Purpose

安全なサンドボックス実行環境。リソース制限とタイムアウト。

### Types

```nim
type
  SandboxConfig* = object
    maxMemory*: uint64        # Max memory (default: 64MB)
    maxExecutionTime*: Duration
    maxFuel*: uint64          # Instruction limit
    allowedImports*: seq[string]
    deniedImports*: seq[string]
    enableNetworking*: bool
    enableFileAccess*: bool
    workDir*: Option[string]

  Sandbox* = ref object
    engine*: WasmEngine
    store*: WasmStore
    config*: SandboxConfig
    hostFunctions*: Table[string, HostFunction]
    instances*: Table[string, WasmInstance]

  HostFunction* = object
    name*: string
    signature*: FuncSignature
    callback*: proc(args: seq[WasmValue]): seq[WasmValue]

  SandboxResult*[T] = object
    case success*: bool
    of true:
      value*: T
      fuelUsed*: uint64
      duration*: Duration
    of false:
      error*: SandboxError

  SandboxError* = object
    kind*: SandboxErrorKind
    message*: string
    details*: string

  SandboxErrorKind* = enum
    sekCompileError
    sekLinkError
    sekTrap             # WASM trap (div by zero, out of bounds, etc.)
    sekTimeout
    sekOutOfFuel
    sekOutOfMemory
    sekImportDenied
```

### API

```nim
proc newSandbox*(config: SandboxConfig = SandboxConfig()): Sandbox

# Host functions
proc registerHostFunction*(sb: Sandbox, name: string,
                           signature: FuncSignature,
                           callback: proc(args: seq[WasmValue]): seq[WasmValue]): void

proc registerHostFunctions*(sb: Sandbox, fns: Table[string, HostFunction]): void

# Module loading
proc loadModule*(sb: Sandbox, name: string,
                 wasm: openArray[byte]): SandboxResult[void]

proc loadModuleFromFile*(sb: Sandbox, name, path: string): SandboxResult[void]

proc unloadModule*(sb: Sandbox, name: string): void

# Execution
proc run*[T](sb: Sandbox, moduleName, funcName: string,
             args: seq[WasmValue]): SandboxResult[T]

proc runWithTimeout*[T](sb: Sandbox, moduleName, funcName: string,
                        args: seq[WasmValue],
                        timeout: Duration): SandboxResult[T]

# Resource monitoring
proc getMemoryUsage*(sb: Sandbox, moduleName: string): uint64
proc getTotalMemoryUsage*(sb: Sandbox): uint64
proc resetFuel*(sb: Sandbox, moduleName: string): void

# Cleanup
proc reset*(sb: Sandbox): void
proc shutdown*(sb: Sandbox): void
```

### Predefined Host Functions

```nim
# Logging
proc hostLog*(args: seq[WasmValue]): seq[WasmValue]
  ## (log_level: i32, message_ptr: i32, message_len: i32) -> ()

# Time
proc hostNow*(args: seq[WasmValue]): seq[WasmValue]
  ## () -> i64 (milliseconds since epoch)

# Random
proc hostRandom*(args: seq[WasmValue]): seq[WasmValue]
  ## () -> f64 (0.0 to 1.0)

# JSON
proc hostJsonParse*(args: seq[WasmValue]): seq[WasmValue]
  ## (json_ptr: i32, json_len: i32) -> i32 (handle)

proc hostJsonStringify*(args: seq[WasmValue]): seq[WasmValue]
  ## (handle: i32) -> (ptr: i32, len: i32)

proc defaultHostFunctions*(): Table[string, HostFunction]
```

---

## 3. Modules Module (`wasm_policy/modules.nim`)

### Purpose

Policy/UDFモジュールの管理と実行。

### Types

```nim
type
  PolicyModule* = object
    name*: string
    version*: string
    wasmBytes*: seq[byte]
    metadata*: Table[string, string]
    inputSchema*: JsonSchema
    outputSchema*: JsonSchema
    createdAt*: Time

  JsonSchema* = object
    schemaType*: string       # "object", "array", etc.
    properties*: Table[string, JsonSchema]
    required*: seq[string]

  PolicyRegistry* = ref object
    modules*: Table[string, PolicyModule]
    sandbox*: Sandbox

  PolicyInput* = object
    data*: JsonNode
    context*: Table[string, JsonNode]

  PolicyOutput* = object
    result*: JsonNode
    logs*: seq[string]
    metrics*: Table[string, float]

  # Specific policy types
  ShardPlanPolicy* = object
    module*: PolicyModule

  GraphOptPolicy* = object
    module*: PolicyModule

  SchedulingPolicy* = object
    module*: PolicyModule

  ValidationPolicy* = object
    module*: PolicyModule
```

### API

```nim
proc newPolicyRegistry*(sandbox: Sandbox): PolicyRegistry

# Module management
proc register*(pr: PolicyRegistry, module: PolicyModule): void
proc unregister*(pr: PolicyRegistry, name: string): void
proc get*(pr: PolicyRegistry, name: string): Option[PolicyModule]
proc list*(pr: PolicyRegistry): seq[PolicyModule]

# Validation
proc validateInput*(module: PolicyModule, input: JsonNode): bool
proc validateOutput*(module: PolicyModule, output: JsonNode): bool

# Execution
proc run*(pr: PolicyRegistry, moduleName: string,
          input: PolicyInput): SandboxResult[PolicyOutput]

proc runBatch*(pr: PolicyRegistry, moduleName: string,
               inputs: seq[PolicyInput]): seq[SandboxResult[PolicyOutput]]

# Specific policies
proc planSharding*(pr: PolicyRegistry, policyName: string,
                   model: Graph, worldSize: int): SandboxResult[ShardSpec]

proc optimizeGraph*(pr: PolicyRegistry, policyName: string,
                    graph: Graph): SandboxResult[Graph]

proc scheduleTask*(pr: PolicyRegistry, policyName: string,
                   task: MLTask, workers: seq[WorkerState]): SandboxResult[string]

proc validateData*(pr: PolicyRegistry, policyName: string,
                   data: TensorRef): SandboxResult[bool]
```

### Policy Interface (WASM側)

```rust
// policies must export these functions

// Required: Main entry point
#[no_mangle]
pub extern "C" fn run(input_ptr: *const u8, input_len: usize) -> *const u8;

// Optional: Initialization
#[no_mangle]
pub extern "C" fn init() -> i32;

// Optional: Cleanup
#[no_mangle]
pub extern "C" fn cleanup();

// Memory management (required)
#[no_mangle]
pub extern "C" fn alloc(size: usize) -> *mut u8;

#[no_mangle]
pub extern "C" fn dealloc(ptr: *mut u8, size: usize);
```

---

## Dependencies

```nim
# wasm_policy.nimble
requires "nim >= 2.0.0"
requires "nimml_core >= 0.1.0"
# wasmtime or wasmer bindings
```

---

## Error Handling

```nim
type
  WasmPolicyError* = object of CatchableError

  CompileError* = object of WasmPolicyError
  LinkError* = object of WasmPolicyError
  TrapError* = object of WasmPolicyError
  TimeoutError* = object of WasmPolicyError
  ResourceLimitError* = object of WasmPolicyError
  ValidationError* = object of WasmPolicyError
```

---

## Usage Example

```nim
import wasm_policy
import nimml_core

# Create sandbox with resource limits
let config = SandboxConfig(
  maxMemory: 64 * 1024 * 1024,  # 64MB
  maxExecutionTime: initDuration(seconds = 10),
  maxFuel: 1_000_000_000,
  enableNetworking: false,
  enableFileAccess: false
)

let sandbox = newSandbox(config)

# Register host functions
sandbox.registerHostFunctions(defaultHostFunctions())

# Custom host function for ML operations
sandbox.registerHostFunction(
  "get_tensor_shape",
  FuncSignature(params: @[wvtI32], results: @[wvtI32, wvtI32]),
  proc(args: seq[WasmValue]): seq[WasmValue] =
    let tensorId = args[0].i32
    let shape = getTensorShape(tensorId)
    @[WasmValue(kind: wvtI32, i32: shape[0].int32),
      WasmValue(kind: wvtI32, i32: shape[1].int32)]
)

# Create policy registry
let registry = newPolicyRegistry(sandbox)

# Load sharding policy
let shardPolicyWasm = readFile("policies/shard_planner.wasm")
registry.register(PolicyModule(
  name: "shard_planner",
  version: "1.0.0",
  wasmBytes: cast[seq[byte]](shardPolicyWasm),
  inputSchema: JsonSchema(schemaType: "object"),
  outputSchema: JsonSchema(schemaType: "object")
))

# Run sharding policy
let input = PolicyInput(
  data: %*{
    "model_size": 1_000_000_000,
    "layer_sizes": [1000, 2000, 1000],
    "world_size": 4
  },
  context: initTable[string, JsonNode]()
)

let result = registry.run("shard_planner", input)
case result.success
of true:
  echo "Sharding plan: ", result.value.result
  echo "Fuel used: ", result.fuelUsed
of false:
  echo "Error: ", result.error.message

# Plan sharding for model
let graph = buildModelGraph()
let shardResult = registry.planSharding("shard_planner", graph, worldSize = 4)
if shardResult.success:
  let shardSpec = shardResult.value
  echo "Shard dimension: ", shardSpec.dimension
  echo "Total shards: ", shardSpec.totalShards
```
