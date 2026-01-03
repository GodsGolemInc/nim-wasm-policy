## UDF (User-Defined Function) Policy Module
##
## Provides policy-based management and execution of user-defined functions
## with sandboxed WASM execution.

import std/[options, tables, sets, strformat, times, hashes, strutils, sequtils]
import runtime, sandbox

type
  UdfError* = object of CatchableError

  UdfKind* = enum
    ukScalar          ## Scalar function (row-level)
    ukAggregate       ## Aggregate function (group-level)
    ukWindow          ## Window function
    ukTableValued     ## Table-valued function

  DataType* = enum
    dtInt32           ## 32-bit integer
    dtInt64           ## 64-bit integer
    dtFloat32         ## 32-bit float
    dtFloat64         ## 64-bit float
    dtString          ## UTF-8 string
    dtBytes           ## Binary data
    dtBool            ## Boolean
    dtTimestamp       ## Timestamp
    dtArray           ## Array type
    dtMap             ## Map/dict type
    dtStruct          ## Struct/record type

  UdfParameter* = object
    name*: string
    dataType*: DataType
    nullable*: bool
    defaultValue*: Option[string]

  UdfSignature* = object
    name*: string
    parameters*: seq[UdfParameter]
    returnType*: DataType
    returnsNullable*: bool

  UdfMetadata* = object
    author*: string
    version*: string
    description*: string
    tags*: seq[string]
    createdAt*: Time
    updatedAt*: Time

  UdfDefinition* = object
    id*: string
    kind*: UdfKind
    signature*: UdfSignature
    metadata*: UdfMetadata
    wasmBytes*: seq[byte]
    entryPoint*: string
    policy*: SandboxPolicy

  UdfValidationResult* = object
    valid*: bool
    errors*: seq[string]
    warnings*: seq[string]

  UdfState* = enum
    usRegistered      ## Registered but not compiled
    usCompiled        ## Compiled and ready
    usActive          ## In use
    usDeprecated      ## Deprecated, still usable
    usDisabled        ## Disabled, cannot be used

  UdfExecutionResult* = object
    success*: bool
    value*: Option[WasmValue]
    error*: string
    executionTime*: Duration
    fuelUsed*: uint64

  UdfStats* = object
    totalCalls*: int
    successfulCalls*: int
    failedCalls*: int
    totalExecutionTime*: Duration
    avgExecutionTime*: Duration
    totalFuelUsed*: uint64
    lastCallTime*: Option[Time]

  UdfEntry* = object
    definition*: UdfDefinition
    state*: UdfState
    stats*: UdfStats
    sandbox*: Option[Sandbox]
    compiledModule*: Option[WasmModule]

  UdfRegistry* = ref object
    entries*: Table[string, UdfEntry]
    defaultPolicy*: SandboxPolicy
    engine*: WasmEngine
    maxCachedSandboxes*: int

  UdfValidationPolicy* = object
    maxWasmSize*: int
    allowedImports*: HashSet[string]
    blockedImports*: HashSet[string]
    requireEntryPoint*: bool
    maxParameters*: int
    allowedDataTypes*: HashSet[DataType]

# UdfParameter

proc newUdfParameter*(name: string,
                      dataType: DataType,
                      nullable: bool = false,
                      defaultValue: Option[string] = none(string)): UdfParameter =
  UdfParameter(
    name: name,
    dataType: dataType,
    nullable: nullable,
    defaultValue: defaultValue
  )

proc toWasmValType*(dt: DataType): WasmValType =
  case dt
  of dtInt32: wvtI32
  of dtInt64: wvtI64
  of dtFloat32: wvtF32
  of dtFloat64: wvtF64
  of dtString, dtBytes: wvtI32  # Pointer
  of dtBool: wvtI32
  of dtTimestamp: wvtI64
  of dtArray, dtMap, dtStruct: wvtI32  # Pointer

# UdfSignature

proc newUdfSignature*(name: string,
                      parameters: seq[UdfParameter] = @[],
                      returnType: DataType = dtInt64,
                      returnsNullable: bool = false): UdfSignature =
  UdfSignature(
    name: name,
    parameters: parameters,
    returnType: returnType,
    returnsNullable: returnsNullable
  )

proc toFuncSignature*(sig: UdfSignature): FuncSignature =
  var params: seq[WasmValType] = @[]
  for p in sig.parameters:
    params.add(p.dataType.toWasmValType())
  newFuncSignature(params, @[sig.returnType.toWasmValType()])

proc summary*(sig: UdfSignature): string =
  let params = sig.parameters.mapIt(it.name).join(", ")
  fmt"{sig.name}({params}) -> {sig.returnType}"

# UdfMetadata

proc newUdfMetadata*(author: string = "",
                     version: string = "1.0.0",
                     description: string = "",
                     tags: seq[string] = @[]): UdfMetadata =
  UdfMetadata(
    author: author,
    version: version,
    description: description,
    tags: tags,
    createdAt: getTime(),
    updatedAt: getTime()
  )

# UdfDefinition

proc newUdfDefinition*(id: string,
                       kind: UdfKind,
                       signature: UdfSignature,
                       wasmBytes: seq[byte] = @[],
                       entryPoint: string = "main",
                       metadata: UdfMetadata = newUdfMetadata(),
                       policy: SandboxPolicy = standardPolicy()): UdfDefinition =
  UdfDefinition(
    id: id,
    kind: kind,
    signature: signature,
    metadata: metadata,
    wasmBytes: wasmBytes,
    entryPoint: entryPoint,
    policy: policy
  )

proc summary*(def: UdfDefinition): string =
  fmt"UdfDefinition[{def.id}] kind={def.kind}"

# UdfValidationResult

proc newUdfValidationResult*(valid: bool = true,
                             errors: seq[string] = @[],
                             warnings: seq[string] = @[]): UdfValidationResult =
  UdfValidationResult(
    valid: valid,
    errors: errors,
    warnings: warnings
  )

proc addError*(vr: var UdfValidationResult, error: string) =
  vr.errors.add(error)
  vr.valid = false

proc addWarning*(vr: var UdfValidationResult, warning: string) =
  vr.warnings.add(warning)

proc isValid*(vr: UdfValidationResult): bool =
  vr.valid

proc hasWarnings*(vr: UdfValidationResult): bool =
  vr.warnings.len > 0

# UdfExecutionResult

proc newUdfExecutionResult*(value: WasmValue,
                            executionTime: Duration = initDuration(),
                            fuelUsed: uint64 = 0): UdfExecutionResult =
  UdfExecutionResult(
    success: true,
    value: some(value),
    error: "",
    executionTime: executionTime,
    fuelUsed: fuelUsed
  )

proc newUdfExecutionError*(error: string): UdfExecutionResult =
  UdfExecutionResult(
    success: false,
    value: none(WasmValue),
    error: error,
    executionTime: initDuration(),
    fuelUsed: 0
  )

proc summary*(execResult: UdfExecutionResult): string =
  if execResult.success:
    fmt"UdfExecutionResult: success in {execResult.executionTime.inMicroseconds}µs"
  else:
    fmt"UdfExecutionResult: error - {execResult.error}"

# UdfStats

proc newUdfStats*(): UdfStats =
  UdfStats(
    totalCalls: 0,
    successfulCalls: 0,
    failedCalls: 0,
    totalExecutionTime: initDuration(),
    avgExecutionTime: initDuration(),
    totalFuelUsed: 0,
    lastCallTime: none(Time)
  )

proc recordExecution*(stats: var UdfStats, execResult: UdfExecutionResult) =
  stats.totalCalls += 1
  if execResult.success:
    stats.successfulCalls += 1
  else:
    stats.failedCalls += 1

  stats.totalExecutionTime += execResult.executionTime
  if stats.totalCalls > 0:
    let avgMicros = stats.totalExecutionTime.inMicroseconds div stats.totalCalls
    stats.avgExecutionTime = initDuration(microseconds = avgMicros)

  stats.totalFuelUsed += execResult.fuelUsed
  stats.lastCallTime = some(getTime())

proc successRate*(stats: UdfStats): float =
  if stats.totalCalls == 0:
    return 1.0
  stats.successfulCalls.float / stats.totalCalls.float

proc summary*(stats: UdfStats): string =
  fmt"UdfStats: {stats.totalCalls} calls, {stats.successRate * 100:.1f}% success"

# UdfEntry

proc newUdfEntry*(definition: UdfDefinition,
                  state: UdfState = usRegistered): UdfEntry =
  UdfEntry(
    definition: definition,
    state: state,
    stats: newUdfStats(),
    sandbox: none(Sandbox),
    compiledModule: none(WasmModule)
  )

proc isUsable*(entry: UdfEntry): bool =
  entry.state in {usCompiled, usActive}

proc isDeprecated*(entry: UdfEntry): bool =
  entry.state == usDeprecated

proc summary*(entry: UdfEntry): string =
  fmt"UdfEntry[{entry.definition.id}] state={entry.state}"

# UdfValidationPolicy

proc newUdfValidationPolicy*(maxWasmSize: int = 10 * 1024 * 1024,
                             allowedImports: openArray[string] = [],
                             blockedImports: openArray[string] = [],
                             requireEntryPoint: bool = true,
                             maxParameters: int = 32,
                             allowedDataTypes: openArray[DataType] = []): UdfValidationPolicy =
  var types: HashSet[DataType]
  if allowedDataTypes.len == 0:
    # Allow all by default
    for dt in DataType:
      types.incl(dt)
  else:
    for dt in allowedDataTypes:
      types.incl(dt)

  UdfValidationPolicy(
    maxWasmSize: maxWasmSize,
    allowedImports: toHashSet(allowedImports),
    blockedImports: toHashSet(blockedImports),
    requireEntryPoint: requireEntryPoint,
    maxParameters: maxParameters,
    allowedDataTypes: types
  )

proc defaultValidationPolicy*(): UdfValidationPolicy =
  newUdfValidationPolicy()

proc strictValidationPolicy*(): UdfValidationPolicy =
  newUdfValidationPolicy(
    maxWasmSize = 1 * 1024 * 1024,  # 1MB
    blockedImports = @["wasi_snapshot_preview1:*"],
    maxParameters = 8,
    allowedDataTypes = @[dtInt32, dtInt64, dtFloat32, dtFloat64, dtBool]
  )

# UdfRegistry

proc newUdfRegistry*(defaultPolicy: SandboxPolicy = standardPolicy(),
                     engine: WasmEngine = newWasmEngine(),
                     maxCachedSandboxes: int = 100): UdfRegistry =
  UdfRegistry(
    entries: initTable[string, UdfEntry](),
    defaultPolicy: defaultPolicy,
    engine: engine,
    maxCachedSandboxes: maxCachedSandboxes
  )

proc register*(registry: UdfRegistry,
               definition: UdfDefinition): bool =
  ## Register a new UDF
  if definition.id in registry.entries:
    return false

  registry.entries[definition.id] = newUdfEntry(definition)
  true

proc get*(registry: UdfRegistry, id: string): Option[UdfEntry] =
  if id in registry.entries:
    some(registry.entries[id])
  else:
    none(UdfEntry)

proc exists*(registry: UdfRegistry, id: string): bool =
  id in registry.entries

proc unregister*(registry: UdfRegistry, id: string): bool =
  if id notin registry.entries:
    return false
  registry.entries.del(id)
  true

proc list*(registry: UdfRegistry): seq[string] =
  result = @[]
  for id in registry.entries.keys:
    result.add(id)

proc listByKind*(registry: UdfRegistry, kind: UdfKind): seq[string] =
  result = @[]
  for id, entry in registry.entries:
    if entry.definition.kind == kind:
      result.add(id)

proc listByState*(registry: UdfRegistry, state: UdfState): seq[string] =
  result = @[]
  for id, entry in registry.entries:
    if entry.state == state:
      result.add(id)

proc validate*(registry: UdfRegistry,
               definition: UdfDefinition,
               validationPolicy: UdfValidationPolicy = defaultValidationPolicy()): UdfValidationResult =
  ## Validate a UDF definition before registration
  var validationResult = newUdfValidationResult()

  # Check WASM size
  if definition.wasmBytes.len > validationPolicy.maxWasmSize:
    validationResult.addError(fmt"WASM size {definition.wasmBytes.len} exceeds max {validationPolicy.maxWasmSize}")

  # Check parameter count
  if definition.signature.parameters.len > validationPolicy.maxParameters:
    validationResult.addError(fmt"Too many parameters: {definition.signature.parameters.len} > {validationPolicy.maxParameters}")

  # Check data types
  for param in definition.signature.parameters:
    if param.dataType notin validationPolicy.allowedDataTypes:
      validationResult.addError(fmt"Data type {param.dataType} not allowed for parameter {param.name}")

  if definition.signature.returnType notin validationPolicy.allowedDataTypes:
    validationResult.addError(fmt"Return type {definition.signature.returnType} not allowed")

  # Check entry point
  if validationPolicy.requireEntryPoint and definition.entryPoint.len == 0:
    validationResult.addError("Entry point is required")

  validationResult

proc compile*(registry: UdfRegistry, id: string): bool =
  ## Compile a registered UDF
  if id notin registry.entries:
    return false

  var entry = registry.entries[id]
  if entry.state != usRegistered:
    return entry.state == usCompiled  # Already compiled

  let sig = entry.definition.signature.toFuncSignature()
  let exports = @[newFuncExport(entry.definition.entryPoint, sig)]
  let module = newWasmModule(id,
                             wasmBytes = entry.definition.wasmBytes,
                             exports = exports)
  module.markCompiled()

  entry.compiledModule = some(module)
  entry.state = usCompiled
  registry.entries[id] = entry
  true

proc activate*(registry: UdfRegistry, id: string): bool =
  ## Activate a compiled UDF
  if id notin registry.entries:
    return false

  var entry = registry.entries[id]
  if entry.state != usCompiled:
    return false

  entry.state = usActive
  registry.entries[id] = entry
  true

proc deprecate*(registry: UdfRegistry, id: string): bool =
  ## Mark a UDF as deprecated
  if id notin registry.entries:
    return false

  var entry = registry.entries[id]
  entry.state = usDeprecated
  registry.entries[id] = entry
  true

proc disable*(registry: UdfRegistry, id: string): bool =
  ## Disable a UDF
  if id notin registry.entries:
    return false

  var entry = registry.entries[id]
  entry.state = usDisabled
  registry.entries[id] = entry
  true

proc execute*(registry: UdfRegistry,
              id: string,
              args: seq[WasmValue]): UdfExecutionResult =
  ## Execute a UDF with given arguments
  let entryOpt = registry.get(id)
  if entryOpt.isNone:
    return newUdfExecutionError(fmt"UDF '{id}' not found")

  var entry = entryOpt.get
  if not entry.isUsable():
    return newUdfExecutionError(fmt"UDF '{id}' is not usable (state={entry.state})")

  if entry.compiledModule.isNone:
    return newUdfExecutionError(fmt"UDF '{id}' is not compiled")

  let startTime = getTime()

  # Create or reuse sandbox
  let sandbox = if entry.sandbox.isSome:
    entry.sandbox.get
  else:
    let s = newSandbox(entry.definition.policy)
    let store = newWasmStore(registry.engine)
    if not s.load(entry.compiledModule.get, store):
      return newUdfExecutionError("Failed to load module in sandbox")
    if not s.start():
      return newUdfExecutionError("Failed to start sandbox")
    entry.sandbox = some(s)
    registry.entries[id] = entry
    s

  # Execute
  let callResult = sandbox.call(entry.definition.entryPoint, args)
  let executionTime = getTime() - startTime

  # Record stats
  entry = registry.entries[id]
  var execResult: UdfExecutionResult

  if callResult.success:
    let value = if callResult.values.len > 0:
      callResult.values[0]
    else:
      newI64(0)  # Default return
    execResult = newUdfExecutionResult(value, executionTime, callResult.fuelUsed)
  else:
    execResult = newUdfExecutionError(callResult.error)
    execResult.executionTime = executionTime

  entry.stats.recordExecution(execResult)
  registry.entries[id] = entry

  execResult

proc getStats*(registry: UdfRegistry, id: string): Option[UdfStats] =
  let entry = registry.get(id)
  if entry.isNone:
    none(UdfStats)
  else:
    some(entry.get.stats)

proc resetStats*(registry: UdfRegistry, id: string): bool =
  if id notin registry.entries:
    return false
  registry.entries[id].stats = newUdfStats()
  true

proc summary*(registry: UdfRegistry): string =
  var total = 0
  var active = 0
  for id, entry in registry.entries:
    total += 1
    if entry.state == usActive:
      active += 1
  fmt"UdfRegistry: {total} UDFs, {active} active"

