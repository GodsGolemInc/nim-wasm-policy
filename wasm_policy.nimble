# Package

version       = "0.0.3"
author        = "jasagiri"
description   = "WASM policy and UDF sandbox execution"
license       = "Apache-2.0"
srcDir        = "src"

# Dependencies

requires "nim >= 2.0.0"
requires "nimml_core >= 0.0.4"

# Tasks
task test, "Run tests":
  exec "nim c -r --path:../_release/nim-ml-core/src tests/test_runtime.nim"
  exec "nim c -r --path:../_release/nim-ml-core/src tests/test_sandbox.nim"
  exec "nim c -r --path:../_release/nim-ml-core/src tests/test_udf.nim"

