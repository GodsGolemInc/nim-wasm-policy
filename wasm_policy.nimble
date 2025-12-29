# Package

version       = "0.0.2"
author        = "jasagiri"
description   = "WASM policy and UDF sandbox execution"
license       = "MIT"
srcDir        = "src"

# Dependencies

requires "nim >= 2.0.0"
requires "nimml_core >= 0.0.4"

# Tasks
task test, "Run tests":
  exec "nim c -r --path:../nim-ml-core/src tests/test_runtime.nim"
  exec "nim c -r --path:../nim-ml-core/src tests/test_sandbox.nim"

