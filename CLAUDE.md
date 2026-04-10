# CLAUDE.md — npifuzz developer guide

## Build

```bash
# Base build (no scripting)
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build

# With Python 3 bindings
cmake -B build -DNPIFUZZ_BUILD_PYTHON=ON
cmake --build build

# With Lua bindings
cmake -B build -DNPIFUZZ_BUILD_LUA=ON
cmake --build build

# Both scripting backends
cmake -B build -DNPIFUZZ_BUILD_PYTHON=ON -DNPIFUZZ_BUILD_LUA=ON
cmake --build build
```

The CUDD submodule lives in `external/cudd/` and is built automatically by CMake. It does not need a separate setup step.

## Prerequisites

- CMake ≥ 3.14
- GCC or Clang (C11)
- libpcap development headers (`libpcap-dev`)
- Optional: `python3-dev` (for `-DNPIFUZZ_BUILD_PYTHON=ON`)
- Optional: `liblua5.4-dev` or `liblua5.3-dev` (for `-DNPIFUZZ_BUILD_LUA=ON`)

Initialize the submodule if you cloned without `--recursive`:
```bash
git submodule update --init --recursive
```

## Project layout

```
npifuzz/
├── CMakeLists.txt          — top-level CMake build
├── config.h.in             — CMake template for config.h
├── external/cudd/          — CUDD BDD library submodule (CMake)
├── approx/                 — BDD approximation algorithms
│   ├── antiunify.c/h       — anti-unification of equivalence lists
│   ├── equiv.c/h           — BDD equivalence class computation
│   ├── list.c/h            — equivalence list data structure
│   ├── lookup.c/h          — variable lookup / hash table
│   └── shortest-primes.c/h — shortest-path prime widening
├── common.c/h              — utility: fatal/warning/timing
├── console.c/h             — circular-buffer log handler
├── db.c/h                  — DB_Manager: BDD database lifecycle, I/O, reorder
├── net.c/h                 — packet list, pcap I/O, raw send/capture
├── pcap.c                  — datalink header length mapping
├── process.c/h             — process priority (setpriority wrapper)
├── stats.h                 — timeval statistics struct
├── py-handler.c/h          — Python 3 scripting bindings
├── lua-handler.c/h         — Lua 5.x scripting bindings
├── npifuzz.h               — shared constants and extern declarations
├── npifuzz.c               — main fuzzer entry point
├── npifuzz-db-approx.c     — CLI: apply approximation to a DB
├── npifuzz-db-compress.c   — CLI: apply reordering/compression to a DB
└── npifuzz-db-create.c     — CLI: build a new DB from a pcap file
```

## Key data structures

- `DB_Manager` (`db.h`) — wraps a CUDD `DdManager`, holds BDD nodes, options, filename
- `pkthead` / `pktlist` (`net.h`) — singly-linked packet buffer list
- `console_handler` (`console.h`) — print-level-filtered, optionally buffered log sink

## Scripting interface

Invoke with `-S <script>`. Extension determines the interpreter:

| Extension | Backend | Required CMake flag |
|-----------|---------|---------------------|
| `.py`     | Python 3 | `-DNPIFUZZ_BUILD_PYTHON=ON` |
| `.lua`    | Lua 5.x  | `-DNPIFUZZ_BUILD_LUA=ON` |

Both backends expose an identical `npifuzz` module API — see `py-handler.c` method table and `lua-handler.c` `npifuzz_lib[]` for the full function list.

### Python example
```python
import npifuzz

db  = npifuzz.db_create()                         # approx=1, reorder=1, gc=1
pkt = npifuzz.pkt_create()
npifuzz.pkt_read_pcap(pkt, "capture.pcap", 28, -1)
npifuzz.db_build_from_pcap(db, pkt)
total, shared = npifuzz.db_count_nodes(db)
print(f"nodes: {total}, shared: {shared}")
npifuzz.db_save(db, "output.db")
npifuzz.pkt_send_raw("eth0", b"\x45\x00...")      # inject raw packet
```

### Lua example
```lua
local npi = require("npifuzz")
local db  = npi.db_create()
local pkt = npi.pkt_create()
npi.pkt_read_pcap(pkt, "capture.pcap", 28, -1)
npi.db_build_from_pcap(db, pkt)
local total, shared = npi.db_count_nodes(db)
print("nodes: " .. total .. ", shared: " .. shared)
npi.db_save(db, "output.db")
npi.pkt_send_raw("eth0", "\x45\x00...")           -- inject raw packet
```

## CUDD include paths

All source files include CUDD headers by short name only (`"cudd.h"`, `"cuddInt.h"`, `"dddmp.h"`, `"st.h"`, `"util.h"`). The CMake `cudd`, `cudd_dddmp`, `cudd_util`, `cudd_st`, `cudd_epd`, `cudd_mtr` targets all export their source directories as public include paths, which propagate automatically via `target_link_libraries`.

Do **not** use the old `"cudd/include/cudd.h"` or `"../cudd/include/cudd.h"` style paths.

### Why all sub-libraries are listed explicitly

The top-level `cudd` target links `cudd_util`, `cudd_st`, `cudd_epd`, `cudd_mtr` **privately**. Private link dependencies don't propagate include directories to consumers. Because `cuddInt.h` includes `st.h` and `dddmp.h` includes `util.h`, `npifuzz_core` must list all sub-libraries in its `target_link_libraries` so their include dirs propagate.

### config.h shadowing

The old autoconf-generated `config.h` was deleted from the source root as part of the CMake migration. The CMake build generates `config.h` in the build directory. Never commit a `config.h` to the source root — it will shadow the build-generated one and break CUDD's header checks.

## Coding conventions

- Error paths: use `fatal()` for unrecoverable errors, `warning()` for non-fatal
- Return codes: `NPIF_OK` (0) on success, `NPIF_ERR` (-1) on failure
- Memory: `fatal()` is called on allocation failure — no NULL checks needed after `malloc` wrappers
- Config guards: use `#ifdef HAVE_CONFIG_H` before `#include "config.h"` in .c files
