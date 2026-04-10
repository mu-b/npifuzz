# npifuzz

npifuzz 0.9.1 — network protocol inference fuzzer
Copyright (C) 2016 Neil Kettle (neil@digit-labs.org)

npifuzz uses Binary Decision Diagrams (BDDs) via the [CUDD](https://github.com/ssoelvsten/cudd) library to infer protocol structure from captured traffic and generate fuzz variants. Packet capture and injection use libpcap.

> **Note:** This is alpha software. Not all planned features are implemented.

---

## Prerequisites

| Dependency | Version | Notes |
|------------|---------|-------|
| CMake | ≥ 3.14 | Build system |
| GCC / Clang | C11 | |
| libpcap | any | `libpcap-dev` on Debian/Ubuntu |
| Python 3 | ≥ 3.6 | Optional — `python3-dev` |
| Lua | 5.3 or 5.4 | Optional — `liblua5.4-dev` |

The CUDD library is included as a git submodule — no separate download needed.

---

## Getting the source

```bash
git clone --recursive https://github.com/mu-b/npifuzz
# or, after a plain clone:
git submodule update --init --recursive
```

---

## Building

```bash
# Basic build
cmake -B build
cmake --build build

# Enable Python 3 scripting
cmake -B build -DNPIFUZZ_BUILD_PYTHON=ON
cmake --build build

# Enable Lua scripting
cmake -B build -DNPIFUZZ_BUILD_LUA=ON
cmake --build build

# Release build with both scripting backends
cmake -B build -DCMAKE_BUILD_TYPE=Release \
               -DNPIFUZZ_BUILD_PYTHON=ON  \
               -DNPIFUZZ_BUILD_LUA=ON
cmake --build build

# Install to /usr/local/bin
sudo cmake --install build
```

---

## Tools

### `npifuzz` — protocol fuzzer

```
Usage: npifuzz [db options] [options]

[db options]
-f --pcap-file        pcap file to analyse
-D --db               load existing database
-o --out-db           save output database
-l --layer-offset     byte offset to the analysed layer [default: 28]
-m --max-packets      maximum packets to read [default: -1 (unlimited)]
-R --no-auto-reorder  disable automatic variable reordering
-G --no-auto-garbage  disable automatic garbage collection

[scripting]
-S --script FILE      run a Python (.py) or Lua (.lua) script

[options]
-V --version
-v --verbose
-h --help
```

**Examples:**

```bash
# Build a database from a pcap file and save it
npifuzz -f capture.pcap -o protocol.db

# Load an existing database and print statistics
npifuzz -D protocol.db

# Run a fuzzing script
npifuzz -S fuzz_dns.py
npifuzz -S fuzz_http.lua
```

---

### `npifuzz-db-create` — build a database from pcap

```bash
npifuzz-db-create -f capture.pcap -o output.db
```

---

### `npifuzz-db-compress` — reorder/compress an existing database

```bash
npifuzz-db-compress -i input.db -o output.db --heuristic
npifuzz-db-compress -i input.db -o output.db -l 3 -e sift,group
```

---

### `npifuzz-db-approx` — approximate a database (widening)

```bash
npifuzz-db-approx -i input.db -o output.db
```

---

## Scripting interface

When built with `-DNPIFUZZ_BUILD_PYTHON=ON` or `-DNPIFUZZ_BUILD_LUA=ON`, the `npifuzz` binary embeds the corresponding interpreter. Pass a script with `-S`:

```bash
npifuzz -S myscript.py    # Python 3
npifuzz -S myscript.lua   # Lua 5.x
```

The `npifuzz` module is pre-loaded and provides identical APIs in both languages.

### Python example

```python
import npifuzz

# Load a saved database
db = npifuzz.db_create()
npifuzz.db_load(db, "protocol.db")
total, shared = npifuzz.db_count_nodes(db)
print(f"DB has {total} nodes ({shared} shared)")

# Build from a live capture
pkt = npifuzz.pkt_create()
npifuzz.pkt_read_live(pkt, "eth0", layer_offset=14, max_pkts=100, timeout_ms=5000)
npifuzz.db_build_from_pcap(db, pkt)

# Inject a crafted packet
npifuzz.pkt_send_raw("eth0", bytes([0x45, 0x00, 0x28, 0x00, ...]))
```

### Lua example

```lua
local npi = require("npifuzz")

local db = npi.db_create()
npi.db_load(db, "protocol.db")
local total, shared = npi.db_count_nodes(db)
print(string.format("DB has %d nodes (%d shared)", total, shared))

local pkt = npi.pkt_create()
npi.pkt_read_pcap(pkt, "capture.pcap", 28, -1)
npi.db_build_from_pcap(db, pkt)

npi.pkt_send_raw("eth0", "\x45\x00\x28\x00...")
```

### Module API reference

| Function | Description |
|----------|-------------|
| `db_create([approx, reorder, gc])` | Create a DB_Manager |
| `db_free(db)` | Release a DB_Manager |
| `db_load(db, path)` | Load database from file |
| `db_save(db, path)` | Save database to file |
| `db_init_bytes(db, n)` | Initialise BDD variable space for n bytes |
| `db_build_from_pcap(db, pkt)` | Build BDD from packet list |
| `db_count_nodes(db)` | Returns `(total, shared)` node counts |
| `db_reorder(db[, level])` | Apply variable reordering |
| `db_approximate(db[, algo, quality])` | Apply approximation/widening |
| `pkt_create()` | Create an empty packet list |
| `pkt_free(pkt)` | Release a packet list |
| `pkt_add(pkt, data)` | Add a raw packet (bytes) |
| `pkt_read_pcap(pkt, path[, offset, max])` | Load packets from pcap file |
| `pkt_read_live(pkt, iface[, offset, max, ms])` | Capture from live interface |
| `pkt_send_raw(iface, data)` | Inject a raw packet via pcap |
| `console_create([level, buffered, lines])` | Create log console |
| `console_free(con)` | Release console |
| `console_print(con, level, msg)` | Write a log message |

**Constants:** `APPROX_SHORTPRIME`, `APPROX_RANDOMPRIME`, `APPROX_KPRIME`, `LOG_NONE`, `LOG_LOW`, `LOG_ALL`

---

## Known issues

- **macOS**: If you have Homebrew installed and encounter `ranlib` errors, ensure the Xcode command-line tools version of `ranlib` takes precedence over any Homebrew version.

---

## License

GNU General Public License v2 or later. See source files for per-file details.
