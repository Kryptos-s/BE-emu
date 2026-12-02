# Reversing BEClient_x64.so and Building be-emu

> This project is shared for educational and research purposes only. The author
> accepts no responsibility for how others use it.

Copyright (c) 2026 Kryptos. Licensed under the
[GNU General Public License v3.0 only](LICENSE).

The Linux BattlEye client exposes two functions to the game, `GetVer` and
`Init`. Behind them is a 6.08 MiB VMProtect-packed library. `be-emu` is a
C++20 reconstruction of the interface the game uses to talk to that client.
It handles sessions and builds responses to server requests. The local
emulator build fits in 45,920 bytes.

## What it showed

The original `BEClient_x64.so` sample is a 6,373,228-byte x86-64 ELF shared
object with no section headers. Its first executable load starts with 624
file-backed bytes and reserves about 253 KiB in memory. Two writable loads
have zero bytes on disk. A later RWX load holds the unpacker and packed image.
At load time the unpacker populates the reserved ranges and restores their
permissions.

```text
LOAD 0x000000 vaddr 0x000000 filesz 0x000270 memsz 0x03f470 R E   align 0x200000
LOAD 0x000270 vaddr 0x200270 filesz 0        memsz 0x0595f8 RW
LOAD 0x000270 vaddr 0x400270 filesz 0        memsz 0x5cacbc RW
LOAD 0x000270 vaddr 0xa00270 filesz 0x608278 memsz 0x608278 RWE
```

The devirtualization write-up counts 11 virtualized or mutated functions and
367 native functions in the recovered `.text`. `GetVer` and `Init` are among
the protected functions. The rebuilt original in that analysis came to roughly
408 KB. The two export names were visible in the packed file's dynamic symbol
table, and the host-side analysis showed how the game uses them. It calls
`Init`, keeps the returned callbacks, and invokes them from the game loop.
Replies travel back through a callback supplied by the game.

## What the emulator actually does

`src/api.cpp` implements that callback exchange. `Init` reads the host metadata
and callbacks, then writes seven library callbacks into the caller's table.
The receive callback passes incoming bytes to `src/dispatch.cpp`. The
dispatcher handles small control messages and assembles multipart requests
before handing them to the report code. `src/wire.cpp` passes the outgoing
bytes to the host's send callback. The library uses the host connection for
this traffic.

```text
Incoming  game -> emulator receive callback -> dispatcher -> handler
Outgoing  handler or report builder -> transmit helper -> game send callback
```

A heartbeat is the shortest path through the emulator. The dispatcher passes
the bytes it received back to the host for sending. A new session takes a
different path through the same dispatcher. It resets the outgoing sequence
and clears unfinished fragments from the previous session. The receive path
has four reassembly slots, each with a 64 KiB buffer.

```cpp
constexpr uint32_t kFragBuf = 0x10000u;
constexpr int kFragSlots = 4;

struct FragSlot {
    int active;
    uint8_t id, seq, count, next;
    uint32_t len;
    std::array<uint8_t, kFragBuf> buf;
};

std::array<FragSlot, kFragSlots> frag;
```

The reversing notes cover three distinct response paths. The emulator gives
each one its own source file.

| Response | Emulator behavior | Source |
| --- | --- | --- |
| Session challenge | Builds the initial session response and retains session state for later reports. | `src/report_305.cpp` |
| Environment report | Builds a snapshot from live Linux host data. | `src/report_env.cpp` |
| Server query | Handles periodic requests through a separate response builder. | `src/report_query.cpp` |

### The environment report is generated from live data

The report reads CPUID information and runs a CPUID timing loop. It also reads
the hostname, kernel version, and boot arguments. The process collector opens
readable `/proc/<pid>/cmdline` entries, converts the NUL separators to spaces,
and sorts records by PID. Those records can carry paths and secrets supplied
as command-line arguments (`src/platform.cpp`, `src/report_env.cpp`).

```cpp
std::array<uint8_t, 256> buf;
size_t k = std::fread(buf.data(), 1, buf.size(), f);
std::fclose(f);

while (k && buf[k - 1] == 0) k--;
for (size_t i = 0; i < k; i++) {
    if (buf[i] == 0) buf[i] = ' ';
}
if (k == 0) continue;
if (k > 255) k = 255;
```

The 400,000-byte process buffer is more than six times the collector's
65,535-byte aggregate limit. The report builder checks the limit again after
counting the other fields. If the combined report crosses it, the builder sets
the process section length to zero and sends the other fields.

## ELF layout of the emulator

The standard and probe builds have the same four `PT_LOAD` ranges. Both
retain 29 section headers and a static symbol table. The executable range
starts at `0x1000` and contains the PLT and 20,761 bytes of `.text`.

```text
Segment  File offset  VAddr    File size  Mem size  Flags  Contents
LOAD[0]  0x0000       0x0000   0x00ea0    0x00ea0   R--    ELF metadata, dynamic symbols, relocations
LOAD[1]  0x1000       0x1000   0x053a9    0x053a9   R-X    .init, .plt, .text, .fini
LOAD[2]  0x7000       0x7000   0x01200    0x01200   R--    .rodata, unwind tables, GNU property note
LOAD[3]  0x8db0       0x9db0   0x00380    0xa41b8   RW-    .dynamic, GOT, .data, .bss
```

The writable LOAD has 896 bytes of file backing and a mapped size of 672,184
bytes. The two scratch arrays, `frag` and `ps_buf`, account for 98.6% of the
emulator's 655.5 KiB `.bss`.

```text
VAddr    Bytes    Symbol    Use
0x0a160  262,192  frag      Packet reassembly storage
0x4a1a0  400,000  ps_buf    Serialized process snapshot
0xabc20    8,720  be::G     Shared session and callback state
```

```text
Export  VAddr    Standard size  Probe size
GetVer  0x1940    28 B           28 B
Init    0x1960   427 B          420 B
```

Both files are exactly 45,920 bytes and carry different GNU build IDs. The
probe alone embeds `127.0.0.1:47660` as its default log destination. The
Makefile builds both variants from the same source list and sets the default
with `BE_TCP_DEFAULT`.

## What the probe records

Packet records contain a direction, a byte count, and a hex dump of the full
packet. The outbound dump runs before the host's send callback. Event records
include a monotonic timestamp, and the dispatcher also logs the received GUID.
The TCP sink carries those diagnostic records in plaintext
(`src/log.cpp`, `src/wire.cpp`, `src/dispatch.cpp`, `src/platform.cpp`).

```cpp
void log_pkt(const char* dir, const uint8_t* b, uint32_t n)
{
    if (!G.log) return;
    std::fprintf(G.log, "%s len=%u ", dir, n);
    for (uint32_t i = 0; i < n; i++) std::fprintf(G.log, "%02x", b[i]);
    std::fputc('\n', G.log);
    std::fflush(G.log);
}
```

The logger flushes each record on the calling thread. A collector that stops
reading can stall that thread. A closed socket can raise `SIGPIPE` under the
host's default signal disposition. A standalone socket fixture reproduced
the signal with the same stdio write-and-flush pattern.

Thanks to [@CatCaller](https://github.com/CatCaller) for helping with devirt
