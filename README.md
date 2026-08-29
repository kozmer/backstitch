# backstitch

linux x86-64 call-stack spoofing proof of concept.

The payload calls `nanosleep` twice from anonymous executable memory. The first call uses a normal stack. The second uses one of:

- **Desync**: omit payload frames and reconnect to the genuine native stack tail.
- **Synthetic**: follow fabricated frame records containing file-backed return addresses.

The payload mapping remains anonymous in both cases.

 `spoof.bin` is PIC. libc discovery, site selection and execution setup live in the C runners. That setup could live in the payload too, but i really cba just for a poc.. It'd still need compatible file-backed libc code, unwind metadata and native stack state, so keep in mind.

## Build

you'll need CMake 3.16 or newer, a C11 compiler, an assembler that accepts `--gsframe`, and `objcopy` or `llvm-objcopy`. The optional verifier also needs `pkg-config`, `libunwind-ptrace`, and the libsframe headers and library.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j"$(nproc)"
```

pass these to cmake as needed:

| Option | Purpose |
| --- | --- |
| `-DBACKSTITCH_BUILD_VERIFIER=ON` | Build `backstitch-verify` |
| `-DBACKSTITCH_STATIC_INJECTOR=ON` | Link the injector statically |
| `-DBACKSTITCH_BUILD_DOCUMENTATION=ON` | Generate API documentation |

all options default to `OFF`. With documentation enabled, build the `docs` target; the entry point is at `build/docs/html/index.html`.

## Usage

### Local

```sh
./build/backstitch-demo --desync --dwarf ./build/spoof.bin
./build/backstitch-demo --synthetic --dwarf ./build/spoof.bin
```

Each run takes about four seconds. For desync, the last line should be `[+] complete direct=0 desync=0 restoration=yes`. That means both calls returned successfully and the payload reported the stack restored. It doesn't tell you what an unwinder saw.. that's wht the verifier is for.

Add `--thread` to run on a new pthread.

### Desync (perf, DWARF)

One local `backstitch-demo` run, two `sys_enter_clock_nanosleep` samples from thread 187059. Here's the `perf script` output with paths shortened and unrelated fields omitted:

```text
60716.615159  MMAP2  0x7f4d54653000 (0x1000 bytes)  r-xp //anon

60716.615161  direct  rqtp=0x7f4d54653128
  7f4d544e4a6b  clock_nanosleep+0x4b           libc.so.6
  7f4d544f0ee6  __nanosleep+0x16               libc.so.6

60718.614979  desync  rqtp=0x7f4d54653128
  7f4d544e4a6b  clock_nanosleep+0x4b           libc.so.6
  7f4d544f0ee6  __nanosleep+0x16               libc.so.6
  7f4d544244cb  [unknown]                      libc.so.6
  559c2e8983b0  invoke_spoof+0x24              backstitch-demo
  559c2e8989cb  spoof_image_run_prepared+0x138  backstitch-demo
  559c2e898e4f  spoof_image_run+0x56           backstitch-demo
  559c2e8980ab  main+0x6fd                     backstitch-demo
  7f4d54427780  [unknown]                      libc.so.6
  7f4d544278b8  __libc_start_main+0x88         libc.so.6
  559c2e897314  _start+0x24                    backstitch-demo
```

Both calls passed the same `rqtp` (the requested sleep time), `0x128` bytes into the anonymous executable page. That's a pointer argument, not a frame. The direct trace ends at `__nanosleep`; it doesn't tell us why the walk stopped. The Desync trace reaches `_start+0x24`. Every frame it prints falls in libc or the demo executable, including the two libc frames without symbols.

### Synthetic (perf, DWARF)

Separate run, thread 187566. Both samples are `sys_enter_clock_nanosleep`.
The demo reported `donors=6 roots=3` and `complete direct=0 synthetic=0 restoration=yes`.

```text
60981.960919  MMAP2  0x7f2d8246b000 (0x1000 bytes)  r-xp //anon

60981.961001  direct  rqtp=0x7f2d8246b128
  7f2d822e4a6b  clock_nanosleep+0x4b      libc.so.6
  7f2d822f0ee6  __nanosleep+0x16          libc.so.6

60983.961132  synthetic  rqtp=0x7f2d8246b128
  7f2d822e4a6b  clock_nanosleep+0x4b      libc.so.6
  7f2d822f0ee6  __nanosleep+0x16          libc.so.6
  7f2d822244cb  [unknown]                 libc.so.6
  7f2d823055e8  waitid+0x48               libc.so.6
  7f2d822982a8  pthread_create+0x8        libc.so.6
  7f2d82296888  pthread_cancel+0x8        libc.so.6
  7f2d8229b8e3  pthread_mutex_lock+0x13   libc.so.6
  7f2d822973b8  pthread_cond_wait+0x8     libc.so.6
  7f2d82296ec8  pthread_cond_signal+0x28  libc.so.6
  7f2d82227780  [unknown]                 libc.so.6
  7f2d822278b8  __libc_start_main+0x88    libc.so.6
  55aa67de8314  _start+0x24               backstitch-demo
```

The direct walk stops at `__nanosleep`. In the second walk, the six frames from `waitid` through `pthread_cond_signal` are fabricated callers, followed by the copied native tail. Seeing `pthread_create` here doesn't mean a thread was created: the recorded syscall is still `clock_nanosleep`. Both calls passed the same `rqtp`, `0x128` bytes into the anonymous executable page, not into the adjacent writable stack workspace.

### Verification

Build with `-DBACKSTITCH_BUILD_VERIFIER=ON`. Ptrace policy must permit tracing the child.

```sh
./build/backstitch-verify --desync --dwarf -- ./build/backstitch-demo --desync --dwarf ./build/spoof.bin
```

Use the same technique and metadata options for the verifier and demo. Replace `--desync` with `--synthetic` in both commands to check Synthetic. Add `--verbose` before `--` to print individual frames.

The DWARF profile runs frame-pointer and libunwind walkers. The SFrame profile adds a libsframe walker. A passing run observes an anonymous executable frame in the direct call and only file-backed frames in the selected call. Both calls must pass the semantic checks.

### External tracepoint check (Desync)

Run these commands from the repository root after building. They require perf and a bpftrace version that supports `dw_ustack`, the optional verifier is not required.

The local demo makes two `clock_nanosleep` calls in one thread. A direct call, then a Desync call. `--dwarf` selects the payload's libc bridge, the tracer's frame-pointer or DWARF setting independently selects how the stack is unwound.

To capture both unwinders at each syscall entry with bpftrace:

```sh
$ sudo bpftrace -c './build/backstitch-demo --desync --dwarf ./build/spoof.bin' -e '
config = { unstable_dw_ustack=enable }
tracepoint:syscalls:sys_enter_clock_nanosleep /pid == cpid/ {
  @sample[pid]++;
  printf("\nclock_nanosleep %d/2 (direct, then desync), pid=%d\n", @sample[pid], pid);
  printf("frame-pointer:\n");
  print(ustack(perf, 32));
  printf("DWARF:\n");
  print(dw_ustack(perf, 32));
}
END { clear(@sample); }'
```

To capture the same two calls with perf, run the demo once per unwind mode:

```sh
$ sudo perf record -e syscalls:sys_enter_clock_nanosleep -c 1 --call-graph fp -o /tmp/backstitch-desync-fp.data -- ./build/backstitch-demo --desync --dwarf ./build/spoof.bin
$ sudo perf script -i /tmp/backstitch-desync-fp.data

$ sudo perf record -e syscalls:sys_enter_clock_nanosleep -c 1 --call-graph dwarf -o /tmp/backstitch-desync-dwarf.data -- ./build/backstitch-demo --desync --dwarf ./build/spoof.bin
$ sudo perf script -i /tmp/backstitch-desync-dwarf.data
```

Each output should have two samples in order:

| Sample | Frame-pointer walk | DWARF walk |
| --- | --- | --- |
| 1: direct | Includes anonymous payload addresses | May reach a payload address and report `<unwind failure>` in bpftrace, or stop after `__nanosleep` in perf |
| 2: Desync | Omits payload addresses and reaches the native tail through `_start` | Omits payload addresses and reaches the native tail through `_start` without an unwind failure |

The direct DWARF walk can stop because the copied anonymous payload has no discoverable unwind metadata. Judge the Desync result using sample 2: both walks should recover the file-backed libc and demo frames through `_start`, and the demo should report `complete direct=0 desync=0 restoration=yes`.

The verifier above additionally checks that the anonymous mapping still exists at the Desync entry and that the recovered frames converge on the genuine native tail. Its libunwind walker can fall back to frame pointers when DWARF metadata is missing, so its direct walk may complete where these external DWARF walkers stop.

For perf, `perf script --show-mmap-events -i <data-file>` shows mapping records that help classify raw addresses. Neither `[unknown]` nor a `/tmp/perf-<pid>.map` symbolization label establishes file backing. Compare addresses within each run, since separate launches can have different address layouts.

### Remote

Use a disposable process you started for this experiment. Remote mode takes its process-leader PID and requires ptrace access to that dumpable process. Only the leader is controlled and the other threads keep running.

The verifier also performs its own injection. Run it separately from the injector. Both commands restore the controlled thread and remove temporary mappings before reporting success.

#### Demo with `top`

**Desync, DWARF CFI**

```text
[+] target   188499 (process leader thread)
[+] technique desync
[+] metadata DWARF CFI
[+] spoof-rx   0x7f6211c2a000-0x7f6211c2b000 (312-byte image; now unmapped)
[+] complete   direct=0 desync=0 restoration=yes
[+] target resumed after ptrace detach

$ perf script -i /tmp/desync-dwarf.data
top  188499 [008] 61870.484577: syscalls:sys_enter_clock_nanosleep: which_clock: 0x00000000, flags: 0x00000000, rqtp: 0x7f6211c2a128, rmtp: 0x00000000
            7f6211ae4a6b clock_nanosleep+0x4b (/usr/lib/libc.so.6)
            7f6211af0ee6 __nanosleep+0x16 (/usr/lib/libc.so.6)

top  188499 [008] 61872.484576: syscalls:sys_enter_clock_nanosleep: which_clock: 0x00000000, flags: 0x00000000, rqtp: 0x7f6211c2a128, rmtp: 0x00000000
            7f6211ae4a6b clock_nanosleep+0x4b (/usr/lib/libc.so.6)
            7f6211af0ee6 __nanosleep+0x16 (/usr/lib/libc.so.6)
            7f6211a244cb [unknown] (/usr/lib/libc.so.6)
            7f6211a359ba setlocale+0x3fa (/usr/lib/libc.so.6)
            7f6211a27780 [unknown] (/usr/lib/libc.so.6)
            7f6211a278b8 __libc_start_main+0x88 (/usr/lib/libc.so.6)
            55c3a6843344 [unknown] (/usr/bin/top)
```

**Synthetic, DWARF CFI**

```text
[+] target   188499 (process leader thread)
[+] technique synthetic
[+] metadata DWARF CFI
[+] spoof-rx   0x7f6211711000-0x7f6211712000 (312-byte image; now unmapped)
[+] synthetic-rw 0x7f6211714000-0x7f6211724000 (donors=6 roots=3; now unmapped)
[+] complete   direct=0 synthetic=0 restoration=yes
[+] target resumed after ptrace detach

$ perf script -i /tmp/synthetic-dwarf.data
top  188499 [009] 61931.761267: syscalls:sys_enter_clock_nanosleep: which_clock: 0x00000000, flags: 0x00000000, rqtp: 0x7f6211711128, rmtp: 0x00000000
            7f6211ae4a6b clock_nanosleep+0x4b (/usr/lib/libc.so.6)
            7f6211af0ee6 __nanosleep+0x16 (/usr/lib/libc.so.6)

top  188499 [009] 61933.761346: syscalls:sys_enter_clock_nanosleep: which_clock: 0x00000000, flags: 0x00000000, rqtp: 0x7f6211711128, rmtp: 0x00000000
            7f6211ae4a6b clock_nanosleep+0x4b (/usr/lib/libc.so.6)
            7f6211af0ee6 __nanosleep+0x16 (/usr/lib/libc.so.6)
            7f6211a244cb [unknown] (/usr/lib/libc.so.6)
            7f6211b055e8 waitid+0x48 (/usr/lib/libc.so.6)
            7f6211a982a8 pthread_create+0x8 (/usr/lib/libc.so.6)
            7f6211a96888 pthread_cancel+0x8 (/usr/lib/libc.so.6)
            7f6211a9b8e3 pthread_mutex_lock+0x13 (/usr/lib/libc.so.6)
            7f6211a973b8 pthread_cond_wait+0x8 (/usr/lib/libc.so.6)
            7f6211a96ec8 pthread_cond_signal+0x28 (/usr/lib/libc.so.6)
            7f6211a27780 [unknown] (/usr/lib/libc.so.6)
            7f6211a278b8 __libc_start_main+0x88 (/usr/lib/libc.so.6)
            55c3a6843344 [unknown] (/usr/bin/top)
```

**Desync, SFrame v3** (runner metadata; perf still used DWARF)

```text
[+] target   188499 (process leader thread)
[+] technique desync
[+] metadata SFrame v3
[+] spoof-rx   0x7f6211c2a000-0x7f6211c2b000 (312-byte image; now unmapped)
[+] complete   direct=0 desync=0 restoration=yes
[+] target resumed after ptrace detach

$ perf script -i /tmp/desync-sframe.data
top  188499 [008] 61983.997819: syscalls:sys_enter_clock_nanosleep: which_clock: 0x00000000, flags: 0x00000000, rqtp: 0x7f6211c2a128, rmtp: 0x00000000
            7f6211ae4a6b clock_nanosleep+0x4b (/usr/lib/libc.so.6)
            7f6211af0ee6 __nanosleep+0x16 (/usr/lib/libc.so.6)

top  188499 [008] 61985.997893: syscalls:sys_enter_clock_nanosleep: which_clock: 0x00000000, flags: 0x00000000, rqtp: 0x7f6211c2a128, rmtp: 0x00000000
            7f6211ae4a6b clock_nanosleep+0x4b (/usr/lib/libc.so.6)
            7f6211af0ee6 __nanosleep+0x16 (/usr/lib/libc.so.6)
            7f6211a244cb [unknown] (/usr/lib/libc.so.6)
            7f6211a359ba setlocale+0x3fa (/usr/lib/libc.so.6)
            7f6211a27780 [unknown] (/usr/lib/libc.so.6)
            7f6211a278b8 __libc_start_main+0x88 (/usr/lib/libc.so.6)
            55c3a6843344 [unknown] (/usr/bin/top)
```

In each recording, `rqtp` points `0x128` bytes into that run's `spoof-rx` mapping. It's a syscall argument, not a frame. The direct walk stops at `__nanosleep` where as the second reaches `_start+0x24` in `/usr/bin/top`.
