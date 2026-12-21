# ghost-write

Section-backed file I/O exploiting the minifilter paging I/O blind spot.

## Mechanism

Standard `NtWriteFile` / `NtReadFile` generate `IRP_MJ_WRITE` / `IRP_MJ_READ` that EDR minifilters intercept at the filesystem device stack. This BOF replaces both with file-backed section mappings:

**Write path**: Creates a file-backed section, maps an RW view into own process, writes data as a pure memory operation (zero IRPs), then calls `NtFlushVirtualMemory` which flushes dirty pages via paging I/O (`IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO | IRP_NOCACHE`). Most EDR minifilters register only for normal (non-paging) I/O and never see the write.

**Read path**: Creates a readonly file-backed section, maps a readonly view, then reads via `BeaconOutput` directly from the mapped region. Page faults are handled entirely by the Memory Manager (`MmAccessFault`). **Zero `IRP_MJ_READ` events are generated** -- confirmed by Procmon even after filesystem cache flush.

## Telemetry

### ETW-TI kernel events

| Event | Status |
|-------|--------|
| All ETW-TI events | **Zero.** All operations are local (own process). No cross-process handle, no remote memory, no thread manipulation. |

### Minifilter IRPs

| IRP | Write path | Read path |
|-----|-----------|-----------|
| `IRP_MJ_CREATE` | Yes (unavoidable) | Yes (unavoidable) |
| `IRP_MJ_WRITE` | Paging I/O only (`IRP_PAGING_IO \| IRP_NOCACHE`) | None |
| `IRP_MJ_READ` | None | **None** |

### Kernel callbacks

None. No process creation, no thread creation, no handle to other processes.

### Handle access masks

| Handle | Access |
|--------|--------|
| File (write) | `GENERIC_READ \| GENERIC_WRITE \| SYNCHRONIZE` |
| File (read) | `GENERIC_READ \| SYNCHRONIZE` |
| Section (write) | `SECTION_MAP_READ \| SECTION_MAP_WRITE` |
| Section (read) | `SECTION_MAP_READ` |

### User-mode hook evasion

All NT syscalls dispatched via Hell's Hall SSN resolution + indirect `syscall;ret` gadget in ntdll + return-address spoofing (except `NtCreateFile` which exceeds the 10-param spoof limit and uses indirect syscall only).

### Detection surface

- `IRP_MJ_CREATE` on file open is visible and unavoidable. The creation pattern should blend (legitimate path, normal attributes).
- Paging I/O writes are visible to minifilters that explicitly opt into paging I/O callbacks. Few EDR products do this due to the performance cost.
- Section-backed reads produce zero filesystem I/O events. Detection would require monitoring section object creation + memory mapping patterns, which is uncommon.
- No Sigma rules map to section-backed file I/O as a standalone technique.

## Build

```
make            # -> ghost_write.x64.o
make verify     # check for CRT helpers, DFR symbols, sensitive strings
make test       # standalone .exe for debugger testing
```

Requires `x86_64-w64-mingw32-gcc` (MinGW-w64 cross toolchain).

## Usage

```
# Write (drop payload to disk)
inline-execute ghost_write.x64.o 1 C:\path\to\output.bin <binary_data>

# Read (exfiltrate file)
inline-execute ghost_write.x64.o 0 C:\path\to\target.bin
```

Aggressor:

```
# Write
$data = readb("payload.bin");
bof_pack($bid, "sb", 1, $path, $data);

# Read
bof_pack($bid, "sz", 0, $path);
```

Args:
1. `short` -- mode: 0 = read, 1 = write
2. `z-string` -- file path (standard Windows path, e.g. `C:\Users\...`)
3. `b-binary` -- payload data (write mode only)

Output:
- Write: `W <bytes_written>`
- Read: raw file data via `BeaconOutput`, then `R <file_size>`

## OPSEC notes

- Zero NTDLL$/KERNEL32$ DFR symbols in the COFF. All NT APIs resolved via PEB walk + DJB2 hash.
- Zero plaintext API or DLL name strings in the binary.
- `objcopy --strip-unneeded` applied to all build outputs.
- File creation (`IRP_MJ_CREATE`) is unavoidable. Use paths that blend into the target environment.
- Write I/O appears as paging I/O from the Memory Manager, not as a direct user-mode write.
- Read I/O produces zero filesystem events beyond the initial file open.
- All operations are local (own process). No cross-process activity, no ETW-TI events.


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
