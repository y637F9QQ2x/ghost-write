# ghost-write

Section-backed file I/O exploiting the minifilter paging I/O blind spot for stealthy local file staging.

## Mechanism

Chains two behaviors discovered through original reverse engineering of the Windows NT I/O subsystem and Memory Manager interaction:

1. **Write path** -- File-backed section mapping converts user-initiated writes into paging I/O. Data is written to an RW section view (pure memory operation, zero IRPs), then `NtFlushVirtualMemory` flushes dirty pages with `IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO | IRP_NOCACHE` flags. Most EDR minifilters skip paging I/O in their `IRP_MJ_WRITE` dispatch routines for performance, so the write is invisible to them.

2. **Read path** -- Section-mapped read triggers page faults handled entirely by the Memory Manager (`MmAccessFault` -> `CcMapData` / `IoPageRead` internally). Zero `IRP_MJ_READ` events are generated to the filesystem device stack. Confirmed by Procmon even after cache flush.

## ETW-TI / Minifilter Profile

| Event | Write Path | Read Path |
|-------|-----------|-----------|
| IRP_MJ_CREATE | Generated (unavoidable) | Generated (unavoidable) |
| IRP_MJ_WRITE | Generated as paging I/O only (skipped by most minifilters) | Not generated |
| IRP_MJ_READ | Not generated | Not generated |
| NtCreateSection | Kernel section object created | Kernel section object created |
| NtMapViewOfSection | Local process only (not remote) | Local process only (not remote) |
| ALLOCVM_REMOTE | Not generated | Not generated |
| WRITEVM_REMOTE | Not generated | Not generated |
| PROTECTEXECVM | Not generated | Not generated |

**Kernel callbacks**: No process creation callbacks (`PsSetCreateProcessNotifyRoutine`), no thread creation callbacks, no handle creation callbacks (`ObRegisterCallbacks`) triggered. File system minifilter callbacks for `IRP_MJ_CREATE` fire on both paths. `IRP_MJ_WRITE` pre/post callbacks fire only if the minifilter does not skip paging I/O (most do skip it).

**Handle access masks**: File opened with `GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE` (write) or `GENERIC_READ | SYNCHRONIZE` (read). Section created with `SECTION_MAP_READ | SECTION_MAP_WRITE` (write) or `SECTION_MAP_READ` (read). No process handles opened.

**User-mode hook evasion**: All NT APIs dispatched via indirect syscall (`syscall;ret` gadget in ntdll). Return-address spoofing on all calls except `NtCreateFile` (11 parameters, exceeds spoof trampoline limit; `IRP_MJ_CREATE` is unavoidable and benign).

**Known Sigma rules**: No specific Sigma rules target section-backed paging I/O file writes. Generic rules for `NtCreateSection` + `NtMapViewOfSection` patterns may correlate, but these APIs are used extensively by legitimate software (memory-mapped file I/O).

## Build

```
make all
```

Requires `x86_64-w64-mingw32-gcc`.

## Usage

```
inline-execute ghost_write.x64.o <mode> <path> [data]
```

Arguments:
- `short` -- mode: 0 = read, 1 = write
- `z` -- target file path
- `b` -- payload data (write mode only)

x64 only.

## OPSEC

- Indirect syscalls via `syscall;ret` gadget in ntdll (return address in MEM_IMAGE)
- Return-address spoofing on all calls except NtCreateFile (frame 0-1 within ntdll)
- PEB walk + DJB2 hash resolution (zero string residue, no NTDLL$ DFR symbols)
- No process handles, no thread manipulation, no remote memory operations
- File creation (`IRP_MJ_CREATE`) is the only conventional minifilter-visible event

## License

MIT
