# ProcInjectionsFind

**ProcInjectionsFind** is a [Volatility](https://github.com/volatilityfoundation/volatility) memory forensics plugin designed to detect multiple Windows process injection techniques across offline memory images and live Virtual Machine Introspection (VMI) sessions.

Accompanying research: [PhD Thesis on Enhancement of Security Mechanism In Virtualization Environment.pdf](./PhD%20Thesis%20on%20Enhancement%20of%20Security%20Mechanism%20In%20Virtualization%20Environment.pdf).

---

## Overview

ProcInjectionsFind automates the inspection of running processes, threads, and Virtual Address Descriptors (VADs) in Windows memory (`Windows 7`, `Windows 8.1`, and `Windows 10`) to surface suspicious or injected memory regions without needing to chain multiple separate plugins manually.

For each detected region, the plugin outputs:
- **Process metadata**: Image file name, PID, PPID, and active thread count
- **VAD attributes**: Base address, end address, size, VAD tag, memory protection flags, VAD flags, VAD type, and mapped file name
- **Memory inspection**: 64-byte hex dump and disassembly starting at the VAD base address
- **Execution timing**: Total elapsed wall-clock time

---

## Supported Process Injection Techniques

ProcInjectionsFind targets the following eight process injection strategies:

1. **Remote DLL Injection** via `CreateRemoteThread` and `LoadLibrary`
2. **Remote Thread Injection** using `CreateRemoteThread`
3. **Portable Executable (PE) Injection**
4. **Reflective DLL Injection**
5. **Hollow Process Injection**
6. **Thread Execution Hijacking**
7. **APC Injection**
8. **AtomBombing**

---

## Detection Logic

Implemented in [`ProcInjectionsFind.py`](./ProcInjectionsFind.py) (class `ProcInjectionsFind`, extending `vadinfo.VADDump`):

- **Thread-to-VAD Inspection (`injection_filter_thread` & `calculate`)**
  - **Unmapped threads**: Flags threads whose `Win32StartAddress` falls inside a VAD without a `ControlArea` (no backing file object).
  - **Non-image committed memory**: Flags threads mapped to a VAD with `MemCommit == 1` where `VadType` is not `IMAGE_FILE_TYPE` (`2`).
  - **Suspended executable threads**: Flags threads mapped to a VAD backed by an `.exe` file matching the process `ImageFileName` when the thread is in `Waiting` state with `WaitReason == 'Suspended'`.
- **VAD Structural Inspection (`injection_filter_vad`)**
  - **Hollow Process Injection check**: Inspects non-`VadS` VADs with a `ControlArea` where `VadFlags.ImageMap != 1` and `control_area.u.Flags.Image != 1`.
  - **APC Injection & AtomBombing check**: Flags private `VadS` regions (`PrivateMemory == 1`, `VadType == "VadNone"`, `CommitCharge == 1`, `MemCommit == 1`) with `PAGE_EXECUTE_READWRITE` protection.
- **Empty Region Filtering (`is_vad_empty`)**
  - Skips VADs composed solely of zeroed `0x1000`-byte pages to reduce noise.

---

## Repository Structure

```text
.
├── ProcInjectionsFind.py                                                        # Main Volatility plugin
├── README.md                                                                    # Project documentation
├── PhD Thesis on Enhancement of Security Mechanism In Virtualization Environment.pdf
└── other.plugins/                                                               # Reference / comparison Volatility plugins
    ├── FindDllInj.py
    ├── hollowfind.py
    ├── malfind.py
    ├── malfofind.py
    └── threadmap.py
```

---

## Installation & Usage

### Prerequisites

- **Volatility** (Python 2 environment with `vol.py`)
- **`distorm3`** (used for disassembly output)
- For live VM analysis: a Volatility VMI address space configuration (`vmi://...`)

### Setup

Copy `ProcInjectionsFind.py` into your Volatility plugins directory:

```bash
cp ProcInjectionsFind.py /path/to/volatility/plugins/
```

### Run Against a Memory Image

```bash
python vol.py -f win7-Guest-clone.mem --profile=Win7SP1x64 procinjectionsfind
python vol.py -f win10-Guest-clone.mem --profile=Win10x64_14393 procinjectionsfind
```

### Run Against a Live VM (VMI)

```bash
python vol.py -l vmi://win7_Guest --profile=Win7SP1x64 procinjectionsfind
python vol.py -l vmi://win10_Guest --profile=Win10x64_14393 procinjectionsfind
```

---

## Author & Contact

- **Author**: Darshan M Tank
- **Email**: [dmtank@gmail.com](mailto:dmtank@gmail.com)
- **Twitter**: `@darshan_m_tank`
