#!/usr/bin/env python3
"""
emulator.py — Behavioral Emulation & Micro-Sandbox Engine for BitWitness.

Provides safe, isolated x86/x64 Windows PE emulation in Python memory without touching
the host operating system. Intercepts dangerous Windows APIs (Process Injection,
Persistence, C2 Network traffic, File Drops), maps them to MITRE ATT&CK techniques,
and extracts decrypted/unpacked in-memory payloads.
"""

import os
import sys
import time
import math
import datetime
import threading
import traceback
from typing import Dict, List, Any, Optional

# ── Dependency checks ─────────────────────────────────────────
try:
    import speakeasy
    SPEAKEASY_AVAILABLE = True
except Exception:
    SPEAKEASY_AVAILABLE = False

try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    PEFILE_AVAILABLE = False

try:
    import capstone
    CAPSTONE_AVAILABLE = True
except ImportError:
    CAPSTONE_AVAILABLE = False


# ══════════════════════════════════════════════════════════════
#  API CLASSIFICATION & MITRE ATT&CK MAPPINGS
# ══════════════════════════════════════════════════════════════

API_BEHAVIORS = {
    # ── Process Injection & Memory Manipulation (CRITICAL) ──
    "VirtualAllocEx":        ("INJECTION", "CRITICAL", "T1055: Process Injection", "Allocates memory in a remote process address space"),
    "WriteProcessMemory":    ("INJECTION", "CRITICAL", "T1055: Process Injection", "Writes raw shellcode or payload into remote process"),
    "CreateRemoteThread":    ("INJECTION", "CRITICAL", "T1055: Process Injection", "Executes remote thread in another process space"),
    "QueueUserAPC":          ("INJECTION", "CRITICAL", "T1055.004: Asynchronous Procedure Call", "Queues APC to hijack execution of target thread"),
    "NtMapViewOfSection":    ("INJECTION", "CRITICAL", "T1055: Process Injection", "Maps section into another process (Process Hollowing)"),
    "SetThreadContext":      ("INJECTION", "CRITICAL", "T1055.012: Process Hollowing", "Hijacks thread execution context registers"),
    "RtlCreateUserThread":   ("INJECTION", "CRITICAL", "T1055: Process Injection", "Undocumented API used for stealthy remote thread creation"),
    "OpenProcess":           ("INJECTION", "HIGH",     "T1055: Process Injection", "Acquires handle to another running process"),
    "VirtualProtect":        ("MEMORY",    "MEDIUM",   "T1055: Memory Modification", "Changes memory protection (e.g. RW to RWX)"),
    "VirtualProtectEx":      ("MEMORY",    "HIGH",     "T1055: Memory Modification", "Alters memory permissions in remote process"),
    "VirtualAlloc":          ("MEMORY",    "LOW",      "T1055: Memory Allocation", "Dynamically allocates memory in current process"),

    # ── Persistence & Registry (HIGH/CRITICAL) ──
    "RegSetValueExA":        ("PERSISTENCE", "HIGH",   "T1547.001: Registry Run Keys", "Writes registry value for auto-start or configuration"),
    "RegSetValueExW":        ("PERSISTENCE", "HIGH",   "T1547.001: Registry Run Keys", "Writes registry value for auto-start or configuration"),
    "RegCreateKeyExA":       ("PERSISTENCE", "MEDIUM", "T1112: Modify Registry", "Creates registry key"),
    "RegCreateKeyExW":       ("PERSISTENCE", "MEDIUM", "T1112: Modify Registry", "Creates registry key"),
    "RegOpenKeyExA":         ("REGISTRY",    "LOW",    "T1012: Query Registry", "Opens existing registry key"),
    "RegOpenKeyExW":         ("REGISTRY",    "LOW",    "T1012: Query Registry", "Opens existing registry key"),

    # ── Command & Script Execution (HIGH) ──
    "WinExec":               ("EXECUTION", "HIGH",     "T1059: Command and Scripting Interpreter", "Executes Windows shell command"),
    "ShellExecuteA":         ("EXECUTION", "HIGH",     "T1059: Command and Scripting Interpreter", "Spawns external program or opens file"),
    "ShellExecuteW":         ("EXECUTION", "HIGH",     "T1059: Command and Scripting Interpreter", "Spawns external program or opens file"),
    "CreateProcessA":        ("EXECUTION", "HIGH",     "T1059: Process Creation", "Spawns new process"),
    "CreateProcessW":        ("EXECUTION", "HIGH",     "T1059: Process Creation", "Spawns new process"),

    # ── Network & C2 Communication (HIGH/CRITICAL) ──
    "InternetOpenA":         ("NETWORK", "MEDIUM",     "T1071.001: Web Protocols", "Initializes WinINet HTTP session"),
    "InternetOpenW":         ("NETWORK", "MEDIUM",     "T1071.001: Web Protocols", "Initializes WinINet HTTP session"),
    "InternetConnectA":      ("NETWORK", "HIGH",       "T1071: Application Layer Protocol", "Connects to remote server / C2"),
    "InternetConnectW":      ("NETWORK", "HIGH",       "T1071: Application Layer Protocol", "Connects to remote server / C2"),
    "HttpOpenRequestA":      ("NETWORK", "HIGH",       "T1071.001: Web Protocols", "Prepares HTTP GET/POST request to remote server"),
    "HttpOpenRequestW":      ("NETWORK", "HIGH",       "T1071.001: Web Protocols", "Prepares HTTP GET/POST request to remote server"),
    "HttpSendRequestA":      ("NETWORK", "HIGH",       "T1071.001: Web Protocols", "Transmits HTTP payload to remote server"),
    "HttpSendRequestW":      ("NETWORK", "HIGH",       "T1071.001: Web Protocols", "Transmits HTTP payload to remote server"),
    "URLDownloadToFileA":    ("NETWORK", "CRITICAL",   "T1105: Ingress Tool Transfer", "Downloads remote payload directly to local disk"),
    "URLDownloadToFileW":    ("NETWORK", "CRITICAL",   "T1105: Ingress Tool Transfer", "Downloads remote payload directly to local disk"),
    "WSAStartup":            ("NETWORK", "LOW",        "T1071: Network Initiation", "Initializes Winsock socket subsystem"),
    "connect":               ("NETWORK", "HIGH",       "T1071: Network Connection", "Establishes raw TCP socket connection to remote host"),
    "gethostbyname":         ("NETWORK", "MEDIUM",     "T1071: DNS Lookup", "Resolves hostname to IP address"),

    # ── Defense Evasion & Anti-Analysis (MEDIUM/HIGH) ──
    "IsDebuggerPresent":              ("EVASION", "HIGH",   "T1497.001: System Checks", "Checks PEB BeingDebugged flag for debuggers"),
    "CheckRemoteDebuggerPresent":     ("EVASION", "HIGH",   "T1497.001: System Checks", "Queries kernel for attached debugger"),
    "NtQueryInformationProcess":      ("EVASION", "HIGH",   "T1497: Virtualization/Sandbox Evasion", "Queries process debug ports or anti-debug info"),
    "GetTickCount":                   ("EVASION", "LOW",    "T1497.003: Time Based Evasion", "Measures execution time to detect emulation delay"),
    "QueryPerformanceCounter":        ("EVASION", "LOW",    "T1497.003: Time Based Evasion", "High-resolution timer often used in sandbox evasion"),
    "Sleep":                          ("EVASION", "LOW",    "T1497.003: Time Based Evasion", "Sleeps to wait out sandbox timeouts"),

    # ── Discovery (LOW/MEDIUM) ──
    "GetComputerNameA":      ("DISCOVERY", "LOW",    "T1082: System Information Discovery", "Retrieves system hostname"),
    "GetComputerNameW":      ("DISCOVERY", "LOW",    "T1082: System Information Discovery", "Retrieves system hostname"),
    "GetUserNameA":          ("DISCOVERY", "LOW",    "T1033: System Owner/User Discovery", "Retrieves current logged-in username"),
    "GetUserNameW":          ("DISCOVERY", "LOW",    "T1033: System Owner/User Discovery", "Retrieves current logged-in username"),
    "GetSystemInfo":         ("DISCOVERY", "LOW",    "T1082: System Information Discovery", "Queries CPU architecture and page size"),
    "GetVersionExA":         ("DISCOVERY", "LOW",    "T1082: System Information Discovery", "Queries OS build version"),
    "GetLogicalDriveStringsA":("DISCOVERY", "LOW",    "T1083: File and Directory Discovery", "Enumerates attached drive letters"),

    # ── Dynamic API Resolution (MEDIUM) ──
    "LoadLibraryA":          ("DYNAMIC_API", "LOW",  "T1027: Obfuscated API Loading", "Dynamically loads DLL into process space"),
    "LoadLibraryW":          ("DYNAMIC_API", "LOW",  "T1027: Obfuscated API Loading", "Dynamically loads DLL into process space"),
    "GetProcAddress":        ("DYNAMIC_API", "LOW",  "T1027: Obfuscated API Loading", "Resolves unexported or hidden API address dynamically"),

    # ── File System & Drops (MEDIUM/HIGH) ──
    "CreateFileA":           ("FILE_OP", "LOW",      "T1083: File Creation/Access", "Opens or creates file"),
    "CreateFileW":           ("FILE_OP", "LOW",      "T1083: File Creation/Access", "Opens or creates file"),
    "WriteFile":             ("FILE_OP", "LOW",      "T1105: File Write", "Writes data to file handle"),
    "DeleteFileA":           ("FILE_OP", "MEDIUM",   "T1070.004: File Deletion", "Deletes target file"),
    "DeleteFileW":           ("FILE_OP", "MEDIUM",   "T1070.004: File Deletion", "Deletes target file"),
    "MoveFileA":             ("FILE_OP", "MEDIUM",   "T1036: Masquerading", "Moves or renames file"),
}


def _classify_api(api_name: str) -> tuple:
    """Returns (category, severity, mitre_technique, description) for an API call."""
    clean_name = api_name.split(".")[-1].split("!")[-1]
    if clean_name in API_BEHAVIORS:
        return API_BEHAVIORS[clean_name]
    # Check prefix or partial match
    for known_api, details in API_BEHAVIORS.items():
        if clean_name.lower() == known_api.lower():
            return details
    return ("GENERAL", "INFO", "N/A", "Standard Windows API invocation")


# ══════════════════════════════════════════════════════════════
#  CALCULATE BEHAVIORAL RISK SCORE & VERDICT
# ══════════════════════════════════════════════════════════════

def calculate_emulation_risk(api_events: List[Dict[str, Any]],
                             network_events: List[Any],
                             unpacked_payloads: List[Any]) -> tuple:
    """
    Computes behavioral risk score (0-100), verdict label, and color badge.
    """
    score = 0
    severities = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

    for ev in api_events:
        sev = ev.get("severity", "INFO")
        severities[sev] = severities.get(sev, 0) + 1

    # Weights
    score += severities["CRITICAL"] * 25
    score += severities["HIGH"] * 12
    score += severities["MEDIUM"] * 5
    score += severities["LOW"] * 1

    # Network connections detected
    if len(network_events) > 0:
        score += 20

    # In-memory decrypted payloads or unpacking detected
    if len(unpacked_payloads) > 0:
        score += 25

    # Clamp score to 100
    score = min(score, 100)

    if score >= 70:
        verdict = "MALICIOUS (High Threat)"
        color = "RED"
    elif score >= 40:
        verdict = "SUSPICIOUS (Anomalous Activity)"
        color = "ORANGE"
    elif score >= 20:
        verdict = "LOW RISK (Minor Alerts)"
        color = "YELLOW"
    else:
        verdict = "BENIGN / CLEAN (Standard Behavior)"
        color = "GREEN"

    return score, verdict, color


# ══════════════════════════════════════════════════════════════
#  SPEAKEASY EMULATION ENGINE
# ══════════════════════════════════════════════════════════════

def _run_speakeasy_emulation(file_path: str,
                             timeout: int = 15,
                             cmdline: str = "",
                             dump_memory: bool = True,
                             output_dir: Optional[str] = None) -> Dict[str, Any]:
    """
    Emulates the PE binary using Mandiant Speakeasy.
    Intercepts calls, extracts decrypted buffers, and tags MITRE ATT&CK.
    """
    import io
    import contextlib

    start_time = time.time()
    api_events = []
    mitre_map = {}
    network_events = []
    registry_events = []
    file_events = []
    process_events = []
    unpacked_payloads = []
    arch_detected = "x86"

    # Initialize Speakeasy emulator instance
    se = speakeasy.Speakeasy()

    sink = io.StringIO()
    try:
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            module = se.load_module(path=file_path)
            if hasattr(module, "arch"):
                arch_val = getattr(module, "arch", None)
                arch_detected = "x64" if arch_val in (64, "64", "x64", "AMD64") else "x86"
    except Exception as e:
        # If Speakeasy loader fails (e.g. malformed raw shellcode or packed header), raise for fallback
        raise RuntimeError(f"Speakeasy failed to load module: {e}")

    # Run emulation with timeout using a thread
    def _emu_worker():
        try:
            with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                se.run_module(module, all_entrypoints=True)
        except Exception:
            pass

    emu_thread = threading.Thread(target=_emu_worker, daemon=True)
    emu_thread.start()
    emu_thread.join(timeout=timeout)

    # Retrieve emulation report
    report = {}
    try:
        report = se.get_report()
    except Exception:
        pass

    # 1. Parse Entry Points & APIs
    entry_points = report.get("entry_points", [])
    for ep in entry_points:
        apis = ep.get("apis", [])
        for a in apis:
            api_name = a.get("api_name", "UnknownAPI")
            args = a.get("args", [])
            ret_val = a.get("ret_val", 0)

            cat, sev, mitre, desc = _classify_api(api_name)

            # Check if persistence targets Run/RunOnce
            if cat == "PERSISTENCE" and args:
                arg_str = " ".join(str(x) for x in args)
                if any(k in arg_str.lower() for k in ["run", "runonce", "winlogon", "services"]):
                    sev = "CRITICAL"
                    desc += " (Targeting Auto-Start Run Keys)"

            event_obj = {
                "api": api_name,
                "args": [str(x) for x in args],
                "ret_val": str(ret_val),
                "category": cat,
                "severity": sev,
                "mitre": mitre,
                "description": desc,
            }
            api_events.append(event_obj)

            # Accumulate MITRE techniques
            if mitre != "N/A":
                if mitre not in mitre_map:
                    tech_id, tech_name = mitre.split(":", 1) if ":" in mitre else (mitre, mitre)
                    mitre_map[mitre] = {
                        "id": tech_id.strip(),
                        "name": tech_name.strip(),
                        "count": 0,
                        "apis": set()
                    }
                mitre_map[mitre]["count"] += 1
                mitre_map[mitre]["apis"].add(api_name)

    # 2. Parse Network Events
    net_data = report.get("network", {})
    # DNS queries
    for dns in net_data.get("dns", []):
        network_events.append({
            "type": "DNS Query",
            "target": dns.get("query", "Unknown"),
            "details": f"Resolved: {dns.get('answers', [])}"
        })
    # HTTP requests
    for http in net_data.get("http", []):
        network_events.append({
            "type": "HTTP Request",
            "target": f"{http.get('server', '')}{http.get('uri', '')}",
            "details": f"Method: {http.get('method', 'GET')}, User-Agent: {http.get('user_agent', 'N/A')}"
        })
    # TCP connections
    for conn in net_data.get("connections", []):
        network_events.append({
            "type": "TCP Connection",
            "target": f"{conn.get('server', '')}:{conn.get('port', '')}",
            "details": f"Socket: {conn.get('socket', 'N/A')}"
        })

    # 3. Parse Registry Events
    reg_data = report.get("registry", [])
    for reg in reg_data:
        registry_events.append({
            "action": reg.get("event", "ACCESS"),
            "path": reg.get("path", "Unknown"),
            "value": reg.get("value_name", ""),
            "data": str(reg.get("data", ""))
        })

    # 4. Parse File Events & Dropped Files
    files_data = report.get("file_access", [])
    for fa in files_data:
        file_events.append({
            "action": fa.get("event", "ACCESS"),
            "path": fa.get("path", "Unknown"),
            "size": fa.get("size", 0)
        })

    # Dropped files in Speakeasy
    dropped = report.get("dropped_files", [])
    for d in dropped:
        filename = d.get("filename", "dropped.bin")
        data = d.get("data", b"")
        if isinstance(data, str):
            data = data.encode("latin1", errors="ignore")
        unpacked_payloads.append({
            "type": "Dropped File from Emulation",
            "name": filename,
            "size": len(data),
            "is_pe": data.startswith(b"MZ"),
            "bytes": data[:1024]
        })

    # 5. Scan Emulated Memory Pages for Decrypted Executable / PE Buffers
    try:
        if hasattr(se, "mem") and hasattr(se.mem, "get_allocations"):
            allocs = se.mem.get_allocations()
            for alloc in allocs:
                base = getattr(alloc, "base", 0)
                size = getattr(alloc, "size", 0)
                if size > 256:
                    mem_bytes = se.mem.read(base, min(size, 65536))
                    if mem_bytes and (mem_bytes.startswith(b"MZ") or b"PE\x00\x00" in mem_bytes[:1024]):
                        unpacked_payloads.append({
                            "type": "Decrypted In-Memory PE Executable",
                            "name": f"unpacked_0x{base:08X}.bin",
                            "size": len(mem_bytes),
                            "is_pe": True,
                            "base_address": f"0x{base:08X}",
                            "bytes": mem_bytes
                        })
    except Exception:
        pass

    # If user wants payloads dumped to disk
    if dump_memory and output_dir and unpacked_payloads:
        os.makedirs(output_dir, exist_ok=True)
        for i, payload in enumerate(unpacked_payloads):
            raw_bytes = payload.get("bytes", b"")
            if raw_bytes:
                dump_path = os.path.join(output_dir, f"payload_{i+1}_{payload.get('name', 'dump.bin')}")
                try:
                    with open(dump_path, "wb") as f_out:
                        f_out.write(raw_bytes)
                    payload["dumped_path"] = dump_path
                except Exception:
                    pass

    # Convert MITRE map to sorted list
    mitre_list = []
    for k, v in mitre_map.items():
        v["apis"] = sorted(list(v["apis"]))
        mitre_list.append(v)
    mitre_list.sort(key=lambda x: x["count"], reverse=True)

    # API summary statistics
    api_summary = {"TOTAL": len(api_events), "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for ev in api_events:
        sev = ev.get("severity", "INFO")
        api_summary[sev] = api_summary.get(sev, 0) + 1

    elapsed = round(time.time() - start_time, 2)
    score, verdict, color = calculate_emulation_risk(api_events, network_events, unpacked_payloads)

    return {
        "status": "success",
        "engine": "Speakeasy (CPU Emulation x86/x64)",
        "file_path": file_path,
        "arch": arch_detected,
        "execution_time": elapsed,
        "api_events": api_events,
        "api_summary": api_summary,
        "network_events": network_events,
        "registry_events": registry_events,
        "file_events": file_events,
        "process_events": process_events,
        "mitre_techniques": mitre_list,
        "unpacked_payloads": unpacked_payloads,
        "behavioral_score": score,
        "verdict": verdict,
        "verdict_color": color,
    }


# ══════════════════════════════════════════════════════════════
#  STATIC HEURISTIC EMULATION & UNPACKING TRACER (FALLBACK)
# ══════════════════════════════════════════════════════════════

def _run_heuristic_simulation(file_path: str,
                              dump_memory: bool = False,
                              output_dir: Optional[str] = None) -> Dict[str, Any]:
    """
    Fallback behavioral analyzer if Speakeasy encounters unsupported architectures or instructions.
    Performs entry-point disassembly, unpacker loop detection, and static API behavioral simulation.
    """
    start_time = time.time()
    api_events = []
    mitre_map = {}
    unpacked_payloads = []
    arch_detected = "x86"

    if not PEFILE_AVAILABLE or not os.path.isfile(file_path):
        return {
            "status": "error",
            "engine": "Static Behavioral Tracer (Fallback)",
            "message": "pefile library unavailable or target file does not exist."
        }

    try:
        pe = pefile.PE(file_path)
    except Exception as e:
        return {
            "status": "error",
            "engine": "Static Behavioral Tracer (Fallback)",
            "message": f"Could not parse binary as PE: {e}"
        }

    # Detect Architecture
    if hasattr(pe, "FILE_HEADER"):
        if pe.FILE_HEADER.Machine == 0x8664:
            arch_detected = "x64"
        elif pe.FILE_HEADER.Machine == 0x014c:
            arch_detected = "x86"

    # Analyze Imports statically to construct simulated behavioral trace
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode("utf-8", errors="ignore") if entry.dll else "UNKNOWN"
            for imp in entry.imports:
                if imp.name:
                    api_name = imp.name.decode("utf-8", errors="ignore")
                    cat, sev, mitre, desc = _classify_api(api_name)
                    if sev in ("CRITICAL", "HIGH", "MEDIUM"):
                        api_events.append({
                            "api": f"{dll_name}!{api_name}",
                            "args": ["(Static Simulation)"],
                            "ret_val": "0x1",
                            "category": cat,
                            "severity": sev,
                            "mitre": mitre,
                            "description": desc
                        })
                        if mitre != "N/A":
                            if mitre not in mitre_map:
                                tech_id, tech_name = mitre.split(":", 1) if ":" in mitre else (mitre, mitre)
                                mitre_map[mitre] = {
                                    "id": tech_id.strip(),
                                    "name": tech_name.strip(),
                                    "count": 0,
                                    "apis": set()
                                }
                            mitre_map[mitre]["count"] += 1
                            mitre_map[mitre]["apis"].add(api_name)

    # Disassemble entry point code using Capstone to look for decryption loops (XOR, ROR, ROL)
    entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_data = pe.get_data(entry_point, 256)

    if CAPSTONE_AVAILABLE and ep_data:
        cs_arch = capstone.CS_ARCH_X86
        cs_mode = capstone.CS_MODE_64 if arch_detected == "x64" else capstone.CS_MODE_32
        md = capstone.Cs(cs_arch, cs_mode)

        instructions = list(md.disasm(ep_data, entry_point))
        # Look for loop and arithmetic instructions characteristic of unpacker stubs
        loop_instructions = [ins for ins in instructions if ins.mnemonic in ("xor", "rol", "ror", "sub", "add", "loop", "jnz")]
        if len(loop_instructions) >= 3:
            api_events.append({
                "api": "UNPACKER_STUB_DETECTED",
                "args": [f"Decryption loop found at Entry Point 0x{entry_point:08X}"],
                "ret_val": "TRUE",
                "category": "EVASION",
                "severity": "HIGH",
                "mitre": "T1027.002: Software Packing",
                "description": "Detected dynamic unpacking loop instructions (XOR/ROL/ROR) at binary entry point"
            })
            mitre_key = "T1027.002: Software Packing"
            if mitre_key not in mitre_map:
                mitre_map[mitre_key] = {"id": "T1027.002", "name": "Software Packing", "count": 1, "apis": {"UnpackerStub"}}

    # Check for embedded PE inside overlay or high entropy section
    for section in pe.sections:
        sec_name = section.Name.decode("utf-8", errors="ignore").strip("\x00")
        sec_data = section.get_data()
        if len(sec_data) > 512:
            # Calculate entropy
            entropy = 0.0
            byte_counts = [0] * 256
            for b in sec_data:
                byte_counts[b] += 1
            for count in byte_counts:
                if count > 0:
                    p = count / len(sec_data)
                    entropy -= p * math.log2(p)

            # High entropy section (> 7.2) indicates encrypted payload
            if entropy >= 7.2:
                unpacked_payloads.append({
                    "type": "Encrypted / Packed Binary Section",
                    "name": f"section_{sec_name}.bin",
                    "size": len(sec_data),
                    "is_pe": False,
                    "entropy": round(entropy, 2),
                    "bytes": sec_data[:1024]
                })

    mitre_list = []
    for k, v in mitre_map.items():
        v["apis"] = sorted(list(v["apis"]))
        mitre_list.append(v)
    mitre_list.sort(key=lambda x: x["count"], reverse=True)

    api_summary = {"TOTAL": len(api_events), "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for ev in api_events:
        sev = ev.get("severity", "INFO")
        api_summary[sev] = api_summary.get(sev, 0) + 1

    elapsed = round(time.time() - start_time, 2)
    score, verdict, color = calculate_emulation_risk(api_events, [], unpacked_payloads)

    return {
        "status": "fallback",
        "engine": "Static Behavioral Simulation (Fallback)",
        "file_path": file_path,
        "arch": arch_detected,
        "execution_time": elapsed,
        "api_events": api_events,
        "api_summary": api_summary,
        "network_events": [],
        "registry_events": [],
        "file_events": [],
        "process_events": [],
        "mitre_techniques": mitre_list,
        "unpacked_payloads": unpacked_payloads,
        "behavioral_score": score,
        "verdict": verdict,
        "verdict_color": color,
    }


# ══════════════════════════════════════════════════════════════
#  MAIN ENTRY POINT FOR EMULATION
# ══════════════════════════════════════════════════════════════

def emulate_binary(file_path: str,
                   timeout: int = 15,
                   cmdline: str = "",
                   dump_memory: bool = True,
                   output_dir: Optional[str] = None) -> Dict[str, Any]:
    """
    Main entry point for emulating a PE binary.
    Attempts hardware-isolated Speakeasy emulation first; gracefully falls back
    to static heuristic simulation if Speakeasy is unavailable or encounters errors.
    """
    if not os.path.isfile(file_path):
        return {
            "status": "error",
            "message": f"File does not exist: {file_path}"
        }

    # If output directory is not specified, default to 'reports/dumps'
    if dump_memory and not output_dir:
        output_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reports", "dumps")

    # Attempt primary Speakeasy emulation
    if SPEAKEASY_AVAILABLE:
        try:
            return _run_speakeasy_emulation(file_path, timeout=timeout, cmdline=cmdline,
                                           dump_memory=dump_memory, output_dir=output_dir)
        except Exception as e:
            # Fallback on exception
            fallback_res = _run_heuristic_simulation(file_path, dump_memory=dump_memory, output_dir=output_dir)
            fallback_res["note"] = f"Speakeasy emulation error: {e}. Reverted to static behavioral tracer."
            return fallback_res

    # If Speakeasy not available
    fallback_res = _run_heuristic_simulation(file_path, dump_memory=dump_memory, output_dir=output_dir)
    fallback_res["note"] = "Speakeasy emulator engine not installed. Running static behavioral tracer."
    return fallback_res


if __name__ == "__main__":
    if len(sys.argv) > 1:
        target = sys.argv[1]
        print(f"Emulating: {target}")
        res = emulate_binary(target, timeout=10)
        print(f"Status: {res.get('status')}")
        print(f"Engine: {res.get('engine')}")
        print(f"Score: {res.get('behavioral_score')} — {res.get('verdict')}")
        print(f"APIs Intercepted: {len(res.get('api_events', []))}")
        print(f"MITRE Techniques: {len(res.get('mitre_techniques', []))}")
        for t in res.get("mitre_techniques", []):
            print(f"  [+] {t['id']} ({t['name']}) -> {t['apis']}")
    else:
        print("Usage: python emulator.py <path_to_pe>")
