# BitWitness

**Digital Forensics, Static Malware Analysis & Behavioral Micro-Sandbox Framework — v4.1**

BitWitness is a Python-based digital forensics and malware triage framework for file integrity verification, binary header analysis, static malware analysis, Windows system forensics, behavioral CPU emulation, and threat detection. It ships with:

- **CLI** — rich terminal interface with animated output, color-coded results, and risk scoring
- **Desktop GUI** — modern dark-theme app built with CustomTkinter (`gui_app.py`)

Inspired by **PEStudio**, **Autopsy**, **YARA**, **Speakeasy**, **Process Explorer**, and **CFF Explorer**.

---

## Features

### Forensic Analysis
| Module | Description |
|--------|-------------|
| **Multi-Hash Integrity** | MD5, SHA-1, SHA-256, SHA-512 + ppdeep fuzzy hashing |
| **Header Analysis** | 50+ file signature detection (images, docs, executables, archives) |
| **Hex Dump Viewer** | xxd-style hex dump with ASCII sidebar and offset navigation |
| **File Entropy** | Shannon entropy scoring — detects packed/encrypted files |
| **Forensic Imaging** | Bit-for-bit file copy with progress bar and integrity check |
| **Metadata Extraction** | Timestamps, permissions, EXIF data (GPS, camera), PE version info |

### Malware Analysis & Behavioral Emulation
| Module | Description |
|--------|-------------|
| **PE Static Analysis** | Headers, sections, entropy, imports, exports, overlay detection |
| **Micro-Sandbox Emulation** | Safe in-memory x86/x64 CPU emulation (Speakeasy) — intercepts API calls (Injection, Persistence, C2), unpacks encrypted payloads |
| **MITRE ATT&CK Mapping** | Automated mapping of intercepted APIs and indicators to MITRE ATT&CK techniques |
| **Import Hash (Imphash)** | Malware family correlation via import table fingerprinting |
| **Resource Extraction** | Embedded resources — flags embedded PEs |
| **Digital Signature** | Authenticode signature presence check |
| **TLS Callbacks** | Pre-entry-point execution detection (anti-debug evasion) |
| **Debug Info / PDB** | Build environment fingerprinting via PDB paths |
| **Rich Header** | Compiler/linker build tool identification |
| **Suspicious API Detection** | Flags 80+ dangerous Windows API imports |
| **YARA Scanning** | 17 built-in rules: packers, shellcode, ransomware, C2, injection, crypto |
| **Strings Extraction** | ASCII & Unicode string extraction with suspicious pattern tagging |
| **VirusTotal Lookup** | Hash-based VT API v3 lookup — file is **never uploaded** |

### Windows Forensics (WinAPI — zero extra pip deps)
| Module | Description |
|--------|-------------|
| **ADS Scanner** | Detects hidden NTFS Alternate Data Streams (`FindFirstStreamW`) |
| **Process Analyzer** | Enumerates processes, flags LOLBins and suspicious locations |
| **Network Inspector** | Lists TCP/UDP connections with owning PIDs, flags suspicious ports |
| **Authenticode Verifier** | Validates PE digital signatures via Windows trust chain |
| **Event Log Reader** | Reads Security/System/Application logs for 30+ forensic event IDs |

### Reporting
| Format | Description |
|--------|-------------|
| **PDF** | Professional forensic PDF (fpdf2) with emulation timeline |
| **HTML** | Self-contained dark-themed HTML report with MITRE matrix |
| **JSON** | Structured export for automation / SIEM |
| **Risk Score** | 0–100 weighted risk score with color-coded verdict |

---

## Installation

```bash
# 1. Clone
git clone https://github.com/yourusername/BitWitness.git
cd BitWitness

# 2. Create virtual environment
python -m venv venv

# Windows
.\venv\Scripts\Activate.ps1

# Linux / macOS
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt
```

> **Note:** The 5 Windows Forensics modules use only `ctypes` — no additional packages needed for them.

---

## Usage

### CLI
```bash
cd modules
python main.py
```

### Desktop GUI
```bash
python gui_app.py
```

### Menu Options (CLI)
```
+──────────────────────────────────────────────────────────────+
│  SELECT OPERATION MODE                                       │
+──────────────────────────────────────────────────────────────+
│  ─── FORENSIC ANALYSIS ───                                   │
│   [1]  Full Forensic Analysis    hash+header+meta+imaging    │
│   [2]  Integrity Check           MD5/SHA-1/SHA-256/SHA-512   │
│   [3]  Header + Hex Dump         magic bytes + hex viewer    │
│   [4]  Forensic Imaging          bit-for-bit copy            │
│   [5]  Metadata Extraction       timestamps+EXIF+properties  │
│                                                              │
│  ─── MALWARE ANALYSIS ───                                    │
│   [6]  Full Malware Analysis     PE+strings+YARA+VT+Emu      │
│   [7]  PE Static Analysis        headers+imports+overlay     │
│   [8]  Strings Extraction        ASCII/Unicode strings       │
│   [9]  YARA Scan                 rule-based malware detect   │
│   [10] VirusTotal Lookup         hash-based VT check         │
│   [11] Micro-Sandbox Emulation   safe memory CPU emulation   │
│                                                              │
│  ─── REPORTING ───                                           │
│   [12] Generate Report           HTML/JSON/PDF export        │
│                                                              │
│  ─── WINDOWS FORENSICS ───                                   │
│   [13] ADS Scanner               hidden NTFS streams         │
│   [14] Process Analyzer          running process audit       │
│   [15] Network Inspector         active connections+PIDs     │
│   [16] Signature Verifier        Authenticode check          │
│   [17] Event Log Reader          security/system events      │
│                                                              │
│   [0]  Exit                                                  │
+──────────────────────────────────────────────────────────────+
```

---

## VirusTotal API Setup

Get a free API key at [virustotal.com](https://www.virustotal.com).

**Option 1** — `.vt_api_key` file in project root:
```bash
echo YOUR_API_KEY > .vt_api_key
```

**Option 2** — Environment variable:
```powershell
# Windows PowerShell
$env:VT_API_KEY = "YOUR_API_KEY"
```
```bash
# Linux / macOS
export VT_API_KEY="YOUR_API_KEY"
```

**Option 3** — Paste at runtime when prompted.

> Only the file's **SHA-256 hash** is sent to VirusTotal. The file itself is never uploaded.

---

## Project Structure

```
BitWitness/
├── modules/
│   ├── main.py                # CLI interface & menu system (16 modes)
│   ├── hex_engine.py          # 50+ file signatures, hex dump, entropy
│   ├── imaging.py             # Forensic bit-for-bit file copy
│   ├── integrity.py           # Multi-hash + ppdeep fuzzy hashing
│   ├── metadata_extractor.py  # File metadata, EXIF, PE version info
│   ├── pe_analyzer.py         # PE static analysis
│   ├── strings_extractor.py   # ASCII/Unicode string extraction
│   ├── vt_lookup.py           # VirusTotal API v3 hash lookup
│   ├── yara_scanner.py        # YARA scanning (17 built-in rules)
│   ├── emulator.py            # Behavioral CPU emulation & micro-sandbox (Speakeasy)
│   ├── report_generator.py    # PDF/HTML/JSON reports + risk scoring
│   ├── ads_scanner.py         # NTFS ADS scanner (WinAPI)
│   ├── process_analyzer.py    # Process audit (WinAPI)
│   ├── network_inspector.py   # Network connections inspector (WinAPI)
│   ├── sig_verifier.py        # Authenticode signature verifier (WinAPI)
│   ├── eventlog_reader.py     # Windows Event Log reader (WinAPI)
│   └── run_analysis.py        # One-shot analysis script
├── gui_app.py                 # Desktop GUI (CustomTkinter)
├── requirements.txt           # Python dependencies
├── launch_bitwitness.bat      # Windows batch launcher
├── create_shortcut.ps1        # PowerShell shortcut creator
├── .vt_api_key                # VirusTotal API key (user-created, git-ignored)
└── README.md
```

---

## YARA Rules

17 built-in rules covering:

| Category | Rules |
|----------|-------|
| **Packers** | UPX, MPRESS, VMProtect, Themida |
| **Execution** | PowerShell invocation, suspicious shell commands |
| **Shellcode** | NOP sleds, common shellcode patterns |
| **Network** | HTTP/FTP indicators, download functions |
| **Ransomware** | Encryption keywords, shadow deletion, bitcoin references |
| **Credential Theft** | Mimikatz signatures |
| **C2 Frameworks** | Cobalt Strike beacon indicators |
| **Injection** | Process injection API patterns |
| **Evasion** | Anti-debug, VM detection |
| **Persistence** | Registry run key modifications |
| **Encoded Payloads** | Base64-encoded PE files |
| **Crypto Mining** | Stratum pool connections, miner signatures |

Custom rules can be loaded by specifying a path at runtime.

---

## Disclaimer

> **This tool is intended for authorized forensic investigations and educational purposes only.**  
> Unauthorized use against systems you do not own or lack explicit permission to analyze is illegal. The authors are not responsible for any misuse.

---

## Author

**Rohit**

## License

For educational and authorized forensic use only.
