"""
YaraGen-AI - File Analyzer
=============================

Analyze PE, ELF, and Mach-O files to extract suspicious indicators:
- Suspicious API imports
- Anomalous sections
- Entropy analysis
- Packer detection
- String extraction

Author: Ayi NEDJIMI
Website: https://ayinedjimi-consultants.fr
"""

from __future__ import annotations

import logging
import math
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

# Suspicious Win32 API imports commonly used by malware
SUSPICIOUS_IMPORTS: Dict[str, str] = {
    "VirtualAlloc": "Memory allocation (shellcode loading)",
    "VirtualAllocEx": "Remote memory allocation (process injection)",
    "VirtualProtect": "Memory protection change (DEP bypass)",
    "VirtualProtectEx": "Remote memory protection change",
    "WriteProcessMemory": "Write to remote process (injection)",
    "ReadProcessMemory": "Read remote process memory",
    "CreateRemoteThread": "Create thread in remote process (injection)",
    "CreateRemoteThreadEx": "Create thread in remote process",
    "NtCreateThreadEx": "Low-level thread creation (evasion)",
    "RtlCreateUserThread": "Low-level thread creation",
    "QueueUserAPC": "APC injection technique",
    "NtQueueApcThread": "Low-level APC injection",
    "SetWindowsHookExA": "Hooking API (keylogger, injection)",
    "SetWindowsHookExW": "Hooking API (keylogger, injection)",
    "GetProcAddress": "Dynamic API resolution (evasion)",
    "LoadLibraryA": "Dynamic DLL loading",
    "LoadLibraryW": "Dynamic DLL loading",
    "LoadLibraryExA": "Dynamic DLL loading with flags",
    "GetModuleHandleA": "Module handle retrieval",
    "WinExec": "Command execution",
    "CreateProcessA": "Process creation",
    "CreateProcessW": "Process creation",
    "ShellExecuteA": "Shell command execution",
    "ShellExecuteW": "Shell command execution",
    "ShellExecuteExA": "Shell command execution",
    "URLDownloadToFileA": "File download from URL",
    "URLDownloadToFileW": "File download from URL",
    "InternetOpenA": "Internet connectivity",
    "InternetOpenW": "Internet connectivity",
    "InternetOpenUrlA": "URL access",
    "HttpOpenRequestA": "HTTP request",
    "HttpSendRequestA": "HTTP request send",
    "WinHttpOpen": "WinHTTP connectivity",
    "WinHttpConnect": "WinHTTP connection",
    "WSAStartup": "Winsock initialization (networking)",
    "socket": "Socket creation",
    "connect": "Socket connection",
    "send": "Socket data send",
    "recv": "Socket data receive",
    "RegSetValueExA": "Registry modification",
    "RegSetValueExW": "Registry modification",
    "RegCreateKeyExA": "Registry key creation (persistence)",
    "RegCreateKeyExW": "Registry key creation (persistence)",
    "CryptEncrypt": "Data encryption (ransomware)",
    "CryptDecrypt": "Data decryption",
    "CryptGenKey": "Cryptographic key generation",
    "CryptDeriveKey": "Key derivation",
    "BCryptEncrypt": "BCrypt encryption",
    "AdjustTokenPrivileges": "Privilege manipulation",
    "OpenProcessToken": "Token access (privilege escalation)",
    "LookupPrivilegeValueA": "Privilege lookup",
    "ImpersonateLoggedOnUser": "User impersonation",
    "DuplicateTokenEx": "Token duplication",
    "IsDebuggerPresent": "Anti-debugging check",
    "CheckRemoteDebuggerPresent": "Anti-debugging check",
    "NtQueryInformationProcess": "Process info (anti-analysis)",
    "GetTickCount": "Timing check (anti-sandbox)",
    "Sleep": "Execution delay (anti-sandbox)",
    "MiniDumpWriteDump": "Process dump (credential theft)",
    "NtUnmapViewOfSection": "Section unmapping (process hollowing)",
    "AmsiScanBuffer": "AMSI interaction (potential bypass)",
    "EtwEventWrite": "ETW interaction (potential bypass)",
}

# Known packer signatures
PACKER_SIGNATURES: Dict[str, bytes] = {
    "UPX": b"UPX0",
    "UPX!": b"UPX!",
    "ASPack": b".aspack",
    "PECompact": b"PEC2",
    "Themida": b".themida",
    "VMProtect": b".vmp0",
    "Enigma": b".enigma",
    "MPRESS": b".MPRESS",
    "NSPack": b".nsp0",
    "PEtite": b".petite",
}

# Standard PE section names
STANDARD_SECTIONS = {".text", ".data", ".rdata", ".rsrc", ".reloc", ".bss", ".idata", ".edata", ".tls", ".pdata"}


@dataclass
class SectionInfo:
    """Information about a file section."""
    name: str
    virtual_size: int
    raw_size: int
    entropy: float
    is_executable: bool
    is_writable: bool
    is_anomalous: bool
    anomaly_reasons: List[str] = field(default_factory=list)


@dataclass
class AnalysisResult:
    """Complete file analysis result."""
    file_path: str
    file_size: int
    file_type: str
    md5: str
    sha1: str
    sha256: str
    is_pe: bool = False
    is_elf: bool = False
    is_macho: bool = False
    is_packed: bool = False
    packer_name: str = ""
    overall_entropy: float = 0.0
    suspicious_imports: List[Dict[str, str]] = field(default_factory=list)
    suspicious_strings: List[str] = field(default_factory=list)
    sections: List[SectionInfo] = field(default_factory=list)
    anomalies: List[str] = field(default_factory=list)
    risk_indicators: List[str] = field(default_factory=list)
    risk_score: float = 0.0


class FileAnalyzer:
    """
    Analyzes binary files to extract suspicious indicators for YARA rule
    generation. Supports PE, ELF, and Mach-O formats.
    """

    def __init__(self, min_string_length: int = 6):
        self.min_string_length = min_string_length

    def analyze(self, file_path: str) -> AnalysisResult:
        """Perform full analysis of a file."""
        import hashlib

        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        data = path.read_bytes()
        file_size = len(data)

        result = AnalysisResult(
            file_path=str(path.resolve()),
            file_size=file_size,
            file_type=self._detect_file_type(data),
            md5=hashlib.md5(data).hexdigest(),
            sha1=hashlib.sha1(data).hexdigest(),
            sha256=hashlib.sha256(data).hexdigest(),
        )

        # Overall entropy
        result.overall_entropy = self._calculate_entropy(data)

        # File type specific analysis
        if data[:2] == b"MZ":
            result.is_pe = True
            self._analyze_pe(data, result)
        elif data[:4] == b"\x7fELF":
            result.is_elf = True
            self._analyze_elf(data, result)
        elif data[:4] in (b"\xCE\xFA\xED\xFE", b"\xCF\xFA\xED\xFE"):
            result.is_macho = True
            self._analyze_macho(data, result)

        # Packer detection
        self._detect_packer(data, result)

        # String analysis
        result.suspicious_strings = self._extract_suspicious_strings(data)

        # Compute risk score
        result.risk_score = self._compute_risk_score(result)

        return result

    def _detect_file_type(self, data: bytes) -> str:
        """Detect file type from magic bytes."""
        if len(data) < 4:
            return "unknown"
        if data[:2] == b"MZ":
            return "PE"
        elif data[:4] == b"\x7fELF":
            return "ELF"
        elif data[:4] == b"\xCE\xFA\xED\xFE":
            return "Mach-O (32-bit)"
        elif data[:4] == b"\xCF\xFA\xED\xFE":
            return "Mach-O (64-bit)"
        elif data[:4] == b"%PDF":
            return "PDF"
        elif data[:2] == b"PK":
            return "ZIP/Office"
        elif data[:8] == b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1":
            return "OLE (Legacy Office)"
        elif data[:3] == b"{\\":
            return "RTF"
        else:
            return "unknown"

    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data."""
        if not data:
            return 0.0

        counter = Counter(data)
        length = len(data)
        entropy = 0.0

        for count in counter.values():
            if count > 0:
                probability = count / length
                entropy -= probability * math.log2(probability)

        return round(entropy, 4)

    def _analyze_pe(self, data: bytes, result: AnalysisResult) -> None:
        """Analyze PE file structure."""
        try:
            # Try using pefile if available
            import pefile
            pe = pefile.PE(data=data, fast_load=False)
            self._analyze_pe_with_pefile(pe, result)
            pe.close()
        except ImportError:
            # Fallback to manual PE parsing
            self._analyze_pe_manual(data, result)
        except Exception as exc:
            logger.warning("PE analysis error: %s", exc)
            result.anomalies.append(f"PE parsing error: {exc}")

    def _analyze_pe_with_pefile(self, pe: Any, result: AnalysisResult) -> None:
        """Analyze PE using pefile library."""
        # Sections
        for section in pe.sections:
            try:
                name = section.Name.decode("utf-8", errors="ignore").strip("\x00")
            except (UnicodeDecodeError, AttributeError):
                name = "unknown"

            section_data = section.get_data()
            entropy = self._calculate_entropy(section_data)

            is_exec = bool(section.Characteristics & 0x20000000)
            is_write = bool(section.Characteristics & 0x80000000)

            anomaly_reasons = []
            is_anomalous = False

            # High entropy section (possible packing/encryption)
            if entropy > 7.0:
                anomaly_reasons.append(f"Very high entropy ({entropy:.2f})")
                is_anomalous = True
                result.risk_indicators.append(
                    f"High entropy section '{name}' ({entropy:.2f})"
                )

            # Executable and writable
            if is_exec and is_write:
                anomaly_reasons.append("Section is both executable and writable")
                is_anomalous = True
                result.risk_indicators.append(
                    f"RWX section '{name}'"
                )

            # Non-standard section name
            if name not in STANDARD_SECTIONS and not name.startswith("."):
                anomaly_reasons.append(f"Non-standard section name: {name}")
                is_anomalous = True

            # Raw size much smaller than virtual size
            if section.SizeOfRawData > 0 and section.Misc_VirtualSize > 0:
                ratio = section.Misc_VirtualSize / section.SizeOfRawData
                if ratio > 10:
                    anomaly_reasons.append(
                        f"Virtual/Raw size ratio: {ratio:.1f}"
                    )
                    is_anomalous = True

            result.sections.append(SectionInfo(
                name=name,
                virtual_size=section.Misc_VirtualSize,
                raw_size=section.SizeOfRawData,
                entropy=entropy,
                is_executable=is_exec,
                is_writable=is_write,
                is_anomalous=is_anomalous,
                anomaly_reasons=anomaly_reasons,
            ))

        # Imports
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in entry.imports:
                    if imp.name:
                        name = imp.name.decode("utf-8", errors="ignore")
                        if name in SUSPICIOUS_IMPORTS:
                            result.suspicious_imports.append({
                                "name": name,
                                "dll": entry.dll.decode("utf-8", errors="ignore") if entry.dll else "",
                                "description": SUSPICIOUS_IMPORTS[name],
                            })

        # Check for TLS callbacks (anti-debugging)
        if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
            result.anomalies.append("TLS callbacks present (anti-analysis)")
            result.risk_indicators.append("TLS callbacks detected")

        # Check entry point
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if ep == 0:
            result.anomalies.append("Entry point is 0 (anomalous)")

    def _analyze_pe_manual(self, data: bytes, result: AnalysisResult) -> None:
        """Manual PE parsing without pefile library."""
        if len(data) < 64:
            result.anomalies.append("File too small for valid PE")
            return

        # Get PE header offset
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_offset + 4 > len(data):
            result.anomalies.append("Invalid PE header offset")
            return

        # Verify PE signature
        if data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
            result.anomalies.append("Invalid PE signature")
            return

        # COFF header
        coff_offset = pe_offset + 4
        if coff_offset + 20 > len(data):
            return

        num_sections = struct.unpack_from("<H", data, coff_offset + 2)[0]
        optional_size = struct.unpack_from("<H", data, coff_offset + 16)[0]

        # Section headers
        section_offset = coff_offset + 20 + optional_size
        for i in range(num_sections):
            offset = section_offset + i * 40
            if offset + 40 > len(data):
                break

            name_raw = data[offset:offset + 8]
            try:
                name = name_raw.decode("utf-8", errors="ignore").strip("\x00")
            except UnicodeDecodeError:
                name = f"section_{i}"

            vsize = struct.unpack_from("<I", data, offset + 8)[0]
            rsize = struct.unpack_from("<I", data, offset + 16)[0]
            roffset = struct.unpack_from("<I", data, offset + 20)[0]
            chars = struct.unpack_from("<I", data, offset + 36)[0]

            is_exec = bool(chars & 0x20000000)
            is_write = bool(chars & 0x80000000)

            # Calculate section entropy
            section_data = data[roffset:roffset + rsize] if roffset + rsize <= len(data) else b""
            entropy = self._calculate_entropy(section_data)

            anomaly_reasons = []
            is_anomalous = False

            if entropy > 7.0:
                anomaly_reasons.append(f"High entropy: {entropy:.2f}")
                is_anomalous = True
            if is_exec and is_write:
                anomaly_reasons.append("RWX section")
                is_anomalous = True

            result.sections.append(SectionInfo(
                name=name,
                virtual_size=vsize,
                raw_size=rsize,
                entropy=entropy,
                is_executable=is_exec,
                is_writable=is_write,
                is_anomalous=is_anomalous,
                anomaly_reasons=anomaly_reasons,
            ))

        # Search for suspicious API strings in import table area
        api_strings = self._extract_ascii_strings(data)
        for s in api_strings:
            if s in SUSPICIOUS_IMPORTS:
                result.suspicious_imports.append({
                    "name": s,
                    "dll": "",
                    "description": SUSPICIOUS_IMPORTS[s],
                })

    def _analyze_elf(self, data: bytes, result: AnalysisResult) -> None:
        """Basic ELF analysis."""
        if len(data) < 64:
            result.anomalies.append("File too small for valid ELF")
            return

        # ELF class
        ei_class = data[4]
        if ei_class == 1:
            result.file_type = "ELF (32-bit)"
        elif ei_class == 2:
            result.file_type = "ELF (64-bit)"

        # Check for stripped binary
        # Simple heuristic: look for .symtab section
        if b".symtab" not in data:
            result.anomalies.append("Binary appears stripped (no .symtab)")

        # Look for suspicious strings
        suspicious_elf_strings = [
            b"/bin/sh", b"/bin/bash", b"/tmp/", b"/dev/shm/",
            b"socket", b"connect", b"execve", b"ptrace",
            b"LD_PRELOAD", b"/proc/self/", b"memfd_create",
        ]
        for s in suspicious_elf_strings:
            if s in data:
                result.risk_indicators.append(
                    f"Contains suspicious string: {s.decode('ascii', errors='ignore')}"
                )

    def _analyze_macho(self, data: bytes, result: AnalysisResult) -> None:
        """Basic Mach-O analysis."""
        if len(data) < 32:
            result.anomalies.append("File too small for valid Mach-O")
            return

        suspicious_macho_strings = [
            b"/bin/sh", b"/bin/bash", b"osascript",
            b"NSAppleScript", b"launchctl",
            b"com.apple.", b"/Library/LaunchAgents",
            b"/Library/LaunchDaemons",
        ]
        for s in suspicious_macho_strings:
            if s in data:
                result.risk_indicators.append(
                    f"Contains string: {s.decode('ascii', errors='ignore')}"
                )

    def _detect_packer(self, data: bytes, result: AnalysisResult) -> None:
        """Detect known packers."""
        for packer_name, signature in PACKER_SIGNATURES.items():
            if signature in data:
                result.is_packed = True
                result.packer_name = packer_name
                result.risk_indicators.append(f"Packer detected: {packer_name}")
                break

        # High overall entropy suggests packing
        if result.overall_entropy > 7.2:
            result.risk_indicators.append(
                f"High overall entropy ({result.overall_entropy:.2f}) suggests packing"
            )
            if not result.is_packed:
                result.is_packed = True
                result.packer_name = "Unknown (entropy-based)"

    def _extract_ascii_strings(self, data: bytes) -> List[str]:
        """Extract ASCII strings from binary data."""
        pattern = rb"[\x20-\x7E]{" + str(self.min_string_length).encode() + rb",}"
        matches = re.findall(pattern, data)
        result = []
        seen: Set[str] = set()
        for m in matches:
            s = m.decode("ascii", errors="ignore").strip()
            if s and s not in seen and len(s) <= 256:
                seen.add(s)
                result.append(s)
        return result

    def _extract_suspicious_strings(self, data: bytes) -> List[str]:
        """Extract strings that match suspicious patterns."""
        all_strings = self._extract_ascii_strings(data)
        suspicious = []

        patterns = [
            re.compile(r"cmd\.exe", re.IGNORECASE),
            re.compile(r"powershell", re.IGNORECASE),
            re.compile(r"WScript\.Shell", re.IGNORECASE),
            re.compile(r"VirtualAlloc", re.IGNORECASE),
            re.compile(r"CreateRemoteThread", re.IGNORECASE),
            re.compile(r"WriteProcessMemory", re.IGNORECASE),
            re.compile(r"mimikatz", re.IGNORECASE),
            re.compile(r"sekurlsa", re.IGNORECASE),
            re.compile(r"Invoke-Expression", re.IGNORECASE),
            re.compile(r"FromBase64String", re.IGNORECASE),
            re.compile(r"DownloadString", re.IGNORECASE),
            re.compile(r"Net\.WebClient", re.IGNORECASE),
            re.compile(r"https?://\d+\.\d+\.\d+\.\d+", re.IGNORECASE),
            re.compile(r"\\\\[\w.]+\\[A-Za-z$]+", re.IGNORECASE),  # UNC paths
            re.compile(r"bitcoin|monero|ethereum|wallet", re.IGNORECASE),
            re.compile(r"ransom|decrypt|encrypt.*files", re.IGNORECASE),
        ]

        for s in all_strings:
            for p in patterns:
                if p.search(s):
                    suspicious.append(s)
                    break

        return suspicious

    def _compute_risk_score(self, result: AnalysisResult) -> float:
        """Compute overall risk score (0-100) based on analysis findings."""
        score = 0.0

        # Suspicious imports (up to 40 points)
        import_score = min(40.0, len(result.suspicious_imports) * 3.0)
        score += import_score

        # Suspicious strings (up to 20 points)
        string_score = min(20.0, len(result.suspicious_strings) * 2.0)
        score += string_score

        # Packer detection (15 points)
        if result.is_packed:
            score += 15.0

        # High entropy (up to 10 points)
        if result.overall_entropy > 7.0:
            score += 10.0
        elif result.overall_entropy > 6.5:
            score += 5.0

        # Anomalous sections (up to 10 points)
        anomalous_count = sum(1 for s in result.sections if s.is_anomalous)
        score += min(10.0, anomalous_count * 3.0)

        # Risk indicators (up to 5 points)
        score += min(5.0, len(result.risk_indicators) * 0.5)

        return min(100.0, score)

    def generate_summary(self, result: AnalysisResult) -> str:
        """Generate a human-readable analysis summary."""
        lines = [
            f"File Analysis Summary",
            f"{'=' * 50}",
            f"File: {result.file_path}",
            f"Type: {result.file_type}",
            f"Size: {result.file_size:,} bytes",
            f"MD5:  {result.md5}",
            f"SHA256: {result.sha256}",
            f"Entropy: {result.overall_entropy:.4f}",
            f"Packed: {'Yes (' + result.packer_name + ')' if result.is_packed else 'No'}",
            f"Risk Score: {result.risk_score:.1f}/100",
            "",
        ]

        if result.suspicious_imports:
            lines.append(f"Suspicious Imports ({len(result.suspicious_imports)}):")
            for imp in result.suspicious_imports[:15]:
                lines.append(f"  - {imp['name']}: {imp['description']}")
            lines.append("")

        if result.sections:
            lines.append("Sections:")
            for sec in result.sections:
                flag = " [!]" if sec.is_anomalous else ""
                lines.append(
                    f"  {sec.name:10s} | Entropy: {sec.entropy:.2f} | "
                    f"RawSize: {sec.raw_size:>8} | "
                    f"{'X' if sec.is_executable else '-'}"
                    f"{'W' if sec.is_writable else '-'}{flag}"
                )
            lines.append("")

        if result.suspicious_strings:
            lines.append(f"Suspicious Strings ({len(result.suspicious_strings)}):")
            for s in result.suspicious_strings[:20]:
                lines.append(f"  - {s[:80]}")
            lines.append("")

        if result.anomalies:
            lines.append("Anomalies:")
            for a in result.anomalies:
                lines.append(f"  - {a}")

        return "\n".join(lines)
