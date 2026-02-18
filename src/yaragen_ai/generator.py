"""
YaraGen-AI - YARA Rule Generator
==================================

Generate YARA rules from:
- Natural language descriptions (via LLM)
- File samples (auto-extract strings/patterns)
- Hash IOCs
- Behavioral signatures

Author: Ayi NEDJIMI
Website: https://ayinedjimi-consultants.fr
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from yaragen_ai.templates import (
    MALWARE_TEMPLATES,
    get_template_by_category,
    list_categories,
)

logger = logging.getLogger(__name__)

try:
    from openai import OpenAI
except ImportError:
    OpenAI = None  # type: ignore


# Common suspicious strings patterns
SUSPICIOUS_STRING_PATTERNS: List[str] = [
    r"cmd\.exe",
    r"powershell",
    r"WScript\.Shell",
    r"CreateObject",
    r"VirtualAlloc",
    r"VirtualProtect",
    r"WriteProcessMemory",
    r"CreateRemoteThread",
    r"NtCreateThread",
    r"RtlCreateUserThread",
    r"LoadLibrary[AW]?",
    r"GetProcAddress",
    r"WinExec",
    r"ShellExecute[AW]?",
    r"URLDownloadToFile",
    r"InternetOpen[AW]?",
    r"HttpOpenRequest",
    r"socket\s*\(",
    r"connect\s*\(",
    r"WSAStartup",
    r"RegSetValue",
    r"RegCreateKey",
    r"HKEY_LOCAL_MACHINE",
    r"CurrentVersion\\Run",
    r"schtasks",
    r"at\s+\d+:\d+",
    r"net\s+user",
    r"net\s+localgroup",
    r"mimikatz",
    r"sekurlsa",
    r"Invoke-Expression",
    r"IEX\s*\(",
    r"FromBase64String",
    r"System\.Reflection",
    r"Assembly\.Load",
    r"DownloadString",
    r"DownloadFile",
    r"Invoke-WebRequest",
    r"Start-Process",
    r"New-Object\s+Net\.WebClient",
    r"bypass\s+execution",
    r"-enc\s+",
    r"-nop\s+",
    r"-w\s+hidden",
    r"COMSPEC",
]

# Hex patterns for common malware signatures
COMMON_HEX_PATTERNS: Dict[str, str] = {
    "mz_header": "4D 5A",
    "pe_signature": "50 45 00 00",
    "elf_magic": "7F 45 4C 46",
    "macho_magic_32": "CE FA ED FE",
    "macho_magic_64": "CF FA ED FE",
    "upx_packed": "55 50 58 30",
    "upx_section": "55 50 58 21",
    "pdf_header": "25 50 44 46",
    "zip_header": "50 4B 03 04",
    "rar_header": "52 61 72 21",
    "office_header": "D0 CF 11 E0",
    "rtf_header": "7B 5C 72 74 66",
    "shellcode_nop": "90 90 90 90",
    "xor_loop_32": "31 C0 31 DB 31 C9",
}


class YaraGenerator:
    """
    Generates YARA rules from various inputs: descriptions, file samples,
    IOC hashes, and behavioral patterns.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: str = "gpt-4",
        base_url: Optional[str] = None,
    ):
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.model = model
        self.base_url = base_url
        self._client: Optional[Any] = None
        self._rule_counter: int = 0

        if OpenAI is not None and self.api_key:
            kwargs: Dict[str, Any] = {"api_key": self.api_key}
            if self.base_url:
                kwargs["base_url"] = self.base_url
            self._client = OpenAI(**kwargs)

    @property
    def llm_available(self) -> bool:
        return self._client is not None

    def generate_from_description(
        self,
        description: str,
        rule_name: Optional[str] = None,
        author: str = "Ayi NEDJIMI",
        tags: Optional[List[str]] = None,
    ) -> str:
        """
        Generate a YARA rule from a natural language description.
        Uses LLM if available, otherwise falls back to template matching.
        """
        if not description.strip():
            raise ValueError("Description cannot be empty")

        if rule_name is None:
            rule_name = self._generate_rule_name(description)

        if self.llm_available:
            return self._generate_via_llm(description, rule_name, author, tags)
        else:
            return self._generate_from_template(description, rule_name, author, tags)

    def generate_from_file(
        self,
        file_path: str,
        rule_name: Optional[str] = None,
        author: str = "Ayi NEDJIMI",
        min_string_length: int = 6,
        max_strings: int = 30,
    ) -> str:
        """
        Generate a YARA rule by analyzing a file sample.
        Extracts suspicious strings, computes hashes, and builds conditions.
        """
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        file_data = path.read_bytes()
        file_size = len(file_data)

        if rule_name is None:
            safe_name = re.sub(r"[^a-zA-Z0-9_]", "_", path.stem)
            rule_name = f"mal_{safe_name}"

        # Compute hashes
        md5 = hashlib.md5(file_data).hexdigest()
        sha1 = hashlib.sha1(file_data).hexdigest()
        sha256 = hashlib.sha256(file_data).hexdigest()

        # Extract strings
        ascii_strings = self._extract_ascii_strings(file_data, min_string_length)
        wide_strings = self._extract_wide_strings(file_data, min_string_length)

        # Filter for suspicious strings
        suspicious_ascii = self._filter_suspicious_strings(ascii_strings)
        suspicious_wide = self._filter_suspicious_strings(wide_strings)

        # Extract unique hex patterns
        hex_patterns = self._extract_hex_patterns(file_data)

        # Build the rule
        meta_section = self._build_meta(
            author=author,
            description=f"Auto-generated rule for {path.name}",
            md5=md5,
            sha1=sha1,
            sha256=sha256,
            file_size=file_size,
        )

        strings_section, string_names = self._build_strings_section(
            suspicious_ascii[:max_strings // 2],
            suspicious_wide[:max_strings // 4],
            hex_patterns[:max_strings // 4],
        )

        condition = self._build_condition(
            file_data, file_size, string_names, suspicious_ascii
        )

        rule = f"""rule {rule_name}
{{
{meta_section}

{strings_section}

    condition:
        {condition}
}}
"""
        return rule

    def generate_from_iocs(
        self,
        hashes: Optional[List[str]] = None,
        domains: Optional[List[str]] = None,
        ips: Optional[List[str]] = None,
        urls: Optional[List[str]] = None,
        rule_name: Optional[str] = None,
        author: str = "Ayi NEDJIMI",
    ) -> str:
        """Generate a YARA rule from IOC indicators."""
        if not any([hashes, domains, ips, urls]):
            raise ValueError("At least one IOC type must be provided")

        if rule_name is None:
            rule_name = f"ioc_campaign_{int(time.time())}"

        meta_lines = [
            f'        author = "{author}"',
            f'        date = "{datetime.utcnow().strftime("%Y-%m-%d")}"',
            f'        description = "IOC-based detection rule"',
            f'        reference = "https://ayinedjimi-consultants.fr"',
        ]

        string_lines = []
        string_names = []
        idx = 0

        # Add domain IOCs
        if domains:
            for domain in domains:
                name = f"$domain_{idx}"
                string_lines.append(f'        {name} = "{domain}" ascii wide nocase')
                string_names.append(name)
                idx += 1

        # Add IP IOCs
        if ips:
            for ip in ips:
                name = f"$ip_{idx}"
                string_lines.append(f'        {name} = "{ip}" ascii wide')
                string_names.append(name)
                idx += 1

        # Add URL IOCs
        if urls:
            for url in urls:
                # Escape special chars
                escaped = url.replace("\\", "\\\\").replace('"', '\\"')
                name = f"$url_{idx}"
                string_lines.append(f'        {name} = "{escaped}" ascii wide')
                string_names.append(name)
                idx += 1

        # Build condition
        if len(string_names) == 1:
            condition = string_names[0]
        elif len(string_names) <= 5:
            condition = f"any of ({', '.join(string_names)})"
        else:
            threshold = max(1, len(string_names) // 3)
            condition = f"{threshold} of ({', '.join(string_names)})"

        # Add hash conditions
        hash_conditions = []
        if hashes:
            for h in hashes:
                h = h.strip().lower()
                if len(h) == 32:
                    hash_conditions.append(f'hash.md5(0, filesize) == "{h}"')
                    meta_lines.append(f'        md5 = "{h}"')
                elif len(h) == 40:
                    hash_conditions.append(f'hash.sha1(0, filesize) == "{h}"')
                    meta_lines.append(f'        sha1 = "{h}"')
                elif len(h) == 64:
                    hash_conditions.append(f'hash.sha256(0, filesize) == "{h}"')
                    meta_lines.append(f'        sha256 = "{h}"')

        if hash_conditions and string_names:
            condition = f"({condition}) or ({' or '.join(hash_conditions)})"
        elif hash_conditions:
            condition = " or ".join(hash_conditions)

        # Build imports
        imports = ""
        if hash_conditions:
            imports = 'import "hash"\n\n'

        meta_section = "    meta:\n" + "\n".join(meta_lines)
        strings_section = "    strings:\n" + "\n".join(string_lines) if string_lines else ""

        rule = f"""{imports}rule {rule_name}
{{
{meta_section}

{strings_section}

    condition:
        {condition}
}}
"""
        return rule

    def generate_from_behavior(
        self,
        behaviors: List[str],
        rule_name: Optional[str] = None,
        author: str = "Ayi NEDJIMI",
    ) -> str:
        """
        Generate a YARA rule from behavioral descriptions.

        Supported behaviors:
        - process_injection
        - persistence_registry
        - persistence_scheduled_task
        - network_communication
        - credential_dumping
        - defense_evasion
        - file_encryption
        - data_exfiltration
        - command_execution
        - privilege_escalation
        """
        if not behaviors:
            raise ValueError("At least one behavior must be specified")

        if rule_name is None:
            rule_name = f"behavior_{'_'.join(behaviors[:3])}"

        behavior_strings: Dict[str, List[Tuple[str, str]]] = {
            "process_injection": [
                ("$pi_1", '"VirtualAllocEx" ascii wide'),
                ("$pi_2", '"WriteProcessMemory" ascii wide'),
                ("$pi_3", '"CreateRemoteThread" ascii wide'),
                ("$pi_4", '"NtCreateThreadEx" ascii wide'),
                ("$pi_5", '"QueueUserAPC" ascii wide'),
                ("$pi_6", '"NtMapViewOfSection" ascii wide'),
            ],
            "persistence_registry": [
                ("$pr_1", '"RegSetValueEx" ascii wide'),
                ("$pr_2", '"RegCreateKeyEx" ascii wide'),
                ("$pr_3", r'"Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase'),
                ("$pr_4", r'"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii wide nocase'),
                ("$pr_5", '"HKEY_LOCAL_MACHINE" ascii wide'),
                ("$pr_6", '"HKEY_CURRENT_USER" ascii wide'),
            ],
            "persistence_scheduled_task": [
                ("$ps_1", '"schtasks" ascii wide nocase'),
                ("$ps_2", '"/create" ascii wide nocase'),
                ("$ps_3", '"ITaskService" ascii wide'),
                ("$ps_4", '"Schedule.Service" ascii wide'),
                ("$ps_5", '"IRegisteredTask" ascii wide'),
            ],
            "network_communication": [
                ("$nc_1", '"WSAStartup" ascii wide'),
                ("$nc_2", '"InternetOpenA" ascii wide'),
                ("$nc_3", '"InternetOpenUrlA" ascii wide'),
                ("$nc_4", '"HttpSendRequest" ascii wide'),
                ("$nc_5", '"URLDownloadToFile" ascii wide'),
                ("$nc_6", '"WinHttpOpen" ascii wide'),
                ("$nc_7", '"socket" ascii wide'),
                ("$nc_8", '"connect" ascii wide'),
            ],
            "credential_dumping": [
                ("$cd_1", '"sekurlsa" ascii wide nocase'),
                ("$cd_2", '"mimikatz" ascii wide nocase'),
                ("$cd_3", '"lsass.exe" ascii wide nocase'),
                ("$cd_4", '"MiniDumpWriteDump" ascii wide'),
                ("$cd_5", '"samlib.dll" ascii wide nocase'),
                ("$cd_6", '"vaultcli.dll" ascii wide nocase'),
                ("$cd_7", '"dpapi" ascii wide nocase'),
            ],
            "defense_evasion": [
                ("$de_1", '"AmsiScanBuffer" ascii wide'),
                ("$de_2", '"EtwEventWrite" ascii wide'),
                ("$de_3", '"NtProtectVirtualMemory" ascii wide'),
                ("$de_4", '"VirtualProtect" ascii wide'),
                ("$de_5", '"SetWindowsHookEx" ascii wide'),
                ("$de_6", '"IsDebuggerPresent" ascii wide'),
                ("$de_7", '"CheckRemoteDebuggerPresent" ascii wide'),
            ],
            "file_encryption": [
                ("$fe_1", '"CryptEncrypt" ascii wide'),
                ("$fe_2", '"CryptGenKey" ascii wide'),
                ("$fe_3", '"CryptDeriveKey" ascii wide'),
                ("$fe_4", '"BCryptEncrypt" ascii wide'),
                ("$fe_5", '".encrypted" ascii wide nocase'),
                ("$fe_6", '".locked" ascii wide nocase'),
                ("$fe_7", '"YOUR FILES HAVE BEEN ENCRYPTED" ascii wide nocase'),
                ("$fe_8", '"DECRYPT_INSTRUCTION" ascii wide nocase'),
            ],
            "data_exfiltration": [
                ("$dx_1", '"FtpPutFile" ascii wide'),
                ("$dx_2", '"InternetWriteFile" ascii wide'),
                ("$dx_3", '"HttpSendRequest" ascii wide'),
                ("$dx_4", '"/upload" ascii wide nocase'),
                ("$dx_5", '"multipart/form-data" ascii wide nocase'),
                ("$dx_6", '"CloudFlare" ascii wide nocase'),
                ("$dx_7", '"pastebin.com" ascii wide nocase'),
            ],
            "command_execution": [
                ("$ce_1", '"cmd.exe" ascii wide nocase'),
                ("$ce_2", '"powershell" ascii wide nocase'),
                ("$ce_3", '"WScript.Shell" ascii wide'),
                ("$ce_4", '"CreateProcess" ascii wide'),
                ("$ce_5", '"ShellExecute" ascii wide'),
                ("$ce_6", '"WinExec" ascii wide'),
                ("$ce_7", '"/c " ascii wide'),
            ],
            "privilege_escalation": [
                ("$pe_1", '"SeDebugPrivilege" ascii wide'),
                ("$pe_2", '"AdjustTokenPrivileges" ascii wide'),
                ("$pe_3", '"OpenProcessToken" ascii wide'),
                ("$pe_4", '"LookupPrivilegeValue" ascii wide'),
                ("$pe_5", '"ImpersonateLoggedOnUser" ascii wide'),
                ("$pe_6", '"DuplicateTokenEx" ascii wide'),
            ],
        }

        all_strings = []
        condition_parts = []

        for behavior in behaviors:
            if behavior in behavior_strings:
                strings = behavior_strings[behavior]
                all_strings.extend(strings)
                names = [s[0] for s in strings]
                threshold = max(2, len(names) // 2)
                condition_parts.append(
                    f"{threshold} of ({', '.join(names)})"
                )

        if not all_strings:
            raise ValueError(f"Unknown behaviors: {behaviors}")

        meta_section = self._build_meta(
            author=author,
            description=f"Behavioral detection: {', '.join(behaviors)}",
        )

        strings_lines = "\n".join(
            f"        {name} = {value}" for name, value in all_strings
        )
        strings_section = f"    strings:\n{strings_lines}"

        if len(condition_parts) == 1:
            condition = condition_parts[0]
        else:
            condition = " and\n        ".join(f"({cp})" for cp in condition_parts)

        # Add PE check for Windows-focused behaviors
        pe_check = "uint16(0) == 0x5A4D and "
        condition = pe_check + condition

        imports = 'import "pe"\n\n'

        rule = f"""{imports}rule {rule_name}
{{
{meta_section}

{strings_section}

    condition:
        {condition}
}}
"""
        return rule

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _generate_via_llm(
        self,
        description: str,
        rule_name: str,
        author: str,
        tags: Optional[List[str]],
    ) -> str:
        """Use LLM to generate YARA rule from description."""
        system_prompt = (
            "You are an expert malware analyst who writes YARA rules. "
            "Generate a valid, production-ready YARA rule based on the description. "
            "Include: meta section with author/date/description, meaningful string "
            "patterns, and an efficient condition. Use proper YARA syntax. "
            "Return ONLY the YARA rule, no explanations."
        )

        tag_str = ""
        if tags:
            tag_str = f"\nTags/categories: {', '.join(tags)}"

        user_prompt = (
            f"Generate a YARA rule named '{rule_name}' for:\n\n"
            f"{description}{tag_str}\n\n"
            f"Author: {author}\n"
            f"Date: {datetime.utcnow().strftime('%Y-%m-%d')}\n\n"
            "Requirements:\n"
            "- Include relevant string patterns (ascii, wide, hex as appropriate)\n"
            "- Use efficient conditions (avoid excessive wildcards)\n"
            "- Include MITRE ATT&CK reference in meta if applicable\n"
            "- Add filesize check where appropriate"
        )

        try:
            response = self._client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.2,
                max_tokens=2048,
            )
            content = response.choices[0].message.content or ""
            # Extract YARA rule from response (in case of markdown wrapping)
            rule_match = re.search(
                r"((?:import\s+\"[^\"]+\"\s*\n)*\s*rule\s+\w+.*?^\})",
                content,
                re.DOTALL | re.MULTILINE,
            )
            if rule_match:
                return rule_match.group(1).strip()
            return content.strip()
        except Exception as exc:
            logger.warning("LLM generation failed, falling back to template: %s", exc)
            return self._generate_from_template(description, rule_name, author, tags)

    def _generate_from_template(
        self,
        description: str,
        rule_name: str,
        author: str,
        tags: Optional[List[str]],
    ) -> str:
        """Generate YARA rule using keyword-matched templates."""
        desc_lower = description.lower()
        category = None

        keyword_map = {
            "ransomware": "ransomware",
            "ransom": "ransomware",
            "encrypt": "ransomware",
            "trojan": "trojan",
            "rat": "trojan",
            "remote access": "trojan",
            "backdoor": "backdoor",
            "reverse shell": "backdoor",
            "webshell": "webshell",
            "web shell": "webshell",
            "php shell": "webshell",
            "cryptominer": "cryptominer",
            "miner": "cryptominer",
            "coin": "cryptominer",
            "xmrig": "cryptominer",
            "rootkit": "rootkit",
            "kernel": "rootkit",
            "dropper": "dropper",
            "download": "dropper",
            "stager": "dropper",
            "c2": "c2_beacon",
            "beacon": "c2_beacon",
            "command and control": "c2_beacon",
            "cobalt": "c2_beacon",
        }

        for keyword, cat in keyword_map.items():
            if keyword in desc_lower:
                category = cat
                break

        if category:
            template = get_template_by_category(category)
            if template:
                result = template
                result = result.replace('{rule_name}', rule_name)
                result = result.replace('{author}', author)
                result = result.replace('{date}', datetime.utcnow().strftime('%Y-%m-%d'))
                result = result.replace('{description}', description[:200])
                return result

        # Generic fallback
        meta = self._build_meta(author=author, description=description[:200])
        return f"""rule {rule_name}
{{
{meta}

    strings:
        $s1 = "suspicious_string_1" ascii wide
        $s2 = "suspicious_string_2" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        any of ($s*)
}}
"""

    def _generate_rule_name(self, description: str) -> str:
        """Generate a valid YARA rule name from description."""
        self._rule_counter += 1
        words = re.findall(r"[a-zA-Z]+", description)
        if words:
            name_parts = [w.lower() for w in words[:4]]
            return f"gen_{'_'.join(name_parts)}_{self._rule_counter}"
        return f"gen_rule_{self._rule_counter}"

    def _extract_ascii_strings(
        self, data: bytes, min_length: int = 6
    ) -> List[str]:
        """Extract printable ASCII strings from binary data."""
        pattern = rb"[\x20-\x7E]{" + str(min_length).encode() + rb",}"
        matches = re.findall(pattern, data)
        seen: Set[str] = set()
        result = []
        for m in matches:
            try:
                s = m.decode("ascii", errors="ignore").strip()
                if s and s not in seen and len(s) <= 256:
                    seen.add(s)
                    result.append(s)
            except (UnicodeDecodeError, ValueError):
                continue
        return result

    def _extract_wide_strings(
        self, data: bytes, min_length: int = 6
    ) -> List[str]:
        """Extract UTF-16LE (wide) strings from binary data."""
        result = []
        seen: Set[str] = set()
        i = 0
        while i < len(data) - 1:
            chars = []
            j = i
            while j < len(data) - 1:
                char = data[j]
                null = data[j + 1]
                if null == 0 and 0x20 <= char <= 0x7E:
                    chars.append(chr(char))
                    j += 2
                else:
                    break
            if len(chars) >= min_length:
                s = "".join(chars)
                if s not in seen and len(s) <= 256:
                    seen.add(s)
                    result.append(s)
            i = max(j, i + 1)
        return result

    def _filter_suspicious_strings(self, strings: List[str]) -> List[str]:
        """Filter strings that match suspicious patterns."""
        suspicious = []
        compiled_patterns = [
            re.compile(p, re.IGNORECASE) for p in SUSPICIOUS_STRING_PATTERNS
        ]
        for s in strings:
            for pattern in compiled_patterns:
                if pattern.search(s):
                    suspicious.append(s)
                    break
        # Also include strings that look like file paths, URLs, IPs
        url_pattern = re.compile(r"https?://", re.IGNORECASE)
        ip_pattern = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
        path_pattern = re.compile(r"[A-Z]:\\", re.IGNORECASE)

        for s in strings:
            if s not in suspicious:
                if url_pattern.search(s) or ip_pattern.search(s) or path_pattern.search(s):
                    suspicious.append(s)

        return suspicious

    def _extract_hex_patterns(self, data: bytes, max_patterns: int = 10) -> List[str]:
        """Extract potentially interesting hex patterns from file data."""
        patterns = []

        # Look for common shellcode patterns
        shellcode_indicators = [
            b"\x90\x90\x90\x90",  # NOP sled
            b"\xcc\xcc\xcc\xcc",  # INT3 sled
            b"\xfc\xe8",  # Common shellcode prologue
            b"\x31\xc0\x50",  # xor eax; push eax
            b"\x68\x00\x00\x00\x00",  # push immediate
        ]

        for indicator in shellcode_indicators:
            offset = data.find(indicator)
            if offset != -1:
                # Extract surrounding context (16 bytes)
                start = offset
                end = min(offset + 16, len(data))
                hex_str = " ".join(f"{b:02X}" for b in data[start:end])
                patterns.append(f"{{ {hex_str} }}")

        return patterns[:max_patterns]

    def _build_meta(
        self,
        author: str = "Ayi NEDJIMI",
        description: str = "",
        md5: str = "",
        sha1: str = "",
        sha256: str = "",
        file_size: int = 0,
    ) -> str:
        """Build the meta section of a YARA rule."""
        lines = [
            f'        author = "{author}"',
            f'        date = "{datetime.utcnow().strftime("%Y-%m-%d")}"',
        ]
        if description:
            escaped_desc = description.replace('"', '\\"')
            lines.append(f'        description = "{escaped_desc}"')
        lines.append(f'        reference = "https://ayinedjimi-consultants.fr"')
        lines.append(f'        yaragen_ai_version = "1.0.0"')
        if md5:
            lines.append(f'        md5 = "{md5}"')
        if sha1:
            lines.append(f'        sha1 = "{sha1}"')
        if sha256:
            lines.append(f'        sha256 = "{sha256}"')
        if file_size > 0:
            lines.append(f'        file_size = "{file_size}"')
        return "    meta:\n" + "\n".join(lines)

    def _build_strings_section(
        self,
        ascii_strings: List[str],
        wide_strings: List[str],
        hex_patterns: List[str],
    ) -> Tuple[str, List[str]]:
        """Build the strings section and return string variable names."""
        lines = []
        names = []
        idx = 0

        for s in ascii_strings:
            name = f"$s_a{idx}"
            escaped = s.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'        {name} = "{escaped}" ascii')
            names.append(name)
            idx += 1

        for s in wide_strings:
            name = f"$s_w{idx}"
            escaped = s.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'        {name} = "{escaped}" wide')
            names.append(name)
            idx += 1

        for hp in hex_patterns:
            name = f"$h_{idx}"
            lines.append(f"        {name} = {hp}")
            names.append(name)
            idx += 1

        section = "    strings:\n" + "\n".join(lines) if lines else ""
        return section, names

    def _build_condition(
        self,
        file_data: bytes,
        file_size: int,
        string_names: List[str],
        suspicious_strings: List[str],
    ) -> str:
        """Build an appropriate condition based on file characteristics."""
        conditions = []

        # File type check
        if file_data[:2] == b"MZ":
            conditions.append("uint16(0) == 0x5A4D")
        elif file_data[:4] == b"\x7fELF":
            conditions.append("uint32(0) == 0x464C457F")
        elif file_data[:4] in (b"\xCE\xFA\xED\xFE", b"\xCF\xFA\xED\xFE"):
            conditions.append(
                "(uint32(0) == 0xFEEDFACE or uint32(0) == 0xFEEDFACF)"
            )

        # File size constraint (within 5x)
        if file_size > 0:
            max_size = min(file_size * 5, 100 * 1024 * 1024)
            conditions.append(f"filesize < {max_size}")

        # String matching
        if string_names:
            if len(string_names) <= 3:
                conditions.append(f"all of ($s*)")
            elif len(string_names) <= 10:
                threshold = max(2, len(string_names) // 2)
                conditions.append(f"{threshold} of ($s*, $h*)")
            else:
                threshold = max(3, len(string_names) // 3)
                conditions.append(f"{threshold} of ($s*, $h*)")

        if not conditions:
            return "true"

        return " and\n        ".join(conditions)
