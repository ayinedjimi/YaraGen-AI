"""
YaraGen-AI - YARA Rule Templates
===================================

Pre-built templates for common malware categories:
ransomware, trojan, backdoor, webshell, cryptominer,
rootkit, dropper, C2 beacon.

Author: Ayi NEDJIMI
Website: https://ayinedjimi-consultants.fr
"""

from __future__ import annotations

from typing import Dict, List, Optional

MALWARE_TEMPLATES: Dict[str, str] = {
    "ransomware": """rule {rule_name}
{{
    meta:
        author = "{author}"
        date = "{date}"
        description = "{description}"
        reference = "https://ayinedjimi-consultants.fr"
        category = "ransomware"
        mitre_attack = "T1486"

    strings:
        // Encryption APIs
        $api_1 = "CryptEncrypt" ascii wide
        $api_2 = "CryptGenKey" ascii wide
        $api_3 = "CryptDeriveKey" ascii wide
        $api_4 = "CryptImportKey" ascii wide
        $api_5 = "BCryptEncrypt" ascii wide
        $api_6 = "CryptAcquireContext" ascii wide

        // Ransom note indicators
        $note_1 = "YOUR FILES HAVE BEEN ENCRYPTED" ascii wide nocase
        $note_2 = "DECRYPT" ascii wide nocase
        $note_3 = "BITCOIN" ascii wide nocase
        $note_4 = "RANSOM" ascii wide nocase
        $note_5 = "PAYMENT" ascii wide nocase
        $note_6 = ".onion" ascii wide

        // File extension changes
        $ext_1 = ".encrypted" ascii wide nocase
        $ext_2 = ".locked" ascii wide nocase
        $ext_3 = ".crypt" ascii wide nocase
        $ext_4 = "DECRYPT_INSTRUCTION" ascii wide nocase
        $ext_5 = "README_DECRYPT" ascii wide nocase

        // Shadow copy deletion
        $shadow_1 = "vssadmin" ascii wide nocase
        $shadow_2 = "delete shadows" ascii wide nocase
        $shadow_3 = "wmic shadowcopy" ascii wide nocase
        $shadow_4 = "bcdedit" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        (
            (3 of ($api_*) and 2 of ($note_*)) or
            (2 of ($api_*) and 1 of ($ext_*) and 1 of ($shadow_*)) or
            (2 of ($note_*) and 2 of ($shadow_*))
        )
}}
""",

    "trojan": """rule {rule_name}
{{
    meta:
        author = "{author}"
        date = "{date}"
        description = "{description}"
        reference = "https://ayinedjimi-consultants.fr"
        category = "trojan"
        mitre_attack = "T1059"

    strings:
        // Remote access capabilities
        $rat_1 = "CreateRemoteThread" ascii wide
        $rat_2 = "OpenProcess" ascii wide
        $rat_3 = "VirtualAllocEx" ascii wide
        $rat_4 = "WriteProcessMemory" ascii wide

        // Keylogging
        $key_1 = "GetAsyncKeyState" ascii wide
        $key_2 = "SetWindowsHookEx" ascii wide
        $key_3 = "GetForegroundWindow" ascii wide
        $key_4 = "GetWindowText" ascii wide

        // Screen capture
        $screen_1 = "BitBlt" ascii wide
        $screen_2 = "GetDesktopWindow" ascii wide
        $screen_3 = "CreateCompatibleBitmap" ascii wide

        // Networking
        $net_1 = "InternetOpenA" ascii wide
        $net_2 = "HttpSendRequest" ascii wide
        $net_3 = "URLDownloadToFile" ascii wide
        $net_4 = "WSAStartup" ascii wide

        // Persistence
        $persist_1 = "CurrentVersion\\\\Run" ascii wide nocase
        $persist_2 = "schtasks" ascii wide nocase
        $persist_3 = "RegSetValueEx" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 5MB and
        (
            (2 of ($rat_*) and 1 of ($net_*)) or
            (2 of ($key_*) and 1 of ($net_*)) or
            (1 of ($rat_*) and 1 of ($key_*) and 1 of ($persist_*)) or
            (1 of ($screen_*) and 1 of ($net_*) and 1 of ($persist_*))
        )
}}
""",

    "backdoor": """rule {rule_name}
{{
    meta:
        author = "{author}"
        date = "{date}"
        description = "{description}"
        reference = "https://ayinedjimi-consultants.fr"
        category = "backdoor"
        mitre_attack = "T1059.001"

    strings:
        // Reverse shell indicators
        $shell_1 = "cmd.exe" ascii wide nocase
        $shell_2 = "/bin/sh" ascii
        $shell_3 = "/bin/bash" ascii
        $shell_4 = "powershell" ascii wide nocase

        // Socket operations
        $sock_1 = "WSAStartup" ascii wide
        $sock_2 = "socket" ascii wide
        $sock_3 = "connect" ascii wide
        $sock_4 = "bind" ascii wide
        $sock_5 = "listen" ascii wide
        $sock_6 = "accept" ascii wide

        // Command execution
        $exec_1 = "CreateProcess" ascii wide
        $exec_2 = "WinExec" ascii wide
        $exec_3 = "ShellExecute" ascii wide
        $exec_4 = "system" ascii wide
        $exec_5 = "popen" ascii wide

        // File operations
        $file_1 = "CreateFile" ascii wide
        $file_2 = "ReadFile" ascii wide
        $file_3 = "WriteFile" ascii wide
        $file_4 = "DeleteFile" ascii wide

        // Pipe for I/O redirection
        $pipe_1 = "CreatePipe" ascii wide
        $pipe_2 = "PeekNamedPipe" ascii wide
        $pipe_3 = "\\\\.\\\\.\\\\pipe\\\\" ascii wide

    condition:
        filesize < 2MB and
        (
            (2 of ($shell_*) and 2 of ($sock_*) and 1 of ($exec_*)) or
            (1 of ($shell_*) and 2 of ($sock_*) and 2 of ($pipe_*)) or
            (2 of ($exec_*) and 3 of ($sock_*))
        )
}}
""",

    "webshell": """rule {rule_name}
{{
    meta:
        author = "{author}"
        date = "{date}"
        description = "{description}"
        reference = "https://ayinedjimi-consultants.fr"
        category = "webshell"
        mitre_attack = "T1505.003"

    strings:
        // PHP webshell patterns
        $php_1 = "eval(" ascii nocase
        $php_2 = "base64_decode(" ascii nocase
        $php_3 = "gzinflate(" ascii nocase
        $php_4 = "gzuncompress(" ascii nocase
        $php_5 = "str_rot13(" ascii nocase
        $php_6 = "assert(" ascii nocase
        $php_7 = "preg_replace" ascii nocase
        $php_8 = "system(" ascii nocase
        $php_9 = "passthru(" ascii nocase
        $php_10 = "shell_exec(" ascii nocase
        $php_11 = "exec(" ascii nocase
        $php_12 = "popen(" ascii nocase

        // ASP/ASPX webshell
        $asp_1 = "Execute(" ascii nocase
        $asp_2 = "Eval(" ascii nocase
        $asp_3 = "CreateObject" ascii nocase
        $asp_4 = "WScript.Shell" ascii nocase
        $asp_5 = "Scripting.FileSystemObject" ascii nocase

        // JSP webshell
        $jsp_1 = "Runtime.getRuntime().exec" ascii
        $jsp_2 = "ProcessBuilder" ascii
        $jsp_3 = "getParameter" ascii

        // Common obfuscation
        $obf_1 = "chr(" ascii nocase
        $obf_2 = "\\x" ascii
        $obf_3 = "fromCharCode" ascii
        $obf_4 = "$_REQUEST" ascii
        $obf_5 = "$_POST" ascii
        $obf_6 = "$_GET" ascii

    condition:
        filesize < 1MB and
        (
            (3 of ($php_*) and 1 of ($obf_*)) or
            (2 of ($asp_*)) or
            (2 of ($jsp_*)) or
            (1 of ($php_8, $php_9, $php_10, $php_11, $php_12) and 1 of ($php_1, $php_2, $php_3))
        )
}}
""",

    "cryptominer": """rule {rule_name}
{{
    meta:
        author = "{author}"
        date = "{date}"
        description = "{description}"
        reference = "https://ayinedjimi-consultants.fr"
        category = "cryptominer"
        mitre_attack = "T1496"

    strings:
        // Mining pool connections
        $pool_1 = "stratum+tcp://" ascii wide nocase
        $pool_2 = "stratum+ssl://" ascii wide nocase
        $pool_3 = "pool.minexmr.com" ascii wide nocase
        $pool_4 = "xmrpool.eu" ascii wide nocase
        $pool_5 = "nanopool.org" ascii wide nocase
        $pool_6 = "supportxmr.com" ascii wide nocase
        $pool_7 = "hashvault.pro" ascii wide nocase
        $pool_8 = "f2pool.com" ascii wide nocase

        // Mining software identifiers
        $miner_1 = "xmrig" ascii wide nocase
        $miner_2 = "cpuminer" ascii wide nocase
        $miner_3 = "cgminer" ascii wide nocase
        $miner_4 = "bfgminer" ascii wide nocase
        $miner_5 = "ethminer" ascii wide nocase
        $miner_6 = "NiceHash" ascii wide nocase

        // Crypto wallet patterns
        $wallet_1 = /4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}/ ascii  // Monero
        $wallet_2 = /0x[0-9a-fA-F]{40}/ ascii  // Ethereum
        $wallet_3 = /[13][a-km-zA-HJ-NP-Z1-9]{25,34}/ ascii  // Bitcoin

        // Mining configuration
        $conf_1 = "\"algo\"" ascii wide
        $conf_2 = "\"coin\"" ascii wide
        $conf_3 = "randomx" ascii wide nocase
        $conf_4 = "cryptonight" ascii wide nocase
        $conf_5 = "\"threads\"" ascii wide
        $conf_6 = "\"donate-level\"" ascii wide

    condition:
        (
            (2 of ($pool_*)) or
            (1 of ($miner_*) and 1 of ($pool_*)) or
            (1 of ($miner_*) and 2 of ($conf_*)) or
            (1 of ($wallet_*) and 1 of ($pool_*))
        )
}}
""",

    "rootkit": """rule {rule_name}
{{
    meta:
        author = "{author}"
        date = "{date}"
        description = "{description}"
        reference = "https://ayinedjimi-consultants.fr"
        category = "rootkit"
        mitre_attack = "T1014"

    strings:
        // Kernel-level manipulation
        $kern_1 = "NtQuerySystemInformation" ascii wide
        $kern_2 = "ZwQuerySystemInformation" ascii wide
        $kern_3 = "NtCreateFile" ascii wide
        $kern_4 = "IoCreateDevice" ascii wide
        $kern_5 = "KeServiceDescriptorTable" ascii wide
        $kern_6 = "MmGetSystemRoutineAddress" ascii wide

        // Process hiding
        $hide_1 = "NtQueryDirectoryFile" ascii wide
        $hide_2 = "ActiveProcessLinks" ascii wide
        $hide_3 = "EPROCESS" ascii wide
        $hide_4 = "PsLookupProcessByProcessId" ascii wide

        // Hook installation
        $hook_1 = "SSDT" ascii wide
        $hook_2 = "IDT" ascii wide
        $hook_3 = "IRP_MJ_" ascii wide
        $hook_4 = "InlineHook" ascii wide
        $hook_5 = "DetourAttach" ascii wide

        // Driver loading
        $drv_1 = "NtLoadDriver" ascii wide
        $drv_2 = "ZwLoadDriver" ascii wide
        $drv_3 = ".sys" ascii wide
        $drv_4 = "IoCallDriver" ascii wide

    condition:
        filesize < 5MB and
        (
            (2 of ($kern_*) and 1 of ($hide_*)) or
            (2 of ($hook_*) and 1 of ($drv_*)) or
            (1 of ($kern_*) and 1 of ($hide_*) and 1 of ($hook_*))
        )
}}
""",

    "dropper": """rule {rule_name}
{{
    meta:
        author = "{author}"
        date = "{date}"
        description = "{description}"
        reference = "https://ayinedjimi-consultants.fr"
        category = "dropper"
        mitre_attack = "T1105"

    strings:
        // Download operations
        $dl_1 = "URLDownloadToFile" ascii wide
        $dl_2 = "InternetReadFile" ascii wide
        $dl_3 = "HttpOpenRequest" ascii wide
        $dl_4 = "WinHttpReadData" ascii wide
        $dl_5 = "DownloadString" ascii wide
        $dl_6 = "DownloadFile" ascii wide
        $dl_7 = "Invoke-WebRequest" ascii wide
        $dl_8 = "wget" ascii wide nocase
        $dl_9 = "curl" ascii wide nocase

        // File drop operations
        $drop_1 = "CreateFile" ascii wide
        $drop_2 = "WriteFile" ascii wide
        $drop_3 = "GetTempPath" ascii wide
        $drop_4 = "GetTempFileName" ascii wide
        $drop_5 = "%TEMP%" ascii wide nocase
        $drop_6 = "%APPDATA%" ascii wide nocase

        // Execution after drop
        $exec_1 = "CreateProcess" ascii wide
        $exec_2 = "ShellExecute" ascii wide
        $exec_3 = "WinExec" ascii wide
        $exec_4 = "cmd /c" ascii wide nocase
        $exec_5 = "Start-Process" ascii wide

        // Anti-analysis
        $anti_1 = "IsDebuggerPresent" ascii wide
        $anti_2 = "Sleep" ascii wide
        $anti_3 = "GetTickCount" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        filesize < 3MB and
        (
            (2 of ($dl_*) and 1 of ($drop_*) and 1 of ($exec_*)) or
            (1 of ($dl_*) and 2 of ($drop_*) and 1 of ($exec_*) and 1 of ($anti_*))
        )
}}
""",

    "c2_beacon": """rule {rule_name}
{{
    meta:
        author = "{author}"
        date = "{date}"
        description = "{description}"
        reference = "https://ayinedjimi-consultants.fr"
        category = "c2_beacon"
        mitre_attack = "T1071"

    strings:
        // HTTP C2 communication
        $http_1 = "User-Agent:" ascii wide
        $http_2 = "Content-Type:" ascii wide
        $http_3 = "POST /" ascii wide
        $http_4 = "GET /" ascii wide
        $http_5 = "Cookie:" ascii wide
        $http_6 = "Authorization:" ascii wide

        // C2 framework indicators
        $c2_1 = "beacon" ascii wide nocase
        $c2_2 = "sleep" ascii wide
        $c2_3 = "jitter" ascii wide
        $c2_4 = "callback" ascii wide
        $c2_5 = "heartbeat" ascii wide
        $c2_6 = "check-in" ascii wide nocase

        // Data encoding
        $enc_1 = "base64" ascii wide nocase
        $enc_2 = "XOR" ascii wide nocase
        $enc_3 = "AES" ascii wide nocase
        $enc_4 = "RC4" ascii wide nocase
        $enc_5 = "rot13" ascii wide nocase

        // DNS C2
        $dns_1 = "DnsQuery" ascii wide
        $dns_2 = "TXT" ascii wide
        $dns_3 = "CNAME" ascii wide

        // Named pipe C2
        $pipe_1 = "\\\\\\\\.\\\\pipe\\\\" ascii wide
        $pipe_2 = "CreateNamedPipe" ascii wide
        $pipe_3 = "ConnectNamedPipe" ascii wide

    condition:
        filesize < 5MB and
        (
            (2 of ($http_*) and 2 of ($c2_*) and 1 of ($enc_*)) or
            (2 of ($dns_*) and 1 of ($enc_*) and 1 of ($c2_*)) or
            (2 of ($pipe_*) and 1 of ($c2_*)) or
            (3 of ($c2_*) and 1 of ($enc_*))
        )
}}
""",
}


def get_template_by_category(category: str) -> Optional[str]:
    """Get a YARA rule template by malware category."""
    return MALWARE_TEMPLATES.get(category.lower())


def list_categories() -> List[str]:
    """List all available template categories."""
    return sorted(MALWARE_TEMPLATES.keys())


def get_all_templates() -> Dict[str, str]:
    """Return all templates."""
    return dict(MALWARE_TEMPLATES)
