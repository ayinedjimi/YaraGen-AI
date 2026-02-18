"""
Tests for YaraGen-AI File Analyzer.

Author: Ayi NEDJIMI
"""

import struct
from pathlib import Path

import pytest

from yaragen_ai.analyzer import FileAnalyzer, AnalysisResult, SectionInfo


@pytest.fixture
def analyzer():
    return FileAnalyzer(min_string_length=4)


@pytest.fixture
def pe_sample(tmp_path: Path) -> str:
    """Create a minimal PE file with suspicious content."""
    data = bytearray(2048)
    # MZ header
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    # PE signature
    data[0x80:0x84] = b"PE\x00\x00"
    # COFF header
    struct.pack_into("<H", data, 0x86, 2)  # 2 sections
    struct.pack_into("<H", data, 0x94, 0xF0)  # Optional header size

    # Section 1: .text
    sec1_offset = 0x80 + 4 + 20 + 0xF0
    data[sec1_offset:sec1_offset + 8] = b".text\x00\x00\x00"
    struct.pack_into("<I", data, sec1_offset + 8, 0x1000)  # virtual size
    struct.pack_into("<I", data, sec1_offset + 16, 0x200)  # raw size
    struct.pack_into("<I", data, sec1_offset + 20, 0x400)  # raw offset
    struct.pack_into("<I", data, sec1_offset + 36, 0x60000020)  # characteristics (code, exec, read)

    # Section 2: .data
    sec2_offset = sec1_offset + 40
    data[sec2_offset:sec2_offset + 8] = b".data\x00\x00\x00"
    struct.pack_into("<I", data, sec2_offset + 8, 0x1000)  # virtual size
    struct.pack_into("<I", data, sec2_offset + 16, 0x200)  # raw size
    struct.pack_into("<I", data, sec2_offset + 20, 0x600)  # raw offset
    struct.pack_into("<I", data, sec2_offset + 36, 0xC0000040)  # characteristics (data, read, write)

    # Add suspicious strings
    strings = [
        b"VirtualAlloc\x00",
        b"CreateRemoteThread\x00",
        b"WriteProcessMemory\x00",
        b"GetProcAddress\x00",
        b"LoadLibraryA\x00",
        b"cmd.exe /c whoami\x00",
        b"http://192.168.1.1/beacon\x00",
        b"powershell -enc\x00",
    ]
    offset = 0x400
    for s in strings:
        if offset + len(s) < len(data):
            data[offset:offset + len(s)] = s
            offset += len(s) + 1

    fp = tmp_path / "malicious.exe"
    fp.write_bytes(bytes(data))
    return str(fp)


@pytest.fixture
def elf_sample(tmp_path: Path) -> str:
    """Create a minimal ELF file."""
    data = bytearray(512)
    data[0:4] = b"\x7fELF"  # ELF magic
    data[4] = 2  # 64-bit
    data[5] = 1  # Little endian

    # Add some suspicious strings
    strings = b"/bin/sh\x00/bin/bash\x00socket\x00connect\x00execve\x00"
    data[0x100:0x100 + len(strings)] = strings

    fp = tmp_path / "suspicious_elf"
    fp.write_bytes(bytes(data))
    return str(fp)


@pytest.fixture
def clean_file(tmp_path: Path) -> str:
    """Create a benign file."""
    content = b"This is a perfectly normal and benign text file.\n" * 10
    fp = tmp_path / "benign.txt"
    fp.write_bytes(content)
    return str(fp)


class TestFileAnalyzer:
    """Test file analysis functionality."""

    def test_analyze_pe(self, analyzer: FileAnalyzer, pe_sample: str):
        result = analyzer.analyze(pe_sample)
        assert result.is_pe
        assert result.file_type == "PE"
        assert result.file_size > 0
        assert result.md5 != ""
        assert result.sha256 != ""

    def test_analyze_elf(self, analyzer: FileAnalyzer, elf_sample: str):
        result = analyzer.analyze(elf_sample)
        assert result.is_elf
        assert "ELF" in result.file_type

    def test_analyze_unknown(self, analyzer: FileAnalyzer, clean_file: str):
        result = analyzer.analyze(clean_file)
        assert not result.is_pe
        assert not result.is_elf
        assert result.file_type == "unknown"

    def test_file_not_found(self, analyzer: FileAnalyzer):
        with pytest.raises(FileNotFoundError):
            analyzer.analyze("/nonexistent/file.bin")

    def test_hashes_computed(self, analyzer: FileAnalyzer, pe_sample: str):
        result = analyzer.analyze(pe_sample)
        assert len(result.md5) == 32
        assert len(result.sha1) == 40
        assert len(result.sha256) == 64

    def test_entropy_calculated(self, analyzer: FileAnalyzer, pe_sample: str):
        result = analyzer.analyze(pe_sample)
        assert 0.0 <= result.overall_entropy <= 8.0

    def test_suspicious_strings_extracted(self, analyzer: FileAnalyzer, pe_sample: str):
        result = analyzer.analyze(pe_sample)
        # Should find suspicious strings like VirtualAlloc, cmd.exe, etc.
        assert len(result.suspicious_strings) > 0 or len(result.suspicious_imports) > 0

    def test_pe_sections_parsed(self, analyzer: FileAnalyzer, pe_sample: str):
        result = analyzer.analyze(pe_sample)
        assert len(result.sections) > 0

    def test_section_info(self, analyzer: FileAnalyzer, pe_sample: str):
        result = analyzer.analyze(pe_sample)
        for section in result.sections:
            assert isinstance(section, SectionInfo)
            assert section.name != ""
            assert 0.0 <= section.entropy <= 8.0

    def test_risk_score(self, analyzer: FileAnalyzer, pe_sample: str):
        result = analyzer.analyze(pe_sample)
        assert 0.0 <= result.risk_score <= 100.0
        # PE with suspicious strings should have some risk
        assert result.risk_score > 0

    def test_clean_file_low_risk(self, analyzer: FileAnalyzer, clean_file: str):
        result = analyzer.analyze(clean_file)
        # Clean file should have lower risk than malicious PE
        assert result.risk_score < 50.0


class TestEntropy:
    """Test entropy calculation."""

    def test_zero_entropy(self, analyzer: FileAnalyzer, tmp_path: Path):
        # File with all same bytes should have 0 entropy
        fp = tmp_path / "zero_entropy"
        fp.write_bytes(b"\x00" * 1000)
        result = analyzer.analyze(str(fp))
        assert result.overall_entropy == 0.0

    def test_high_entropy(self, analyzer: FileAnalyzer, tmp_path: Path):
        # Random-looking data should have high entropy
        import os
        fp = tmp_path / "high_entropy"
        fp.write_bytes(os.urandom(1000))
        result = analyzer.analyze(str(fp))
        assert result.overall_entropy > 6.0

    def test_text_entropy(self, analyzer: FileAnalyzer, clean_file: str):
        result = analyzer.analyze(clean_file)
        # English text typically has entropy around 4-5
        assert 2.0 <= result.overall_entropy <= 6.0


class TestPackerDetection:
    """Test packer detection."""

    def test_upx_detection(self, analyzer: FileAnalyzer, tmp_path: Path):
        data = bytearray(512)
        data[0:2] = b"MZ"
        data[0x100:0x104] = b"UPX0"
        data[0x200:0x204] = b"UPX!"
        fp = tmp_path / "upx_packed.exe"
        fp.write_bytes(bytes(data))
        result = analyzer.analyze(str(fp))
        assert result.is_packed
        assert "UPX" in result.packer_name

    def test_no_packer(self, analyzer: FileAnalyzer, clean_file: str):
        result = analyzer.analyze(clean_file)
        assert not result.is_packed or result.packer_name == "Unknown (entropy-based)"


class TestSummaryGeneration:
    """Test summary output."""

    def test_generate_summary(self, analyzer: FileAnalyzer, pe_sample: str):
        result = analyzer.analyze(pe_sample)
        summary = analyzer.generate_summary(result)
        assert "File Analysis Summary" in summary
        assert result.md5 in summary
        assert result.file_type in summary
        assert "Entropy:" in summary

    def test_summary_has_sections(self, analyzer: FileAnalyzer, pe_sample: str):
        result = analyzer.analyze(pe_sample)
        summary = analyzer.generate_summary(result)
        if result.sections:
            assert "Sections:" in summary

    def test_summary_has_risk(self, analyzer: FileAnalyzer, pe_sample: str):
        result = analyzer.analyze(pe_sample)
        summary = analyzer.generate_summary(result)
        assert "Risk Score:" in summary


class TestELFAnalysis:
    """Test ELF-specific analysis."""

    def test_elf_risk_indicators(self, analyzer: FileAnalyzer, elf_sample: str):
        result = analyzer.analyze(elf_sample)
        # Should detect /bin/sh and socket references
        has_indicator = any(
            "/bin/sh" in ri or "socket" in ri
            for ri in result.risk_indicators
        )
        assert has_indicator or len(result.suspicious_strings) > 0
