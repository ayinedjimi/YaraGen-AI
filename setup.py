"""Setup for YaraGen-AI."""
from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as f:
    long_description = f.read()

with open("requirements.txt", "r", encoding="utf-8") as f:
    requirements = [line.strip() for line in f if line.strip() and not line.startswith("#")]

setup(
    name="yaragen-ai",
    version="1.0.0",
    author="Ayi NEDJIMI",
    author_email="contact@ayinedjimi-consultants.fr",
    description="Intelligent YARA rule generator with AI and static analysis",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/ayinedjimi/YaraGen-AI",
    project_urls={
        "Bug Tracker": "https://github.com/ayinedjimi/YaraGen-AI/issues",
        "Author Website": "https://ayinedjimi-consultants.fr",
        "HuggingFace": "https://huggingface.co/AYI-NEDJIMI",
    },
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    python_requires=">=3.9",
    install_requires=requirements,
    extras_require={
        "dev": ["pytest>=7.0", "pytest-cov>=4.0", "black", "ruff"],
        "pe": ["pefile>=2023.2.7"],
        "yara": ["yara-python>=4.3.0"],
    },
    entry_points={
        "console_scripts": [
            "yaragen-ai=yaragen_ai.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Topic :: Security",
    ],
)
