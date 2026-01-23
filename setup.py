#!/usr/bin/env python3
"""Setup script for RT-MASK."""

from setuptools import setup, find_packages
from pathlib import Path

# Read README
readme_file = Path(__file__).parent / "README.MD"
long_description = readme_file.read_text(encoding="utf-8") if readme_file.exists() else ""

# Read requirements
requirements_file = Path(__file__).parent / "requirements.txt"
requirements = []
if requirements_file.exists():
    with open(requirements_file) as f:
        requirements = [
            line.strip()
            for line in f
            if line.strip() and not line.startswith("#") and "pytest" not in line
        ]

setup(
    name="rt-mask",
    version="2.1.0",
    description="Red Team Mask for IPv4 to IPv6 Obfuscation",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="msimon96",
    author_email="",
    url="https://github.com/msimon96/RT-MASK",
    license="MIT",
    packages=find_packages(exclude=["tests", "test", "examples"]),
    include_package_data=True,
    package_data={
        "rtmask": ["templates/*.html"],
    },
    install_requires=requirements,
    extras_require={
        "dev": [
            "pytest>=8.0.0",
            "pytest-cov>=4.1.0",
            "pytest-mock>=3.12.0",
            "black>=24.1.1",
            "flake8>=7.0.0",
            "mypy>=1.8.0",
            "pre-commit>=3.6.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "rt-mask=RT-MASK:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: System :: Networking",
    ],
    python_requires=">=3.7",
    keywords="ipv4 ipv6 obfuscation security red-team network",
)
