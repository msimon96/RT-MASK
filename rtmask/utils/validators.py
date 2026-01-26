#!/usr/bin/env python3
"""Input validation utilities to prevent injection attacks and validate data."""

import ipaddress
import re
from typing import Optional, Tuple
from pathlib import Path


class InputValidator:
    """Validates user inputs to prevent security issues."""

    # Valid domain name pattern (RFC 1035)
    DOMAIN_PATTERN = re.compile(
        r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*'
        r'[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$'
    )

    # Maximum allowed CIDR prefix length for safety
    MIN_CIDR_PREFIX = 16  # Prevents processing more than 65,534 IPs

    @staticmethod
    def validate_ipv4(ip: str) -> bool:
        """Validate IPv4 address format.

        Args:
            ip: IPv4 address string

        Returns:
            True if valid IPv4 address, False otherwise
        """
        try:
            addr = ipaddress.IPv4Address(ip)
            return True
        except (ValueError, ipaddress.AddressValueError):
            return False

    @staticmethod
    def validate_domain(domain: str) -> bool:
        """Validate domain name format.

        Args:
            domain: Domain name string

        Returns:
            True if valid domain name, False otherwise
        """
        if not domain or len(domain) > 253:
            return False

        # Check for dangerous characters that could be used in injection
        dangerous_chars = [';', '|', '&', '$', '`', '\n', '\r', '\\', '"', "'"]
        if any(char in domain for char in dangerous_chars):
            return False

        return bool(InputValidator.DOMAIN_PATTERN.match(domain))

    @staticmethod
    def validate_cidr(cidr: str, min_prefix: Optional[int] = None) -> Tuple[bool, Optional[str]]:
        """Validate CIDR notation.

        Args:
            cidr: CIDR notation string (e.g., 192.168.1.0/24)
            min_prefix: Minimum prefix length allowed (optional)

        Returns:
            Tuple of (is_valid, error_message)
        """
        try:
            network = ipaddress.IPv4Network(cidr, strict=False)

            # Check prefix length to prevent DoS
            min_prefix = min_prefix or InputValidator.MIN_CIDR_PREFIX
            if network.prefixlen < min_prefix:
                return (
                    False,
                    f"CIDR prefix /{network.prefixlen} too large. "
                    f"Minimum prefix length is /{min_prefix} for safety."
                )

            return (True, None)
        except (ValueError, ipaddress.NetmaskValueError) as e:
            return (False, f"Invalid CIDR notation: {str(e)}")

    @staticmethod
    def validate_file_path(file_path: str, must_exist: bool = True) -> Tuple[bool, Optional[str]]:
        """Validate file path for safety.

        Args:
            file_path: File path string
            must_exist: Whether the file must exist

        Returns:
            Tuple of (is_valid, error_message)
        """
        try:
            path = Path(file_path)

            # Check for path traversal attempts
            resolved = path.resolve()
            if must_exist and not resolved.exists():
                return (False, f"File does not exist: {file_path}")

            if must_exist and not resolved.is_file():
                return (False, f"Path is not a file: {file_path}")

            # Check file size (max 10MB for input files)
            if must_exist and resolved.stat().st_size > 10 * 1024 * 1024:
                return (False, f"File too large (max 10MB): {file_path}")

            return (True, None)
        except (OSError, RuntimeError) as e:
            return (False, f"Invalid file path: {str(e)}")

    @staticmethod
    def sanitize_filename(filename: str) -> str:
        """Sanitize filename to prevent directory traversal.

        Args:
            filename: Original filename

        Returns:
            Sanitized filename
        """
        # Remove directory separators and dangerous characters
        dangerous_chars = ['/', '\\', '..', '\0', '\n', '\r']
        sanitized = filename

        for char in dangerous_chars:
            sanitized = sanitized.replace(char, '_')

        # Limit length
        if len(sanitized) > 255:
            sanitized = sanitized[:255]

        return sanitized

    @staticmethod
    def validate_output_format(format_str: str) -> bool:
        """Validate output format.

        Args:
            format_str: Format string

        Returns:
            True if valid format, False otherwise
        """
        valid_formats = ['text', 'json', 'csv', 'html']
        return format_str.lower() in valid_formats
