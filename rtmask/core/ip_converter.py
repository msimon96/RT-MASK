#!/usr/bin/env python3

import ipaddress
import socket
import dns.resolver
import whois
import requests
import json
from dataclasses import dataclass
from typing import Optional, List, Dict, Union, Tuple, Any
from pathlib import Path
import logging
import qrcode
from datetime import datetime
from functools import lru_cache
from time import time
from concurrent.futures import ThreadPoolExecutor, as_completed

class TimedCache:
    """Simple time-based cache with TTL (time-to-live)."""
    def __init__(self, ttl: int = 3600):
        self.ttl = ttl  # Default 1 hour
        self._cache: Dict[str, Tuple[Any, float]] = {}

    def get(self, key: str) -> Optional[Any]:
        """Get value from cache if not expired."""
        if key in self._cache:
            value, timestamp = self._cache[key]
            if time() - timestamp < self.ttl:
                return value
            else:
                # Expired, remove from cache
                del self._cache[key]
        return None

    def set(self, key: str, value: Any):
        """Set value in cache with current timestamp."""
        self._cache[key] = (value, time())

    def clear(self):
        """Clear all cached entries."""
        self._cache.clear()


@dataclass
class GeoLocation:
    country: str
    city: str
    latitude: float
    longitude: float
    timezone: str

@dataclass
class WhoisInfo:
    registrar: Optional[str]
    creation_date: Optional[str]
    expiration_date: Optional[str]
    name_servers: List[str]
    status: List[str]

@dataclass
class NetworkInfo:
    is_reachable: bool
    latency_ms: Optional[float]
    reverse_dns: Optional[str]
    open_ports: List[int]

@dataclass
class IPConversionResult:
    ipv4: str
    ipv6: str
    url_nossl: str
    url_ssl: str
    domain: Optional[str] = None
    geolocation: Optional[GeoLocation] = None
    whois_info: Optional[WhoisInfo] = None
    network_info: Optional[NetworkInfo] = None
    qr_code_path: Optional[str] = None

class IPConverter:
    def __init__(self, output_dir: Optional[str] = None, cache_ttl: int = 3600):
        self.logger = self._setup_logging()
        self.output_dir = Path(output_dir) if output_dir else Path.cwd()
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # Initialize caches
        self._geo_cache = TimedCache(ttl=cache_ttl)
        self._whois_cache = TimedCache(ttl=cache_ttl)
        self._dns_cache = TimedCache(ttl=cache_ttl)

    @staticmethod
    def _setup_logging() -> logging.Logger:
        logger = logging.getLogger('RT-MASK')
        logger.setLevel(logging.INFO)
        handler = logging.StreamHandler()
        formatter = logging.Formatter('%(levelname)s: %(message)s')
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        return logger

    def resolve_domain(self, domain: str) -> Optional[str]:
        """Resolve domain name to IPv4 address with caching."""
        # Check cache first
        cached_ip = self._dns_cache.get(domain)
        if cached_ip is not None:
            self.logger.debug(f"Using cached DNS result for {domain}")
            return cached_ip

        try:
            # Set timeout for DNS resolution
            resolver = dns.resolver.Resolver()
            resolver.lifetime = 10.0  # 10 second timeout
            answers = resolver.resolve(domain, 'A')
            resolved_ip = str(answers[0])

            # Cache the result
            self._dns_cache.set(domain, resolved_ip)
            return resolved_ip
        except dns.resolver.NXDOMAIN:
            self.logger.error(f"Domain {domain} does not exist")
        except dns.resolver.NoAnswer:
            self.logger.error(f"No A record found for domain {domain}")
        except dns.resolver.Timeout:
            self.logger.error(f"DNS resolution timeout for domain {domain}")
        except Exception as e:
            self.logger.error(f"Failed to resolve domain {domain}: {str(e)}")
        return None

    def get_geolocation(self, ip: str) -> Optional[GeoLocation]:
        """Get geolocation information for an IP address with caching."""
        # Check cache first
        cached_geo = self._geo_cache.get(ip)
        if cached_geo is not None:
            self.logger.debug(f"Using cached geolocation for {ip}")
            return cached_geo

        try:
            response = requests.get(
                f"https://ipapi.co/{ip}/json/",
                timeout=10,  # 10 second timeout
                verify=True  # Verify SSL certificates
            )
            response.raise_for_status()  # Raise exception for bad status codes
            data = response.json()
            geo_info = GeoLocation(
                country=data.get('country_name', 'Unknown'),
                city=data.get('city', 'Unknown'),
                latitude=float(data.get('latitude', 0)),
                longitude=float(data.get('longitude', 0)),
                timezone=data.get('timezone', 'Unknown')
            )

            # Cache the result
            self._geo_cache.set(ip, geo_info)
            return geo_info
        except requests.exceptions.Timeout:
            self.logger.error(f"Timeout while fetching geolocation for {ip}")
        except requests.exceptions.RequestException as e:
            self.logger.error(f"Failed to get geolocation for {ip}: {str(e)}")
        except (ValueError, KeyError) as e:
            self.logger.error(f"Invalid geolocation data for {ip}: {str(e)}")
        return None

    def get_whois_info(self, domain_or_ip: str) -> Optional[WhoisInfo]:
        """Get WHOIS information for a domain or IP with caching."""
        # Check cache first
        cached_whois = self._whois_cache.get(domain_or_ip)
        if cached_whois is not None:
            self.logger.debug(f"Using cached WHOIS data for {domain_or_ip}")
            return cached_whois

        try:
            w = whois.whois(domain_or_ip)
            if w is None:
                self.logger.warning(f"No WHOIS data available for {domain_or_ip}")
                return None
            whois_info = WhoisInfo(
                registrar=w.registrar,
                creation_date=str(w.creation_date[0]) if isinstance(w.creation_date, list) else str(w.creation_date),
                expiration_date=str(w.expiration_date[0]) if isinstance(w.expiration_date, list) else str(w.expiration_date),
                name_servers=w.name_servers if w.name_servers else [],
                status=w.status if w.status else []
            )

            # Cache the result
            self._whois_cache.set(domain_or_ip, whois_info)
            return whois_info
        except whois.parser.PywhoisError as e:
            self.logger.error(f"WHOIS lookup failed for {domain_or_ip}: {str(e)}")
        except (AttributeError, KeyError, IndexError) as e:
            self.logger.error(f"Failed to parse WHOIS data for {domain_or_ip}: {str(e)}")
        except Exception as e:
            self.logger.error(f"Unexpected error getting WHOIS info for {domain_or_ip}: {str(e)}")
        return None

    def check_network_info(self, ip: str) -> NetworkInfo:
        """Get basic network information about an IP."""
        import platform
        import subprocess  # nosec B404 - subprocess needed for ping, input is validated
        from socket import gethostbyaddr, herror, gaierror, timeout as socket_timeout

        # Check if host is reachable
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        command = ['ping', param, '1', ip]
        try:
            # nosec B603, B607 - IP is validated before this call, timeout is set
            is_reachable = subprocess.call(
                command,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5  # 5 second timeout
            ) == 0
        except subprocess.TimeoutExpired:
            is_reachable = False
            self.logger.warning(f"Ping timeout for {ip}")

        # Get latency if reachable
        latency_ms = None
        if is_reachable:
            try:
                # nosec B603, B607 - IP is validated before this call, timeout is set
                output = subprocess.check_output(
                    ['ping', param, '1', ip],
                    timeout=5,
                    stderr=subprocess.DEVNULL
                )
                if platform.system().lower() == 'windows':
                    latency_ms = float(output.decode().split('Average = ')[-1].split('ms')[0])
                else:
                    latency_ms = float(output.decode().split('time=')[-1].split(' ms')[0])
            except subprocess.TimeoutExpired:
                self.logger.warning(f"Ping latency measurement timeout for {ip}")
            except (ValueError, IndexError, UnicodeDecodeError) as e:
                self.logger.debug(f"Failed to parse ping output for {ip}: {str(e)}")
            except subprocess.CalledProcessError as e:
                self.logger.debug(f"Ping failed for {ip}: {str(e)}")

        # Try reverse DNS lookup
        reverse_dns = None
        try:
            reverse_dns = gethostbyaddr(ip)[0]
        except (herror, gaierror):
            self.logger.debug(f"No reverse DNS record for {ip}")
        except socket_timeout:
            self.logger.warning(f"Reverse DNS lookup timeout for {ip}")
        except Exception as e:
            self.logger.debug(f"Reverse DNS lookup failed for {ip}: {str(e)}")

        return NetworkInfo(
            is_reachable=is_reachable,
            latency_ms=latency_ms,
            reverse_dns=reverse_dns,
            open_ports=[]  # Could implement basic port scanning here
        )

    def generate_qr_code(self, url: str, ip: str) -> str:
        """Generate QR code for a URL."""
        qr = qrcode.QRCode(version=1, box_size=10, border=5)
        qr.add_data(url)
        qr.make(fit=True)
        
        img = qr.make_image(fill_color="black", back_color="white")
        qr_path = self.output_dir / f"qr_{ip.replace('.', '_')}.png"
        img.save(qr_path)
        return str(qr_path)

    def ipv4_to_ipv6(self, ipv4: str) -> str:
        """Convert IPv4 to IPv6 address (IPv4-mapped IPv6 format)."""
        try:
            ipv4_obj = ipaddress.IPv4Address(ipv4)
            # Convert to IPv4-mapped IPv6 format: ::ffff:xxxx:xxxx
            ipv4_int = int(ipv4_obj)
            ipv6_hex = format(ipv4_int, '08x')  # 8 hex digits for 32-bit IPv4
            return f"::ffff:{ipv6_hex[0:4]}:{ipv6_hex[4:8]}"
        except ValueError as e:
            self.logger.error(f"Invalid IPv4 address {ipv4}: {str(e)}")
            raise
        except Exception as e:
            self.logger.error(f"Failed to convert {ipv4} to IPv6: {str(e)}")
            raise

    def process_ip(self, ip_or_domain: str, generate_qr: bool = False) -> Optional[IPConversionResult]:
        """Process an IP address or domain name with all available information."""
        try:
            # Check if input is a domain
            ipv4 = ip_or_domain
            domain = None
            if not self._is_ip(ip_or_domain):
                domain = ip_or_domain
                resolved_ip = self.resolve_domain(domain)
                if not resolved_ip:
                    self.logger.error(f"Could not resolve domain: {domain}")
                    return None
                ipv4 = resolved_ip

            # Validate IPv4 address
            try:
                ipaddress.IPv4Address(ipv4)
            except ValueError:
                self.logger.error(f"Invalid IPv4 address: {ipv4}")
                return None

            # Convert to IPv6
            ipv6 = self.ipv4_to_ipv6(ipv4)

            # Generate URLs
            url_nossl = f"http://[{ipv6}]"
            url_ssl = f"https://[{ipv6}]"

            # Generate QR code if requested
            qr_code_path = None
            if generate_qr:
                try:
                    qr_code_path = self.generate_qr_code(url_ssl, ipv4)
                except Exception as e:
                    self.logger.warning(f"Failed to generate QR code for {ipv4}: {str(e)}")

            # Gather additional information
            result = IPConversionResult(
                ipv4=ipv4,
                ipv6=ipv6,
                url_nossl=url_nossl,
                url_ssl=url_ssl,
                domain=domain,
                geolocation=self.get_geolocation(ipv4),
                whois_info=self.get_whois_info(domain or ipv4),
                network_info=self.check_network_info(ipv4),
                qr_code_path=qr_code_path
            )

            return result

        except ValueError as e:
            self.logger.error(f"Invalid input {ip_or_domain}: {str(e)}")
        except KeyboardInterrupt:
            self.logger.info("Processing interrupted by user")
            raise
        except Exception as e:
            self.logger.error(f"Unexpected error processing {ip_or_domain}: {str(e)}")
        return None

    @staticmethod
    def _is_ip(addr: str) -> bool:
        try:
            ipaddress.ip_address(addr)
            return True
        except ValueError:
            return False

    def process_cidr(self, cidr: str, generate_qr: bool = False, parallel: bool = True, max_workers: int = 10) -> List[IPConversionResult]:
        """Process all IPs in a CIDR range with optional parallelization.

        Args:
            cidr: CIDR notation (e.g., 192.168.1.0/24)
            generate_qr: Whether to generate QR codes
            parallel: Enable parallel processing for faster results
            max_workers: Maximum number of parallel workers

        Returns:
            List of IPConversionResult objects
        """
        results = []
        try:
            network = ipaddress.IPv4Network(cidr, strict=False)
            hosts = list(network.hosts())

            # Warn for large networks
            num_hosts = len(hosts)
            if num_hosts > 1024:
                self.logger.warning(
                    f"Processing large CIDR range {cidr} with {num_hosts} hosts. "
                    "This may take a while and could trigger API rate limits."
                )

            if parallel and num_hosts > 1:
                # Parallel processing using ThreadPoolExecutor
                self.logger.info(f"Processing {num_hosts} IPs in parallel with {max_workers} workers")

                with ThreadPoolExecutor(max_workers=max_workers) as executor:
                    # Submit all tasks
                    future_to_ip = {
                        executor.submit(self.process_ip, str(ip), generate_qr): ip
                        for ip in hosts
                    }

                    # Collect results as they complete
                    try:
                        for future in as_completed(future_to_ip):
                            ip = future_to_ip[future]
                            try:
                                result = future.result()
                                if result:
                                    results.append(result)
                            except Exception as e:
                                self.logger.warning(f"Skipping IP {ip}: {str(e)}")
                    except KeyboardInterrupt:
                        self.logger.info(f"CIDR processing interrupted. Processed {len(results)} IPs so far.")
                        executor.shutdown(wait=False, cancel_futures=True)
                        raise
            else:
                # Sequential processing
                for ip in hosts:
                    try:
                        result = self.process_ip(str(ip), generate_qr)
                        if result:
                            results.append(result)
                    except KeyboardInterrupt:
                        self.logger.info(f"CIDR processing interrupted. Processed {len(results)} IPs so far.")
                        raise
                    except Exception as e:
                        self.logger.warning(f"Skipping IP {ip}: {str(e)}")
                        continue

        except ValueError as e:
            self.logger.error(f"Invalid CIDR notation {cidr}: {str(e)}")
        except KeyboardInterrupt:
            self.logger.info("CIDR processing interrupted by user")
            raise
        except Exception as e:
            self.logger.error(f"Unexpected error processing CIDR {cidr}: {str(e)}")
        return results

    def to_dict(self, result: IPConversionResult) -> Dict:
        """Convert IPConversionResult to dictionary."""
        return {
            'ipv4': result.ipv4,
            'ipv6': result.ipv6,
            'url_nossl': result.url_nossl,
            'url_ssl': result.url_ssl,
            'domain': result.domain,
            'geolocation': {
                'country': result.geolocation.country,
                'city': result.geolocation.city,
                'latitude': result.geolocation.latitude,
                'longitude': result.geolocation.longitude,
                'timezone': result.geolocation.timezone
            } if result.geolocation else None,
            'whois_info': {
                'registrar': result.whois_info.registrar,
                'creation_date': result.whois_info.creation_date,
                'expiration_date': result.whois_info.expiration_date,
                'name_servers': result.whois_info.name_servers,
                'status': result.whois_info.status
            } if result.whois_info else None,
            'network_info': {
                'is_reachable': result.network_info.is_reachable,
                'latency_ms': result.network_info.latency_ms,
                'reverse_dns': result.network_info.reverse_dns,
                'open_ports': result.network_info.open_ports
            } if result.network_info else None,
            'qr_code_path': result.qr_code_path
        }
