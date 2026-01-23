"""Unit tests for IPConverter class."""

import pytest
from unittest.mock import Mock, patch, MagicMock
from rtmask.core.ip_converter import (
    IPConverter,
    GeoLocation,
    WhoisInfo,
    NetworkInfo,
    IPConversionResult,
    TimedCache
)
import ipaddress


class TestTimedCache:
    """Test the TimedCache class."""

    def test_cache_set_and_get(self):
        """Test setting and getting values from cache."""
        cache = TimedCache(ttl=3600)
        cache.set("test_key", "test_value")
        assert cache.get("test_key") == "test_value"

    def test_cache_expiration(self):
        """Test that cache entries expire after TTL."""
        cache = TimedCache(ttl=0)  # Immediate expiration
        cache.set("test_key", "test_value")
        # Due to immediate expiration, should return None
        import time
        time.sleep(0.1)
        assert cache.get("test_key") is None

    def test_cache_miss(self):
        """Test cache miss returns None."""
        cache = TimedCache()
        assert cache.get("nonexistent_key") is None

    def test_cache_clear(self):
        """Test clearing cache."""
        cache = TimedCache()
        cache.set("key1", "value1")
        cache.set("key2", "value2")
        cache.clear()
        assert cache.get("key1") is None
        assert cache.get("key2") is None


class TestIPConverter:
    """Test the IPConverter class."""

    def test_ipv4_to_ipv6_conversion(self):
        """Test correct IPv4 to IPv6 conversion."""
        converter = IPConverter()

        # Test standard conversion
        assert converter.ipv4_to_ipv6("192.168.1.1") == "::ffff:c0a8:0101"
        assert converter.ipv4_to_ipv6("10.0.0.1") == "::ffff:0a00:0001"
        assert converter.ipv4_to_ipv6("172.16.0.1") == "::ffff:ac10:0001"
        assert converter.ipv4_to_ipv6("8.8.8.8") == "::ffff:0808:0808"

    def test_ipv4_to_ipv6_invalid_input(self):
        """Test IPv4 to IPv6 conversion with invalid input."""
        converter = IPConverter()

        with pytest.raises(Exception):
            converter.ipv4_to_ipv6("invalid_ip")

        with pytest.raises(Exception):
            converter.ipv4_to_ipv6("256.256.256.256")

    def test_is_ip_valid(self):
        """Test _is_ip method with valid IPs."""
        assert IPConverter._is_ip("192.168.1.1") is True
        assert IPConverter._is_ip("10.0.0.1") is True
        assert IPConverter._is_ip("8.8.8.8") is True

    def test_is_ip_invalid(self):
        """Test _is_ip method with invalid IPs."""
        assert IPConverter._is_ip("example.com") is False
        assert IPConverter._is_ip("not_an_ip") is False
        assert IPConverter._is_ip("256.256.256.256") is False

    @patch('rtmask.core.ip_converter.dns.resolver.Resolver')
    def test_resolve_domain(self, mock_resolver_class):
        """Test domain resolution with caching."""
        converter = IPConverter()

        # Mock DNS resolver
        mock_resolver = MagicMock()
        mock_resolver_class.return_value = mock_resolver
        mock_answer = MagicMock()
        mock_answer.__getitem__.return_value = MagicMock(__str__=lambda x: "93.184.216.34")
        mock_resolver.resolve.return_value = mock_answer

        # First call should hit DNS
        result = converter.resolve_domain("example.com")
        assert result == "93.184.216.34"
        assert mock_resolver.resolve.call_count == 1

        # Second call should use cache
        result = converter.resolve_domain("example.com")
        assert result == "93.184.216.34"
        assert mock_resolver.resolve.call_count == 1  # Still 1, not 2

    @patch('rtmask.core.ip_converter.requests.get')
    def test_get_geolocation_with_cache(self, mock_get):
        """Test geolocation with caching."""
        converter = IPConverter()

        # Mock response
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            'country_name': 'United States',
            'city': 'Mountain View',
            'latitude': 37.386,
            'longitude': -122.0838,
            'timezone': 'America/Los_Angeles'
        }
        mock_get.return_value = mock_response

        # First call
        geo = converter.get_geolocation("8.8.8.8")
        assert geo.country == "United States"
        assert geo.city == "Mountain View"
        assert mock_get.call_count == 1

        # Second call should use cache
        geo2 = converter.get_geolocation("8.8.8.8")
        assert geo2.country == "United States"
        assert mock_get.call_count == 1  # Still 1, cached

    @patch('rtmask.core.ip_converter.requests.get')
    def test_get_geolocation_timeout(self, mock_get):
        """Test geolocation timeout handling."""
        import requests
        converter = IPConverter()

        mock_get.side_effect = requests.exceptions.Timeout()

        result = converter.get_geolocation("8.8.8.8")
        assert result is None

    @patch('rtmask.core.ip_converter.whois.whois')
    def test_get_whois_info(self, mock_whois):
        """Test WHOIS lookup."""
        converter = IPConverter()

        # Mock WHOIS response
        mock_whois_obj = Mock()
        mock_whois_obj.registrar = "Example Registrar"
        mock_whois_obj.creation_date = "2000-01-01"
        mock_whois_obj.expiration_date = "2030-01-01"
        mock_whois_obj.name_servers = ["ns1.example.com", "ns2.example.com"]
        mock_whois_obj.status = ["clientTransferProhibited"]
        mock_whois.return_value = mock_whois_obj

        whois_info = converter.get_whois_info("example.com")
        assert whois_info.registrar == "Example Registrar"
        assert whois_info.creation_date == "2000-01-01"

    @patch('rtmask.core.ip_converter.subprocess.call')
    @patch('rtmask.core.ip_converter.socket.gethostbyaddr')
    def test_check_network_info(self, mock_gethostbyaddr, mock_subprocess_call):
        """Test network info gathering."""
        converter = IPConverter()

        # Mock ping success
        mock_subprocess_call.return_value = 0

        # Mock reverse DNS
        mock_gethostbyaddr.return_value = ("dns.google", [], ["8.8.8.8"])

        network_info = converter.check_network_info("8.8.8.8")
        assert network_info.is_reachable is True
        assert network_info.reverse_dns == "dns.google"

    @patch.object(IPConverter, 'process_ip')
    def test_process_cidr_sequential(self, mock_process_ip):
        """Test CIDR processing in sequential mode."""
        converter = IPConverter()

        # Mock process_ip to return dummy results
        mock_result = Mock(spec=IPConversionResult)
        mock_process_ip.return_value = mock_result

        # Process a small /30 network (2 usable hosts)
        results = converter.process_cidr("192.168.1.0/30", parallel=False)

        # Should process 2 IPs (.1 and .2)
        assert len(results) == 2
        assert mock_process_ip.call_count == 2

    @patch.object(IPConverter, 'process_ip')
    def test_process_cidr_parallel(self, mock_process_ip):
        """Test CIDR processing in parallel mode."""
        converter = IPConverter()

        # Mock process_ip to return dummy results
        mock_result = Mock(spec=IPConversionResult)
        mock_process_ip.return_value = mock_result

        # Process a small /30 network (2 usable hosts)
        results = converter.process_cidr("192.168.1.0/30", parallel=True, max_workers=2)

        # Should process 2 IPs
        assert len(results) == 2
        assert mock_process_ip.call_count == 2

    def test_process_cidr_invalid(self):
        """Test CIDR processing with invalid input."""
        converter = IPConverter()

        results = converter.process_cidr("invalid_cidr")
        assert results == []

    @patch.object(IPConverter, 'resolve_domain')
    @patch.object(IPConverter, 'get_geolocation')
    @patch.object(IPConverter, 'get_whois_info')
    @patch.object(IPConverter, 'check_network_info')
    def test_process_ip_full(self, mock_network, mock_whois, mock_geo, mock_resolve):
        """Test full IP processing."""
        converter = IPConverter()

        # Mock all external calls
        mock_geo.return_value = GeoLocation(
            country="US",
            city="Test City",
            latitude=0.0,
            longitude=0.0,
            timezone="UTC"
        )
        mock_whois.return_value = None
        mock_network.return_value = NetworkInfo(
            is_reachable=True,
            latency_ms=10.5,
            reverse_dns="test.example.com",
            open_ports=[]
        )

        result = converter.process_ip("8.8.8.8")

        assert result is not None
        assert result.ipv4 == "8.8.8.8"
        assert result.ipv6 == "::ffff:0808:0808"
        assert result.url_nossl == "http://[::ffff:0808:0808]"
        assert result.url_ssl == "https://[::ffff:0808:0808]"
        assert result.geolocation.country == "US"
        assert result.network_info.is_reachable is True

    def test_to_dict(self):
        """Test converting IPConversionResult to dict."""
        converter = IPConverter()

        result = IPConversionResult(
            ipv4="8.8.8.8",
            ipv6="::ffff:0808:0808",
            url_nossl="http://[::ffff:0808:0808]",
            url_ssl="https://[::ffff:0808:0808]",
            domain=None,
            geolocation=None,
            whois_info=None,
            network_info=None,
            qr_code_path=None
        )

        result_dict = converter.to_dict(result)

        assert result_dict['ipv4'] == "8.8.8.8"
        assert result_dict['ipv6'] == "::ffff:0808:0808"
        assert result_dict['url_nossl'] == "http://[::ffff:0808:0808]"
        assert result_dict['url_ssl'] == "https://[::ffff:0808:0808]"
