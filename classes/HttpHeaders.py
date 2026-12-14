import ipaddress
import time


class HttpHeaders:
    STATUS_NEUTRAL = 0
    STATUS_BAD = -1
    STATUS_GOOD = 1

    def __init__(
        self,
        host: str = '',
        ip: str = '',
        ua: str = '',
        referer: str = '',
        upstream_host: str = '',
        upstream_port: int = 0,
        method: str = '',
        path: str = '',
        proto: str = '',
        http_status: int | None = None,
        ts: float | None = None,
        upstream_response_time: float | None = None,
        ip_addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None,
    ) -> None:
        self.host = host
        self.ip = ip
        self._ip_addr = ip_addr
        # an address handed in from the parser counts as resolved, the rest
        # is parsed lazily on first use
        self._ip_resolved = ip_addr is not None
        self.ua = ua
        self.referer = referer
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.method = method
        self.path = path
        self.proto = proto
        self.req = f"{host}/{path}" if path and not path.startswith('/') else f"{host}{path}"
        self.http_status = http_status
        self.ts: float = ts or time.time()
        self.status: int = self.STATUS_NEUTRAL
        self.ban_reason: str = ""
        self.logged: bool = False
        # exempt from the ban statistics, but still inspected
        self.skip_stats: bool = False
        self.upstream_response_time: float = upstream_response_time or 0.0

    @property
    def ip_addr(self) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        """The client IP parsed once for network checks; None when absent or invalid."""
        if not self._ip_resolved:
            try:
                self._ip_addr = ipaddress.ip_address(self.ip)
            except ValueError:
                self._ip_addr = None
            self._ip_resolved = True
        return self._ip_addr
