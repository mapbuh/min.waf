import ipaddress
import logging
from classes.ExpiringList import ExpiringList
from classes.Config import Config


class IpWhitelist:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.whitelist: dict[str, ExpiringList[str]] = {}
        self.load()

    def load(self) -> None:
        self.whitelist.clear()

    def is_whitelisted(self, host: str, ip_addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> bool:
        logger = logging.getLogger("min.waf")
        # the temporary whitelist stores the normalized IP strings the
        # triggers appended, which is what str() of a parsed address gives
        ip = str(ip_addr) if ip_addr is not None else ''
        if ip_addr is not None:
            for net in self.config.whitelist_networks():
                if ip_addr in net:
                    if self.config.get_bool('log', 'whitelist'):
                        logger.debug(f"{ip} permanent whitelist match in {net}")
                    return True
        if host in self.whitelist:
            if ip in self.whitelist[host].values():
                self.whitelist[host].touch(ip)
                if self.config.get_bool('log', 'whitelist'):
                    logger.debug(f"{ip} found in temporary whitelist for host {host}")
                return True
        return False

    def is_trigger(self, host: str, ip: str, path: str, http_status: int) -> bool:
        logger = logging.getLogger("min.waf")
        for trigger in self.config.whitelist_host_triggers(host):
            if path == trigger['path'] and str(http_status) == str(trigger['status']):
                if host not in self.whitelist:
                    self.whitelist[host] = ExpiringList(
                        expiration_time=self.config.get_int('main', 'whitelist_expiration'))
                self.whitelist[host].append(None, ip)
                logger.info(
                    f"{ip} whitelisted due to trigger "
                    f"on path {host}{path} with status "
                    f"{http_status}")
                return True
        return False
