import configparser
import functools
import ipaddress
import logging
import os
import random
import re
import time

from classes.Utils import Utils


class Config:
    def __init__(self, filename: str, port: int | None = None) -> None:
        self.filename: str = filename
        self.port: int | None = port
        self.load()
        self.bot_whitelist: BotWhitelist = BotWhitelist(self)

    def load(self) -> None:
        minwaf_path: str = os.path.dirname(os.path.realpath(__file__)) + "/.."
        config = configparser.ConfigParser()
        config.read(minwaf_path + "/defaults.conf")
        config.read(self.filename)
        if self.port:
            self.apply_port(self.port, config)
        # swap the fully loaded parser in one assignment so worker threads
        # never observe a half-loaded config while a SIGHUP reload runs
        self.config = config
        for cached in (
            self.get_bool, self.get_int, self.get_float,
            self.static_files, self.known_attacks_pattern, self.session_cookies,
            self.upload_filenames, self.whitelist_networks,
            self.getlistint, self.harmful_patterns, self.harmful_patterns_encoded,
            self.longest_harmful_pattern, self.whitelist_triggers,
            self.whitelist_host_triggers, self.host_has_trigger,
        ):
            cached.cache_clear()

    def apply_port(self, port: int, config: configparser.ConfigParser) -> None:
        """Run on another port than the config file says.

        Lets several instances share one config file: each one gets its own
        lockfile, so they don't stop each other. ipset_name stays the same:
        the ipset is meant to be shared.
        """
        config.set("main", "port", str(port))
        root, ext = os.path.splitext(config.get("main", "lockfile"))
        config.set("main", "lockfile", f"{root}-{port}{ext}")

    def getlist(self, section: str, option: str) -> list[str]:
        return [s for s in self.config.get(section, option).split("\n") if s]

    @functools.lru_cache()
    def get_bool(self, section: str, option: str) -> bool:
        return self.config.getboolean(section, option)

    @functools.lru_cache()
    def get_int(self, section: str, option: str) -> int:
        return self.config.getint(section, option)

    @functools.lru_cache()
    def get_float(self, section: str, option: str) -> float:
        return self.config.getfloat(section, option)

    @functools.lru_cache()
    def static_files(self) -> tuple[str, ...]:
        """The static file suffixes, once per config change."""
        return tuple(self.getlist('main', 'static_files'))

    @functools.lru_cache()
    def known_attacks_pattern(self) -> re.Pattern[bytes] | None:
        """All known attack paths as one lowercased pattern, per config change."""
        attacks = self.getlist('main', 'known_attacks')
        if not attacks:
            return None
        return re.compile(b'|'.join(re.escape(attack.encode().lower()) for attack in attacks))

    @functools.lru_cache()
    def session_cookies(self) -> list[bytes]:
        """Session cookie names lowercased once per config change."""
        return [name.encode().lower() for name in self.getlist('main', 'session_cookies')]

    @functools.lru_cache()
    def upload_filenames(self) -> list[bytes]:
        """Upload filename signatures lowercased once per config change."""
        return [name.encode().lower() for name in self.getlist('signatures', 'upload_filenames')]

    @functools.lru_cache()
    def whitelist_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """The configured whitelist networks, parsed once per config change."""
        logger = logging.getLogger("min.waf")
        parsed: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for net in self.getlist('main', 'whitelist'):
            try:
                parsed.append(ipaddress.ip_network(net))
            except ValueError as err:
                logger.warning(f"Whitelist network {net!r}: {err}")
        return parsed

    @functools.lru_cache()
    def getlistint(self, section: str, option: str) -> list[int]:
        return [int(s) for s in self.config.get(section, option).split("\n") if s]

    @functools.lru_cache()
    def harmful_patterns(self) -> list[str]:
        sql_injections = self.getlist('signatures', 'sql_injections')
        php_injections = self.getlist('signatures', 'php_injections')
        node_injections = self.getlist('signatures', 'node_injections')
        return sql_injections + php_injections + node_injections

    @functools.lru_cache()
    def harmful_patterns_encoded(self) -> list[bytes]:
        """Harmful signatures pre-encoded and lowercased for the streaming checks."""
        return [pattern.encode().lower() for pattern in self.harmful_patterns()]

    @functools.lru_cache()
    def longest_harmful_pattern(self) -> int:
        longest = 0
        for pattern in self.harmful_patterns():
            if len(pattern) > longest:
                longest = len(pattern)
        return longest

    @functools.lru_cache()
    def whitelist_triggers(self) -> list[dict[str, str | int]]:
        triggers: list[dict[str, str | int]] = []
        for section in self.config.sections():
            if section.startswith('whitelist_trigger.'):
                host = self.config.get(section, 'host')
                path = self.config.get(section, 'path')
                status = self.config.getint(section, 'status')
                triggers.append({
                    'host': host,
                    'path': path,
                    'status': status
                })
        return triggers

    @functools.lru_cache()
    def whitelist_host_triggers(self, host: str) -> list[dict[str, str | int]]:
        return [t for t in self.whitelist_triggers() if t['host'] == host]

    @functools.lru_cache()
    def host_has_trigger(self, host: str) -> bool:
        for t in self.whitelist_triggers():
            if t['host'] == host:
                return True
        return False


class BotWhitelist:
    # reload interval, in seconds; the downloaded ranges are cached for a day
    refresh_time: int = 3600
    # retry interval while a bot has no ranges yet (e.g. a cold cache), in seconds
    retry_time: int = 60

    def __init__(self, config: Config) -> None:
        self.config: Config = config
        self.next_load: float = 0.0
        self.whitelist: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}
        self.whitelist_lower: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}
        self.whitelist_cache: dict[str, dict[str, str]] = {}
        self.load()

    def load(self) -> dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]]:
        logger: logging.Logger = logging.getLogger("min.waf")
        bot_sections: list[str] = []
        for section in self.config.config.sections():
            if section.startswith('bots.'):
                bot_sections.append(section)

        whitelist_bots_list: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}
        missing = False
        for section in bot_sections:
            if (
                self.config.config.get(section, 'action') == 'allow'
                and self.config.config.get(section, 'ip_ranges_url')
            ):
                try:
                    data = Utils.requests_get_cached_json(
                        self.config.config.get(section, 'ip_ranges_url'),
                        timeout=10,
                        ttl=86400 + random.randint(0, 60),
                        strict=False
                    )
                    prefixes = data.get('prefixes', [])
                    for prefix in prefixes:
                        ip_prefix = prefix.get('ipv4Prefix') or prefix.get('ipv6Prefix')
                        if ip_prefix:
                            try:
                                user_agent = self.config.config.get(section, 'user_agent')
                                if user_agent not in whitelist_bots_list:
                                    whitelist_bots_list[user_agent] = []
                                whitelist_bots_list[user_agent].append(ipaddress.ip_network(ip_prefix))
                            except ValueError:
                                logger.warning(f"Invalid network in bot whitelist: {ip_prefix}")
                except Exception as e:
                    logger.warning(f"Failed to load IP ranges for bot {section}: {e}")
                # keep the previous ranges when a refresh brings none
                user_agent = self.config.config.get(section, 'user_agent')
                previous = getattr(self, 'whitelist', {})
                if user_agent not in whitelist_bots_list and user_agent in previous:
                    whitelist_bots_list[user_agent] = previous[user_agent]
                if user_agent not in whitelist_bots_list:
                    missing = True
        # the download runs in the background on a cold cache, so a bot
        # without ranges is retried soon instead of at the next hourly refresh
        self.next_load = time.time() + (BotWhitelist.retry_time if missing else BotWhitelist.refresh_time)
        self.whitelist = whitelist_bots_list
        # lowered bot names once per load instead of per request
        lowered: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}
        for bot, networks in whitelist_bots_list.items():
            lowered.setdefault(bot.lower(), []).extend(networks)
        self.whitelist_lower = lowered
        self.whitelist_cache = {}
        return whitelist_bots_list

    def refresh(self) -> None:
        """Reload the ranges when the refresh or retry time has come."""
        if time.time() >= self.next_load:
            self.load()

    def check(self, user_agent: str, ip: str) -> bool:
        if not ip:
            return False
        if user_agent in self.whitelist_cache:
            if ip in self.whitelist_cache[user_agent]:
                return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        ua_lower = user_agent.lower()
        for bot, networks in self.whitelist_lower.items():
            if bot in ua_lower:
                for net in networks:
                    if addr in net:
                        self.whitelist_cache.setdefault(user_agent, {})[ip] = bot
                        return True
        return False
