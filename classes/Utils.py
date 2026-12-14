from typing import Any, Optional, Dict
import fcntl
import hashlib
import json
import logging
import os
import requests
import threading
import time


class Utils:
    @staticmethod
    def cache_dir_path(cache_dir: Optional[str] = None) -> str:
        """Get or create the cache directory path."""
        if not cache_dir:
            cache_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../cache")
        # exist_ok: another instance may have created it while we checked
        os.makedirs(cache_dir, exist_ok=True)
        return cache_dir

    @staticmethod
    def requests_get_cached(
        url: str,
        timeout: int = 10,
        cache_dir: Optional[str] = None,
        ttl: int = 3600,
        strict: bool = False,
        logger: logging.Logger = logging.getLogger("min.waf")
    ) -> bytes:
        """Fetch a URL with caching to avoid repeated requests."""
        if not cache_dir:
            cache_dir = Utils.cache_dir_path()
        cache_file = os.path.join(cache_dir, hashlib.md5(url.encode()).hexdigest())
        result: bytes = b""

        if os.path.exists(cache_file) and time.time() - os.path.getmtime(cache_file) < ttl:
            with open(cache_file, 'rb') as f:
                logger.debug(f"Using cached response for {url} from {cache_file}")
                result = f.read()
            return result

        t = threading.Thread(target=Utils.fetch_and_cache, args=(url, timeout, cache_file))
        t.start()

        if not strict:
            if os.path.exists(cache_file):
                with open(cache_file, 'rb') as f:
                    logger.debug(f"Using cached response for {url} from {cache_file} while fetching new data")
                    result = f.read()
            else:
                # never block the caller on a cold cache; callers retry
                logger.debug(f"No cached response for {url} yet, fetch running in the background")
                result = b""
            return result

        t.join()
        if not os.path.exists(cache_file):
            logger.warning(f"No data for {url}: fetch failed and nothing is cached")
            return result
        with open(cache_file, 'rb') as f:
            logger.info(f"Using freshly cached response for {url}")
            result = f.read()
        return result

    @staticmethod
    def requests_get_cached_json(
        url: str,
        timeout: int = 10,
        cache_dir: Optional[str] = None,
        ttl: int = 3600,
        strict: bool = False,
        logger: logging.Logger = logging.getLogger("min.waf")
    ) -> Dict[str, Any]:
        """Fetch a URL with caching to avoid repeated requests."""
        data = Utils.requests_get_cached(url, timeout, cache_dir, ttl, strict, logger)
        if not data:
            return {}
        return json.loads(data.decode(), strict=False)

    @staticmethod
    def fetch_and_cache(
        url: str,
        timeout: int,
        cache_file: str,
    ) -> None:
        """Fetch a URL and cache the response.

        The cache is shared by all min.waf instances (and threads), so an
        exclusive lock on <cache_file>.lock lets only one of them download a
        URL at a time. Whoever waited for the lock skips the download if the
        cache was refreshed meanwhile.
        """
        logger = logging.getLogger("min.waf")
        started = time.time()
        try:
            with open(cache_file + ".lock", "a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if os.path.exists(cache_file) and os.path.getmtime(cache_file) >= started:
                    logger.info(f"{url} was fetched by another instance while waiting, not fetching again")
                    return
                response = requests.get(url, timeout=timeout)
                response.raise_for_status()
                temp_file = cache_file + ".tmp"
                with open(temp_file, 'wb') as f:
                    logger.info(f"Fetching response from {url}")
                    f.write(response.content)
                os.replace(temp_file, cache_file)
        except Exception as e:
            logger.error(f"Error fetching and caching {url}: {e}")
