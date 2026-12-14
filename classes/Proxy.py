import logging
import ipaddress
import os
import re
import select
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, TextIO

from classes.Checks import Checks
from classes.Config import Config
from classes.HttpHeaders import HttpHeaders
from classes.IpSet import IpSet
from classes.RequestInspector import RequestInspector
from classes.ResponseInspector import ResponseInspector
from classes.RunTimeStats import RunTimeStats


class Proxy:

    buffer_size: int = 8192  # 8 KB
    # stop reading a side while this much of its data waits for the other side
    max_buffer: int = 262144  # 256 KB
    # drop a connection whose headers do not end within this many bytes
    max_header_size: int = 65536  # 64 KB

    _head_end = re.compile(rb'\r?\n\r?\n')
    _hop_header = re.compile(rb'^(connection|keep-alive|proxy-connection)[ \t]*:', re.IGNORECASE)
    _upgrade_header = re.compile(rb'^upgrade[ \t]*:', re.IGNORECASE | re.MULTILINE)
    # the reason phrase is optional in practice: 'HTTP/1.1 200' is accepted
    _status_line = re.compile(rb'HTTP/\d+(?:\.\d+)?[ \t]+(\d{3})(?:[ \t\r]|$)')

    def __init__(
        self,
        config: Config,
        rts: RunTimeStats,
        cb_10_seconds: Callable[[], None],
        cb_1_hour: Callable[[], None]
    ) -> None:
        self.config = config
        self.rts = rts

        host = config.config.get("main", "host")
        port = int(config.config.get("main", "port"))
        max_workers = config.config.getint("main", "max_workers", fallback=200)

        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(1024)

        executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="proxy-worker")
        stop = threading.Event()
        threading.Thread(
            target=Proxy.periodic,
            args=(cb_10_seconds, cb_1_hour, stop),
            name="periodic",
            daemon=True,
        ).start()

        try:
            while True:
                conn, addr = s.accept()
                with self.rts._counters_lock:
                    self.rts.all += 1
                executor.submit(self.proxy_handle_client, conn, addr)

        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            if s:
                s.close()
            executor.shutdown(wait=True, cancel_futures=False)

    periodic_interval: float = 10.0

    @staticmethod
    def periodic(cb_10_seconds: Callable[[], None], cb_1_hour: Callable[[], None], stop: threading.Event) -> None:
        """Runs the periodic callbacks off the accept loop until stop is set.

        They run on time when no connections arrive, a slow one (a download,
        iptables calls) does not hold up accepting connections, and a failing
        one is logged and retried on the next tick instead of ending min.waf.
        """
        last_hour = time.monotonic()
        while not stop.wait(Proxy.periodic_interval):
            Proxy.run_callback(cb_10_seconds)
            if time.monotonic() - last_hour >= 3600:
                last_hour = time.monotonic()
                Proxy.run_callback(cb_1_hour)

    @staticmethod
    def run_callback(callback: Callable[[], None]) -> None:
        try:
            callback()
        except Exception:
            logging.getLogger("min.waf").exception("Periodic task %s failed", getattr(callback, "__name__", callback))

    header_read_timeout: float = 5.0

    def read_headers(self, frontend_socket: socket.socket, buffer: bytes) -> bytes:
        deadline = time.monotonic() + Proxy.header_read_timeout
        with select.epoll() as epoll:
            epoll.register(frontend_socket.fileno(), select.EPOLLIN)
            while True:
                remaining = deadline - time.monotonic()
                events = epoll.poll(max(0, remaining)) if remaining > 0 else []
                if not events:
                    epoll.unregister(frontend_socket.fileno())
                    frontend_socket.close()
                    return buffer
                for _, event in events:
                    if event & select.EPOLLIN:
                        try:
                            data = frontend_socket.recv(Proxy.buffer_size)
                        except BlockingIOError:
                            continue
                        except (ConnectionResetError, BrokenPipeError):
                            data = None
                        if not data:
                            epoll.unregister(frontend_socket.fileno())
                            frontend_socket.close()
                            return buffer
                        buffer += data
                    elif event & (select.EPOLLHUP | select.EPOLLERR):
                        frontend_socket.close()
                        return buffer
                if Proxy._head_end.search(buffer):
                    epoll.unregister(frontend_socket.fileno())
                    break
                if len(buffer) > Proxy.max_header_size:
                    epoll.unregister(frontend_socket.fileno())
                    frontend_socket.close()
                    return buffer
        return buffer

    def forward(
            self,
            httpHeaders: HttpHeaders,
            frontend_socket: socket.socket,
            frontend_buffer: bytes,
            upstream_socket: socket.socket,
            upstream_buffer: bytes,
            request_whole: bytes,
            inspector: RequestInspector,
    ) -> None:
        response_status: int | None = None
        response_whole: bytes = b''
        # once part of the response went out an error response cannot
        # follow, only a close
        response_started = bool(upstream_buffer)

        def reject(response: bytes = Proxy.forbidden) -> None:
            upstream_socket.close()
            if response_started:
                frontend_socket.close()
            else:
                Proxy.reject(frontend_socket, response)

        response_inspector = ResponseInspector(self.config, httpHeaders)
        max_inspect_size = self.config.get_int("main", "max_inspect_size")
        idle_timeout = self.config.get_float("main", "connection_idle_timeout")
        # bytearrays drop sent bytes from the front without copying the rest
        to_upstream = bytearray(frontend_buffer)
        to_frontend = bytearray(upstream_buffer)
        with select.epoll() as p:
            masks: dict[int, int] = {}

            def watch(sock: socket.socket, pending_out: bytearray, pending_in: bytearray, peer: socket.socket) -> None:
                # read a side only while what it sends the other way is below
                # max_buffer, so a fast peer cannot fill the memory while the
                # other one is slow; once the peer is closed, reading goes on
                # to notice the close; write while there is something to send
                fd = sock.fileno()
                if fd == -1:
                    return
                readable = len(pending_in) < Proxy.max_buffer or peer.fileno() == -1
                mask = (select.POLLIN if readable else 0) | (select.POLLOUT if pending_out else 0)
                if fd not in masks:
                    p.register(fd, mask)
                elif masks[fd] != mask:
                    p.modify(fd, mask)
                masks[fd] = mask

            while True:
                if frontend_socket.fileno() == -1 and upstream_socket.fileno() == -1:
                    break
                watch(frontend_socket, to_frontend, to_upstream, upstream_socket)
                watch(upstream_socket, to_upstream, to_frontend, frontend_socket)
                events = p.poll(idle_timeout)
                if not events:
                    reject(Proxy.gateway_timeout)
                    return
                for fd, event in events:
                    if event & select.POLLIN:
                        if fd == frontend_socket.fileno():
                            try:
                                data = frontend_socket.recv(Proxy.buffer_size)
                            except BlockingIOError:
                                continue
                            except (ConnectionResetError, BrokenPipeError):
                                data = None
                            if not data:
                                frontend_socket.close()
                                upstream_socket.close()
                                self.log(httpHeaders, request_whole)
                                break
                            if upstream_socket.fileno() != -1:
                                # nowhere to send it once the upstream closed
                                to_upstream += data
                            if len(request_whole) < max_inspect_size:
                                request_whole += data
                            if not inspector.feed(data):
                                self.ban(httpHeaders.ip, self.rts, self.config, httpHeaders.ban_reason)
                                reject()
                                self.log(httpHeaders, request_whole)
                                break
                            if len(request_whole) >= max_inspect_size:
                                self.log(httpHeaders, request_whole)
                        elif fd == upstream_socket.fileno():
                            try:
                                data = upstream_socket.recv(Proxy.buffer_size)
                            except BlockingIOError:
                                continue
                            except (ConnectionResetError, BrokenPipeError):
                                reject(Proxy.bad_gateway)
                                break
                            if response_status is None:
                                response_whole += data
                                response_status = Proxy.response_status(response_whole)
                                if response_status is not None:
                                    httpHeaders.http_status = response_status
                                    httpHeaders.upstream_response_time = time.time() - httpHeaders.ts
                                    if not Checks.headers_with_status(httpHeaders, self.config, self.rts):
                                        self.ban(httpHeaders.ip, self.rts, self.config, httpHeaders.ban_reason)
                                        self.log(httpHeaders, request_whole)
                                        reject()
                                        break
                            clean, released = response_inspector.feed(data)
                            if not clean:
                                self.ban(httpHeaders.ip, self.rts, self.config, httpHeaders.ban_reason)
                                self.log(httpHeaders, request_whole)
                                reject()
                                break
                            if released:
                                response_started = True
                            to_frontend += released
                            if not data:
                                if not response_started:
                                    # closed without answering
                                    reject(Proxy.bad_gateway)
                                    break
                                upstream_socket.close()
                                if not to_frontend:
                                    Proxy.linger_close(frontend_socket)
                                break
                    if event & select.POLLOUT:
                        # also when the same event was readable, so a socket
                        # that keeps receiving still gets its data sent
                        if fd == upstream_socket.fileno() and to_upstream:
                            try:
                                sent = upstream_socket.send(to_upstream)
                            except BlockingIOError:
                                continue
                            del to_upstream[:sent]
                        elif fd == frontend_socket.fileno() and to_frontend:
                            try:
                                sent = frontend_socket.send(to_frontend)
                            except BlockingIOError:
                                continue
                            except (ConnectionResetError, BrokenPipeError):
                                return
                            del to_frontend[:sent]
                            if not to_frontend and upstream_socket.fileno() == -1:
                                Proxy.linger_close(frontend_socket)
                    if not event & (select.POLLIN | select.POLLOUT) and event & (select.POLLHUP | select.POLLERR):
                        if fd == frontend_socket.fileno():
                            return
                        elif fd == upstream_socket.fileno():
                            if not response_started:
                                reject(Proxy.bad_gateway)
                                return
                            upstream_socket.close()
                            if not to_frontend:
                                return

    linger_time: float = 1.0
    forbidden: bytes = b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
    bad_gateway: bytes = b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
    gateway_timeout: bytes = b'HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'

    # the request and contents logs held open across requests, as
    # (path, file); reopened when the config changes the path or a
    # logrotate moved the file away
    _requests_log: tuple[str, TextIO | None] = ('', None)
    _contents_log: tuple[str, TextIO | None] = ('', None)
    _log_lock = threading.Lock()

    @staticmethod
    def reject(sock: socket.socket, response: bytes = forbidden) -> None:
        """Answers the frontend with an error response and closes the connection.

        A bare close makes nginx answer 502 itself, the same as when min.waf
        is down: proxy_next_upstream marks the instance as failed and the
        error_page fallback sends the request straight to the app, which for
        a rejected request means past min.waf. Only for requests whose
        response has not started.
        """
        if sock.fileno() == -1:
            return
        try:
            sock.sendall(response)
        except OSError:
            sock.close()
            return
        # the frontend may still be sending the body; dropping it unread
        # would reset the connection and could lose the 403
        Proxy.linger_close(sock)

    @staticmethod
    def linger_close(sock: socket.socket) -> None:
        """Closes the client connection after a complete response without a reset.

        Closing a socket with unread data sends an RST, which can make the
        client drop the end of the response still in its receive buffer. The
        write side is shut down first, then what the client still sends is
        read and dropped until it closes, for at most linger_time seconds.
        """
        try:
            sock.shutdown(socket.SHUT_WR)
            deadline = time.monotonic() + Proxy.linger_time
            with select.epoll() as p:
                p.register(sock.fileno(), select.EPOLLIN)
                while (remaining := deadline - time.monotonic()) > 0:
                    if not p.poll(remaining) or not sock.recv(Proxy.buffer_size):
                        break
        except OSError:
            pass
        finally:
            sock.close()

    def parse_headers(self, frontend_socket: socket.socket, buffer: bytes) -> HttpHeaders:
        buffer_decoded = buffer.decode(errors='ignore')
        host: str = ''
        ip: str = ''
        ip_addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        ua: str = ''
        referer: str = ''
        upstream_host: str = ''
        upstream_port: int = 0
        host_match = re.search(r'^Host: (.*)$', buffer_decoded, re.MULTILINE | re.IGNORECASE)
        if host_match:
            host_value = host_match.group(1).strip()
            if host_value.startswith('['):
                # RFC 3986: an IPv6 literal is bracketed, the port follows the bracket
                host = host_value[1:].split(']', 1)[0]
            else:
                host = host_value.split(':')[0]
        ip_match = re.search(r'^X-Real-IP: (.*)$', buffer_decoded, re.MULTILINE | re.IGNORECASE)
        if ip_match:
            try:
                ip_addr = ipaddress.ip_address(ip_match.group(1).strip())
                ip = str(ip_addr)
            except ValueError:
                ip = ''
        ua_match = re.search(r'^User-Agent: (.*)$', buffer_decoded, re.MULTILINE | re.IGNORECASE)
        if ua_match:
            ua = ua_match.group(1).strip()
        referer_match = re.search(r'^Referer: (.*)$', buffer_decoded, re.MULTILINE | re.IGNORECASE)
        if referer_match:
            referer = referer_match.group(1).strip()
        match = re.search(r'^MinWaf-Dest: (http://|https://)*(.*)$', buffer_decoded, re.MULTILINE | re.IGNORECASE)
        if match:
            waf_dest = match.group(2).strip()
            upstream_host, sep, upstream_port_str = waf_dest.partition(':')
            try:
                p = int(upstream_port_str) if sep else 80
                upstream_port = p if 1 <= p <= 65535 else 80
            except ValueError:
                upstream_port = 80

        lines = buffer_decoded.splitlines()
        parts = lines[0].split(' ', 2) if lines else []
        method, path, proto = parts if len(parts) == 3 else ('', '', '')
        return HttpHeaders(
            host=host,
            ip=ip,
            ip_addr=ip_addr,
            ua=ua,
            referer=referer,
            upstream_host=upstream_host,
            upstream_port=upstream_port,
            method=method,
            path=path,
            proto=proto,
        )

    def connect_upstream(self, httpHeaders: HttpHeaders) -> socket.socket | None:
        upstream_socket = None
        try:
            upstream_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            upstream_socket.settimeout(self.config.get_float("main", "connect_timeout"))
            upstream_socket.connect((httpHeaders.upstream_host, httpHeaders.upstream_port))
            upstream_socket.setblocking(False)
        except ConnectionRefusedError:
            logger = logging.getLogger("min.waf")
            logger.info(f"Connection to {httpHeaders.upstream_host}:{httpHeaders.upstream_port} refused")
            if upstream_socket is not None:
                upstream_socket.close()
            upstream_socket = None
        except TimeoutError:
            logger = logging.getLogger("min.waf")
            logger.info(f"Connection to {httpHeaders.upstream_host}:{httpHeaders.upstream_port} timed out")
            if upstream_socket is not None:
                upstream_socket.close()
            upstream_socket = None
        except OSError as exc:
            # e.g. a MinWaf-Dest name that does not resolve
            logger = logging.getLogger("min.waf")
            logger.info(f"Connection to {httpHeaders.upstream_host}:{httpHeaders.upstream_port} failed: {exc}")
            if upstream_socket is not None:
                upstream_socket.close()
            upstream_socket = None
        return upstream_socket

    @staticmethod
    def response_status(response: bytes) -> int | None:
        """Returns the status of the final response, None until it has arrived.

        Interim 1xx responses (100 Continue, 103 Early Hints) are skipped, so
        the stats and triggers see the real status; 101 Switching Protocols is
        final. A status line that cannot be parsed, or no final status within
        ResponseInspector.max_head bytes, gives -1.
        """
        pos = 0
        while True:
            nl = response.find(b'\n', pos)
            if nl == -1:
                break
            match = Proxy._status_line.match(response, pos, nl)
            if not match:
                return -1
            status = int(match.group(1))
            if not 100 <= status < 200 or status == 101:
                return status
            head_end = Proxy._head_end.search(response, pos)
            if not head_end:
                break
            pos = head_end.end()
        return -1 if len(response) > ResponseInspector.max_head else None

    @staticmethod
    def close_after_response(buffer: bytes) -> bytes:
        """Asks the upstream to close the connection after its response.

        Only the first request on a connection goes through the checks, so the
        connection must not be reused: the Connection, Keep-Alive and
        Proxy-Connection headers are replaced with 'Connection: close'. When the
        upstream closes, the frontend connection is closed too, so a frontend
        that pools backend connections (Apache mod_proxy) opens a new one for
        its next request. Upgrade requests (WebSocket) are left untouched.
        """
        match = Proxy._head_end.search(buffer)
        if not match:
            return buffer
        head, rest = buffer[:match.start()], buffer[match.start():]
        if Proxy._upgrade_header.search(head):
            return buffer
        lines = [line.removesuffix(b'\r') for line in head.split(b'\n')]
        kept = [lines[0]] + [line for line in lines[1:] if not Proxy._hop_header.match(line)]
        kept.append(b'Connection: close')
        eol = b'\r\n' if rest.startswith(b'\r') else b'\n'
        return eol.join(kept) + rest

    def proxy_handle_client(
            self,
            frontend_socket: socket.socket,
            addr: tuple[str, int]
    ) -> None:
        frontend_buffer: bytes = b''
        upstream_buffer: bytes = b''
        upstream_socket: socket.socket | None = None
        forward: bool = True
        request_whole: bytes = b''

        try:
            frontend_socket.setblocking(False)
            frontend_buffer = self.read_headers(frontend_socket, frontend_buffer)
            if frontend_socket.fileno() == -1:
                return
            request_whole = frontend_buffer
            httpHeaders = self.parse_headers(frontend_socket, frontend_buffer)
            if not Checks.headers(httpHeaders, self.config, self.rts):
                forward = False
                self.ban(str(httpHeaders.ip), self.rts, self.config, httpHeaders.ban_reason)
            inspector = RequestInspector(self.config, httpHeaders)
            if not inspector.feed(request_whole):
                forward = False
                self.ban(str(httpHeaders.ip), self.rts, self.config, httpHeaders.ban_reason)
            if not forward:
                Proxy.reject(frontend_socket)
                return
            frontend_buffer = Proxy.close_after_response(frontend_buffer)
            upstream_socket = self.connect_upstream(httpHeaders)
            if not upstream_socket or upstream_socket.fileno() == -1:
                Proxy.reject(frontend_socket, Proxy.bad_gateway)
                return
            self.forward(
                httpHeaders,
                frontend_socket,
                frontend_buffer,
                upstream_socket,
                upstream_buffer,
                request_whole,
                inspector
            )
            return
        except OSError as exc:
            logging.getLogger("min.waf").debug("Connection %s closed: %s", addr, exc)
        except Exception:
            logging.getLogger("min.waf").exception("Error handling connection from %s", addr)
        finally:
            frontend_socket.close()
            if upstream_socket is not None:
                upstream_socket.close()

    @staticmethod
    def ban(
        ip: str,
        rts: RunTimeStats,
        config: Config,
        reason: str = "request rejected",
    ) -> None:
        if not ip:
            # without X-Real-IP there is nobody to ban; banning '' would block
            # every other request without an IP
            logging.getLogger("min.waf").debug("request without client IP rejected; %s", reason)
            return
        with rts._counters_lock:
            rts.bans += 1
        new_ban = IpSet.ban(ip, rts, config)
        if new_ban and config.get_bool("log", "bans"):
            logging.getLogger("min.waf").info("%s banned; %s", ip, reason or "request rejected")

    def log(self, httpHeaders: HttpHeaders, request_whole: bytes) -> None:
        if not httpHeaders.status == HttpHeaders.STATUS_BAD:
            return
        if httpHeaders.logged:
            return
        httpHeaders.logged = True
        requests_path = self.config.config.get('log', 'requests')
        contents_path = self.config.config.get('log', 'contents')
        if not requests_path and not contents_path:
            return
        contents_line = ''
        if contents_path:
            decoded = request_whole.decode(errors='ignore')
            head_end = decoded.find("\r\n\r\n")
            sep = 4
            if head_end == -1:
                head_end = decoded.find("\n\n")
                sep = 2
            if head_end != -1:
                data = decoded[head_end + sep:]
                if data:
                    contents_line = data + "\n===\n"
        with self._log_lock:
            if requests_path:
                self._requests_log = Proxy.append_log(self._requests_log, requests_path, f"{httpHeaders.path}\n")
            if contents_line:
                self._contents_log = Proxy.append_log(self._contents_log, contents_path, contents_line)

    @staticmethod
    def append_log(opened: tuple[str, TextIO | None], path: str, line: str) -> tuple[str, TextIO | None]:
        """Writes a line through the log file held open for the path.

        The file is reopened when the config changes the path, or when a
        logrotate moved it away (the inode under the path changed). The
        flush keeps each write as durable as the previous open-per-request.
        """
        opened_path, file = opened
        if file is not None and opened_path == path:
            try:
                rotated = os.stat(path).st_ino != os.fstat(file.fileno()).st_ino
            except OSError:
                rotated = True
            if not rotated:
                file.write(line)
                file.flush()
                return opened
        if file is not None:
            file.close()
        file = open(path, 'a+')
        file.write(line)
        file.flush()
        return path, file
