import configparser
import logging
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from classes.Checks import Checks
from classes.Config import Config
from classes.HttpHeaders import HttpHeaders
from classes.Proxy import Proxy


@pytest.fixture
def config():
    # Load local defaults without fetching bot ranges or blacklists.
    config = Config.__new__(Config)
    config.config = configparser.ConfigParser()
    config.config.read('defaults.conf')
    config.bot_whitelist = Mock(check=Mock(return_value=False))
    return config


@pytest.fixture
def rts():
    return SimpleNamespace(
        banned_ips={}, bans=0,
        _banned_ips_lock=threading.Lock(), _counters_lock=threading.Lock(),
        ip_whitelist=Mock(is_whitelisted=Mock(return_value=False)),
        ip_blacklist=Mock(is_ip_blacklisted=Mock(return_value=False)),
    )


@pytest.mark.parametrize('ip', ['203.0.113.10', '2001:db8::10'])
@pytest.mark.parametrize('enabled', [True, False])
def test_new_ban_logging(config, rts, monkeypatch, caplog, ip, enabled):
    config.config.set('log', 'bans', str(enabled))
    run = Mock()
    monkeypatch.setattr('classes.IpSet.subprocess.run', run)
    caplog.set_level(logging.INFO, logger='min.waf')

    Proxy.ban(ip, rts, config, 'test reason')
    assert ip in rts.banned_ips
    rts.banned_ips[ip] = 0
    Proxy.ban(ip, rts, config, 'repeat reason')
    assert rts.banned_ips[ip] > 0
    assert caplog.messages == ([f'{ip} banned; test reason'] if enabled else [])
    assert run.call_count == 2


@pytest.mark.parametrize('trigger,reason', [
    ('url', 'Harmful signature detected in URL: exec('),
    ('content', 'Harmful signature detected in content: exec('),
    ('bot', 'Bad bot detected: python-requests'),
    ('blacklist', 'found in blacklist'),
    ('multipart_header', 'Harmful signature detected in multipart header: PHP_SESSION_UPLOAD_PROGRESS'),
    ('multipart_limit', 'Chunked multipart request'),
])
@pytest.mark.parametrize('category_logging', ['False', 'True'])
def test_early_ban_includes_ip_and_reason(config, rts, monkeypatch, caplog, trigger, reason, category_logging):
    # Central ban logging must work when category logging is disabled, and log once when enabled.
    config.config.set('log', 'bad_bots', category_logging)
    config.config.set('log', 'blacklist', category_logging)
    headers = HttpHeaders(ip='203.0.113.10', host='example.com', path='/')
    request = b'GET / HTTP/1.1\r\n\r\n'
    if trigger == 'url':
        headers.path = '/?q=exec('
    elif trigger == 'content':
        request += b'exec('
    elif trigger == 'bot':
        headers.ua = 'python-requests'
    elif trigger == 'multipart_header':
        # past max_inspect_size only the multipart part headers are still checked
        config.config.set('main', 'max_inspect_size', '64')
        request = (b'POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\n\r\n'
                   b'--b\r\nContent-Disposition: form-data; name="PHP_SESSION_UPLOAD_PROGRESS"\r\n\r\n')
    elif trigger == 'multipart_limit':
        request = (b'POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\n'
                   b'Transfer-Encoding: chunked\r\n\r\n')
    else:
        rts.ip_blacklist.is_ip_blacklisted.return_value = True
    proxy = Proxy.__new__(Proxy)
    proxy.config, proxy.rts = config, rts
    monkeypatch.setattr(proxy, 'read_headers', lambda *args: request)
    monkeypatch.setattr(proxy, 'parse_headers', lambda *args: headers)
    monkeypatch.setattr(Proxy, 'linger_close', staticmethod(lambda sock: sock.close()))
    client = Mock()
    caplog.set_level(logging.INFO, logger='min.waf')

    proxy.proxy_handle_client(client, ('127.0.0.1', 12345))

    # a 403, not a bare close, so nginx does not take it for min.waf being down
    client.sendall.assert_called_once_with(Proxy.forbidden)
    client.close.assert_called()
    assert headers.ip in rts.banned_ips
    assert caplog.messages == [f'{headers.ip} banned; {reason}']


def test_response_rejection_reason(config, rts, caplog):
    headers = HttpHeaders(ip='203.0.113.10', host='example.com', path='/.env', http_status=404)
    rts.ip_stats = Mock()
    rts.ip_stats.get_or_create.return_value = SimpleNamespace(
        log_lines=Mock(), http_status_bad=0, steal_time=0, total_time=0, avail_time=1,
    )
    caplog.set_level(logging.INFO, logger='min.waf')

    assert not Checks.headers_with_status(headers, config, rts)
    Proxy.ban(headers.ip, rts, config, headers.ban_reason)
    assert caplog.messages[-1] == '203.0.113.10 banned; Known attack detected: example.com/.env'


@pytest.mark.parametrize('stats,reason', [
    ({'http_status_bad': 0.86}, 'Bad http_status ratio: 0.86 from 26 reqs'),
    ({'steal_time': -20, 'total_time': 40, 'avail_time': 20, 'steal_ratio': 0.5},
     'Stealing time: -20.00s t/a: 40.00/20.00 req: 26 ratio: 0.50'),
])
def test_stats_ban_logs_once_with_details(config, rts, caplog, stats, reason):
    headers = HttpHeaders(ip='203.0.113.10', host='example.com', path='/', http_status=200)
    rts.ip_stats = Mock()
    rts.ip_stats.get_or_create.return_value = SimpleNamespace(**{
        'log_lines': Mock(), 'request_count': 26, 'http_status_bad': 0,
        'steal_time': 0, 'total_time': 0, 'avail_time': 0, 'steal_ratio': 0, **stats,
    })
    caplog.set_level(logging.INFO, logger='min.waf')

    assert not Checks.headers_with_status(headers, config, rts)
    Proxy.ban(headers.ip, rts, config, headers.ban_reason)
    assert caplog.messages == [f'203.0.113.10 banned; {reason}']


@pytest.mark.parametrize('head,body', [
    (b"GET /.env HTTP/1.1\r\nhost: example.com\r\n\r\n", b'crlf body'),
    (b"GET /.env HTTP/1.1\nhost: example.com\n\n", b'lf body'),
])
def test_log_contents_handles_both_head_endings(config, tmp_path, head, body):
    # read_headers accepts a bare-LF head end, logging must not crash on it
    requests_log = tmp_path / 'requests.log'
    contents_log = tmp_path / 'contents.log'
    config.config.set('log', 'requests', str(requests_log))
    config.config.set('log', 'contents', str(contents_log))
    headers = HttpHeaders(ip='203.0.113.10', host='example.com', path='/.env', http_status=404)
    headers.status = HttpHeaders.STATUS_BAD
    proxy = Proxy.__new__(Proxy)
    proxy.config = config

    proxy.log(headers, head + body)

    assert requests_log.read_text() == '/.env\n'
    assert contents_log.read_text() == body.decode() + '\n===\n'


def test_log_files_are_held_open_and_reopened_on_rotation(config, tmp_path):
    requests_log = tmp_path / 'requests.log'
    config.config.set('log', 'requests', str(requests_log))
    config.config.set('log', 'contents', '')
    headers = HttpHeaders(ip='203.0.113.10', host='example.com', path='/.env', http_status=404)
    headers.status = HttpHeaders.STATUS_BAD
    proxy = Proxy.__new__(Proxy)
    proxy.config = config
    proxy.log(headers, b'')
    assert requests_log.read_text() == '/.env\n'

    # logrotate moves the file away: the next write must start a new file
    requests_log.rename(tmp_path / 'requests.log.1')
    headers2 = HttpHeaders(ip='203.0.113.10', host='example.com', path='/.passwd', http_status=404)
    headers2.status = HttpHeaders.STATUS_BAD
    proxy.log(headers2, b'')
    assert requests_log.read_text() == '/.passwd\n'
    assert (tmp_path / 'requests.log.1').read_text() == '/.env\n'

    # a config change to the path reopens too
    other = tmp_path / 'requests2.log'
    config.config.set('log', 'requests', str(other))
    headers3 = HttpHeaders(ip='203.0.113.10', host='example.com', path='/.aws', http_status=404)
    headers3.status = HttpHeaders.STATUS_BAD
    proxy.log(headers3, b'')
    assert other.read_text() == '/.aws\n'
    assert requests_log.read_text() == '/.passwd\n'


def test_request_without_ip_is_not_banned(config, rts, monkeypatch):
    # banning '' would reject every later request without X-Real-IP
    ipset_ban = Mock()
    monkeypatch.setattr('classes.Proxy.IpSet.ban', ipset_ban)
    Proxy.ban('', rts, config, 'Harmful signature detected in URL: exec(')
    assert rts.banned_ips == {}
    assert rts.bans == 0
    ipset_ban.assert_not_called()
