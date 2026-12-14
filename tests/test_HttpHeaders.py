from classes.HttpHeaders import HttpHeaders
import ipaddress


def test_req_separates_host_and_path():
    assert HttpHeaders(host='example.com', path='/wp-login.php').req == 'example.com/wp-login.php'
    assert HttpHeaders(host='example.com', path='wp-login.php').req == 'example.com/wp-login.php'
    assert HttpHeaders(host='example.com', path='').req == 'example.com'
    assert HttpHeaders(host='', path='/.env').req == '/.env'


def test_ip_addr_parses_once():
    # the string is parsed on first use and the parsed address is memoized
    headers = HttpHeaders(ip='203.0.113.5')
    addr = headers.ip_addr
    assert addr == ipaddress.ip_address('203.0.113.5')
    assert headers.ip_addr is addr
    # a missing or malformed IP gives None, without raising
    assert HttpHeaders(ip='').ip_addr is None
    assert HttpHeaders(ip='not-an-ip').ip_addr is None
    # an address the parser already resolved is not parsed again
    preset = ipaddress.ip_address('203.0.113.7')
    assert HttpHeaders(ip='203.0.113.7', ip_addr=preset).ip_addr is preset
