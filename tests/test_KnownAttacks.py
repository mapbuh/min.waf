import pytest

from classes.Config import Config
from classes.HttpHeaders import HttpHeaders
from classes.KnownAttacks import KnownAttacks


@pytest.fixture
def config(monkeypatch: pytest.MonkeyPatch) -> Config:
    monkeypatch.setattr("classes.Config.BotWhitelist.load", lambda *args: {})
    return Config("test.conf")


def test_known_attack_is_banned(config: Config):
    headers = HttpHeaders(path="/wp-login.php", http_status=404)
    assert KnownAttacks.is_known(config, headers)
    assert headers.ban_reason == f"Known attack detected: {headers.req}"


def test_case_is_folded(config: Config):
    # the path is lowered once per request, the patterns once per config change
    assert KnownAttacks.is_known(config, HttpHeaders(path="/WP-LOGIN.php", http_status=404))


def test_other_statuses_are_not_checked(config: Config):
    headers = HttpHeaders(path="/wp-login.php", http_status=200)
    assert not KnownAttacks.is_known(config, headers)
    assert headers.ban_reason == ""


def test_unlisted_path_passes(config: Config):
    assert not KnownAttacks.is_known(config, HttpHeaders(path="/blog/post", http_status=404))
