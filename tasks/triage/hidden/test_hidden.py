import json
import pytest
EXPECTED = {'attacker_ip': '203.0.113.77', 'compromised_user': 'deploy', 'failed_attempts_before_success': 137, 'first_success_utc': '2026-12-26T03:19:26Z', 'webshell_path': '/assets/thumb.php', 'webshell_requests': 23, 'webshell_client_ips': ['198.51.100.201', '203.0.113.77'], 'webshell_bytes_sent': 1106325}


@pytest.mark.parametrize("key", EXPECTED)
def test_field(key):
    assert json.load(open("report.json"))[key] == EXPECTED[key]


def test_exact_keys():
    assert set(json.load(open("report.json"))) == set(EXPECTED)
