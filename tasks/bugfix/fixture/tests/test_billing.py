from billing import invoice, parse_usage, price


def test_price():
    assert price(100) == 1000
    assert price(1500) == 9300


def test_invoice():
    text = """
# december
acme, 2026-12-01, 60
acme, 2026-12-09, 60
zeta, 2026-12-02, 120
beta, 2026-12-03, 5
"""
    assert invoice(parse_usage(text), "2026-12") == [("acme", 120, 1140), ("zeta", 120, 1140), ("beta", 5, 50)]
