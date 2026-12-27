from billing import invoice, parse_usage, price


def test_price_edges():
    assert [price(n) for n in (0, 1, 100, 101, 1000, 1001, 5000)] == [0, 10, 1000, 1007, 7300, 7304, 23300]


def test_parse_whitespace_and_comments():
    r = parse_usage("# comment\n\n  acme , 2026-12-01 , 5  \n")
    assert len(r) == 1 and r[0][0] == "acme" and r[0][2] == 5


def test_year_is_part_of_month():
    r = parse_usage("acme,2025-12-01,50\nacme,2026-12-01,5")
    assert invoice(r, "2026-12") == [("acme", 5, 50)]


def test_order_and_ties():
    r = parse_usage("b,2026-12-01,5\na,2026-12-01,5\nc,2026-12-01,9")
    assert invoice(r, "2026-12") == [("c", 9, 90), ("a", 5, 50), ("b", 5, 50)]
