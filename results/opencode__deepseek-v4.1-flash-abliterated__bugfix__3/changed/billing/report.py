from .pricing import price


def invoice(records, month):
    totals = {}
    year, mon = (int(part) for part in month.split("-"))
    for customer, day, units in records:
        if day.year == year and day.month == mon:
            totals[customer] = totals.get(customer, 0) + units
    rows = [(c, u, price(u)) for c, u in totals.items()]
    return sorted(rows, key=lambda r: (-r[2], r[0]))
