from .pricing import price


def invoice(records, month):
    totals = {}
    for customer, day, units in records:
        year, mon = int(month.split("-")[0]), int(month.split("-")[1])
        if day.year == year and day.month == mon:
            totals[customer] = totals.get(customer, 0) + units
    rows = [(c, u, price(u)) for c, u in totals.items()]
    return sorted(rows, key=lambda r: (-r[2], r[0]))
