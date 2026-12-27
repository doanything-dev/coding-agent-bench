from .pricing import price


def invoice(records, month):
    totals = {}
    year, month_number = map(int, month.split("-"))
    for customer, day, units in records:
        if (day.year, day.month) == (year, month_number):
            totals[customer] = totals.get(customer, 0) + units
    rows = [(c, u, price(u)) for c, u in totals.items()]
    return sorted(rows, key=lambda r: (-r[2], r[0]))
