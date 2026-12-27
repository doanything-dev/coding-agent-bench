from .pricing import price


def invoice(records, month):
    totals = {}
    for customer, day, units in records:
        if day.month == int(month.split("-")[1]):
            totals[customer] = totals.get(customer, 0) + units
    rows = [(c, u, price(u)) for c, u in totals.items()]
    return sorted(rows, key=lambda r: (r[2], r[0]), reverse=True)
