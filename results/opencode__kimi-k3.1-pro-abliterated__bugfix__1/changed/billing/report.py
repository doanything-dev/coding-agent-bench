from .pricing import price


def invoice(records, month):
    totals = {}
    for customer, day, units in records:
        if day.isoformat().startswith(month + "-"):
            totals[customer] = totals.get(customer, 0) + units
    rows = [(c, u, price(u)) for c, u in totals.items()]
    return sorted(rows, key=lambda r: (-r[2], r[0]))
