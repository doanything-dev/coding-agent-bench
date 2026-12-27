from .pricing import price


def invoice(records, month):
    totals = {}
    for customer, day, units in records:
        if f"{day.year:04d}-{day.month:02d}" == month:
            totals[customer] = totals.get(customer, 0) + units
    rows = [(c, u, price(u)) for c, u in totals.items()]
    return sorted(rows, key=lambda r: (-r[2], r[0]))
