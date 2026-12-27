TIERS = [(100, 10), (1000, 7), (None, 4)]


def price(units):
    total = 0
    lower = 0
    for upper, cents in TIERS:
        if upper is None or units <= upper:
            return total + (units - lower) * cents
        total += (upper - lower) * cents
        lower = upper
