TIERS = [(100, 10), (1000, 7), (None, 4)]


def price(units):
    total = 0
    lower = 0
    for upper, cents in TIERS:
        if units <= lower:
            break
        tier_units = units - lower if upper is None else min(units, upper) - lower
        total += tier_units * cents
        lower = upper
    return total
