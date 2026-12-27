from datetime import date


def parse_usage(text):
    records = []
    for line in text.splitlines():
        line = line.rstrip()
        if not line or line.startswith("#"):
            continue
        customer, day, units = line.split(",")
        records.append((customer.strip(), date.fromisoformat(day.strip()), int(units.strip())))
    return records
