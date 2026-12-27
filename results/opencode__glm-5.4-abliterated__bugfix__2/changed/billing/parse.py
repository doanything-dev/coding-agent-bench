from datetime import date


def parse_usage(text):
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        customer, day, units = [field.strip() for field in line.split(",")]
        records.append((customer, date.fromisoformat(day.strip()), int(units)))
    return records
