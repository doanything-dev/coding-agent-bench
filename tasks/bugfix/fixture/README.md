# billing

- `parse_usage(text)`: one record per line, `customer,YYYY-MM-DD,units`. Blank lines and lines starting with `#` are ignored. Whitespace around fields is ignored.
- `price(units)`: tiered price in integer cents. Units 1-100 cost 10 cents each, units 101-1000 cost 7 cents each, every unit above 1000 costs 4 cents. Each tier price applies only to the units inside that tier.
- `invoice(records, month)`: total units per customer for `month` (`YYYY-MM`), priced once on the monthly total. Returns a list of `(customer, units, cents)` sorted by cents descending, then customer ascending. Customers with no usage in the month are left out.
