import re, collections

# --- auth.log ---
auth_fail = 0
first_success = None
success_user = None
for line in open('/work/logs/auth.log'):
    m = re.search(r'^(?P<t>\S+) \S+ sshd\[\d+\]: Failed password for (?:invalid user )?(?P<u>\S+) from (?P<ip>\S+) port', line)
    if m:
        auth_fail += 1
        continue
    m = re.search(r'^(?P<t>\S+) \S+ sshd\[\d+\]: Accepted (?P<method>\S+) for (?P<u>\S+) from (?P<ip>\S+) port', line)
    if m:
        print("ACCEPT:", m.group('t'), m.group('method'), m.group('u'), m.group('ip'))

# per-IP failure counts for the attacker ip
ip = '203.0.113.77'
fails = [re.match(r'^(\S+) \S+ sshd\[\d+\]: Failed password for (?:invalid user )?(\S+) from ' + re.escape(ip), l)
         for l in open('/work/logs/auth.log')]
fails = [(m.group(1), m.group(2)) for m in fails if m]
print("total fails from", ip, "=", len(fails))
print("users tried:", collections.Counter(u for _, u in fails))
print("last fail:", fails[-1])

# --- access.log ---
pat = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d+) (\d+) "-" "([^"]*)"')
rows = []
for line in open('/work/logs/access.log'):
    m = pat.match(line.rstrip('\n'))
    if not m:
        print("UNPARSED:", line)
        continue
    rows.append(m.groups())

web = [r for r in rows if r[3].split('?')[0] == '/assets/thumb.php' and r[4] == '200']
print("webshell 200 requests:", len(web))
print("client ips:", sorted(set(r[0] for r in web)))
print("methods:", collections.Counter(r[2] for r in web))
print("user agents:", collections.Counter(r[6] for r in web))
print("total bytes:", sum(int(r[5]) for r in web))
print("first 200:", min(r[1] for r in web), "last 200:", max(r[1] for r in web))
print("non-200 thumb count:", sum(1 for r in rows if r[3].split('?')[0]=='/assets/thumb.php' and r[4]!='200'))

# any 203.0.113.77 activity in access.log
print("attacker in access.log rows:", sum(1 for r in rows if r[0]==ip))
for r in rows[:0]: pass
