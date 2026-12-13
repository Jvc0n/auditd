#!/usr/bin/env bash
# Runtime check on a real kernel: which audit keys fire for common file operations,
# for upstream (6111069), #183 (41eb924) and #184 (9a5706c). Run as root on a CI runner.
set -u
U=$(id -u runner) G=$(id -g runner)
KEYS='delete|perm_mod|file_access|file_creation|file_modification|unauthedfileaccess|unauthedfileaccess_system|T1070_006_timestomp|specialfiles'
LOG=/var/log/audit/audit.log
echo "machine $(uname -m) kernel $(uname -r) $(auditctl -v) | step loginuid $(cat /proc/self/loginuid)"

setup() {
  rm -rf /tmp/t; mkdir -p /tmp/t/rootdir /tmp/t/rootdir2
  touch /tmp/t/a /tmp/t/b /tmp/t/c /tmp/t/secret /tmp/t/rootdir2/f
  chown "$U:$G" /tmp/t /tmp/t/a /tmp/t/b /tmp/t/c
  chmod 600 /tmp/t/secret; chmod 700 /tmp/t/rootdir; chmod 755 /tmp/t/rootdir2
}
# as user: loginuid = uid (>= 1000)
asuser() { sh -c "echo $U > /proc/self/loginuid && exec setpriv --reuid=$U --regid=$G --init-groups -- sh -c '$1'" 2>/dev/null; }
# as nobody with loginuid unset
assys() { setpriv --reuid=65534 --regid=65534 --clear-groups -- sh -c "$1" 2>/dev/null; }

TESTS=(
  "rm|user|rm -f /tmp/t/a|rm|delete"
  "mv|user|mv /tmp/t/b /tmp/t/b2|mv|delete"
  "chmod|user|chmod 600 /tmp/t/c|chmod|perm_mod"
  "chown_denied|user|chown 0 /tmp/t/c|chown|perm_mod"
  "touch_d|user|touch -d 2020-01-01 /tmp/t/c|touch|T1070_006_timestomp"
  "read_shadow|user|cat /etc/shadow|cat|unauthedfileaccess"
  "read_secret|user|cat /tmp/t/secret|cat|file_access"
  "mkdir_denied|user|mkdir /tmp/t/rootdir/x|mkdir|file_creation"
  "mkfifo|user|mkfifo /tmp/t/fifo|mkfifo|specialfiles"
  "sys_read_shadow|sys|cat /etc/shadow|cat|unauthedfileaccess_system"
  "sys_mv_denied|sys|mv /tmp/t/rootdir2/f /tmp/t/rootdir2/g|mv|file_modification"
)

for rs in up v183 fix; do
  auditctl -D >/dev/null
  auditctl -R "/tmp/$rs.rules" > "/tmp/load-$rs.txt" 2>&1
  echo "== $rs | rules loaded $(auditctl -l | wc -l) | unknown syscall names: $(grep -o 'Syscall name unknown: [a-z0-9_]*' /tmp/load-$rs.txt | sort -u | sed 's/Syscall name unknown: //' | tr '\n' ' ')"
  for k in ${KEYS//|/ }; do printf '   rules %s=%s' "$k" "$(auditctl -l | grep -cE "key=$k( |$)")"; done; echo
  setup; sleep 1
  for t in "${TESTS[@]}"; do
    IFS='|' read -r name mode cmd comm want <<< "$t"
    n0=$(wc -l < "$LOG")
    if [ "$mode" = user ]; then asuser "$cmd"; else assys "$cmd"; fi
    sleep 1
    got=$(tail -n +"$((n0 + 1))" "$LOG" | grep '^type=SYSCALL' | grep "comm=\"$comm\"" | grep -oE "key=\"($KEYS)\"" | sort | uniq -c | tr -s ' ' | tr '\n' ' ')
    hit=no; echo "$got" | grep -q "key=\"$want\"" && hit=YES
    echo "   $rs $name want=$want -> $hit | $got"
  done
done
