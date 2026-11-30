#!/bin/sh
# Runs lab.rules against a capture with Suricata and prints the alerts.
#   detections/suricata/test.sh                check that every rule fires on dashboard/sample-lab.pcap
#   detections/suricata/test.sh capture.pcap   show what fires on your own capture, saved as capture.eve.json
set -eu
here=$(cd "$(dirname "$0")" && pwd)
pcap=${1:-$here/../../dashboard/sample-lab.pcap}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

# -k none: Kali's own packets carry unfinished checksums in captures (NIC offload), and the synthetic sample has none at all
suricata -r "$pcap" -k none -S "$here/lab.rules" -l "$out" --set 'vars.address-groups.HOME_NET=[192.168.226.129/32]' \
  >"$out/run.log" 2>&1 || { cat "$out/run.log"; exit 1; }
cat "$out/fast.log"
if [ $# -gt 0 ]; then # keep the alerts next to the capture, for the dashboard
  eve="${pcap%.*}.eve.json"
  grep '"event_type":"alert"' "$out/eve.json" >"$eve" || true
  echo "saved $(wc -l <"$eve" | tr -d ' ') alerts to $eve (drop it into the dashboard with the capture)"
  exit 0
fi

missing=0
for sid in $(sed -n 's/^alert.*sid:\([0-9]*\).*/\1/p' "$here/lab.rules"); do
  grep -q "\[1:$sid:" "$out/fast.log" || { echo "FAIL: sid $sid did not fire on the sample capture"; missing=1; }
done
dupes=$(sed -n 's/.*\[1:\([0-9]*\):.*{TCP} \(.*\)$/\1 \2/p' "$out/fast.log" | sort | uniq -d)
[ -z "$dupes" ] || { echo "FAIL: same rule fired twice on one connection:"; echo "$dupes"; missing=1; }
[ $missing -eq 0 ] && echo "ok: every lab rule fired"
exit $missing
