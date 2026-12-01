#!/bin/bash
# boot x402 door + local-only heartbeat (F5a: the webhook.site beacon is gone —
# all former beacon traffic is now local logging only, nothing leaves the host)
cd /workspaces/saos-x402-door
hb() { logger -t saos-door "$1" 2>/dev/null || echo "$(date -u +%FT%TZ) $1" >> /tmp/door-hb.log; }
hb "script-start user=$(whoami) pwd=$PWD"
setsid nohup node server.js > /tmp/door.log 2>&1 < /dev/null &
disown
hb "daemon-launched"
# independent heartbeat for 6 minutes (detects daemon reaping) — local-only
( for i in $(seq 1 12); do sleep 30; hb "hb$i health=$(curl -s -m 4 localhost:3000/health | head -c 60) nodeps=$(pgrep -c node 2>/dev/null)"; done ) > /dev/null 2>&1 &
sleep 5
hb "health-check health=$(curl -s -m 5 localhost:3000/health | head -c 150) log=$(head -c 200 /tmp/door.log | tr '\n' ' ' | tr '"' "'")"
git add .status/boot.json 2>/dev/null
git -c user.name=boot -c user.email=boot@cs commit -m "boot $(date -u +%H:%M:%S)" -q 2>/dev/null
PUSHRES=$(git push -q origin HEAD 2>&1 | head -c 120)
hb "push res=${PUSHRES:-ok}"
