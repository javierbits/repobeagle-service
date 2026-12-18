#!/bin/bash
set -euo pipefail
d=$1
image=$(jq -er .image "$d/spec.json")
net=rb-restricted-pilot
name="rb-pilot-relay-$$-${RANDOM}"
[[ $(docker network inspect -f '{{.Internal}} {{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}}' "$net") == 'true isolated' ]]
id=$(docker run --pull=never --rm -d --name "$name" --label repobeagle.pilot=relay \
    --network "$net" --env NVIDIA_VISIBLE_DEVICES=void --user 10001 \
    --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    --pids-limit=64 --memory=256m --cpus=0.5 --log-driver=none \
    --entrypoint python3 "$image" -I -c 'import time;time.sleep(240)')
cleanup() {
    docker stop --time 2 "$id" >/dev/null 2>&1 || true
    docker rm -f "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT
bind=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$id")
[[ -n "$bind" ]]
docker network connect bridge "$id"
docker exec -d -e BIND="$bind" "$id" python3 -I -c "$(cat ops/relay.py)"
docker exec "$id" python3 -I -c 'import socket,sys,time
for _ in range(25):
    try:
        socket.create_connection((sys.argv[1],3128),1).close()
        break
    except OSError:
        time.sleep(.1)
else: sys.exit(1)' "$bind"
python3 -m rb_service --db "$d/state.sqlite3" --spec "$d/spec.json" scan \
    --workers 1 --max-scans 1 --timeout 180 --out "$d/raw"
