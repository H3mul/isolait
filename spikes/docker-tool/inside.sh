#!/bin/bash
# shellcheck disable=SC2329  # check() calls the functions by name
# Runs in the outer sandbox, started by run.sh: gVisor, the Docker engine in it, and the checks.
#   inside.sh probe NET            starts gVisor once, without an engine
#   inside.sh engine NET STORE RUNTIME   STORE is disk or memory, RUNTIME a file in /spike-runtimes
set -u
what=$1 net=$2 store=${3:-} runtime=${4:-}
spike=${SPIKE_DIR:-/spike}
b=${SPIKE_TMP:-/tmp}/bundle
state=${SPIKE_TMP:-/tmp}/runsc
[[ " ${SPIKE_LOOSE:-} " = *" ondisk "* ]] && state=/store/runsc
gv=("${SPIKE_GVISOR:-/spike-gvisor}/runsc" --root "$state" --ignore-cgroups "--network=$net" --overlay2=root:memory --allow-suid)
[[ " ${SPIKE_LOOSE:-} " = *" noraw "* ]] || gv+=(--net-raw --allow-packet-socket-write)
[[ " ${SPIKE_LOOSE:-} " = *" rootless "* ]] && gv+=(--rootless)
[[ " ${SPIKE_LOOSE:-} " = *" nodirectfs "* ]] && gv+=(--directfs=false)

bundle() { # bundle STORE COMMAND...: the root of the engine is this sandbox's /usr and a small /etc
  local at=$1 d binds=(/usr:ro)
  shift
  mkdir -p "$b"/rootfs/{proc,dev,sys,run,tmp,root,usr,var/lib/docker,etc,workspaces}
  for d in bin sbin lib lib64; do [ -L "/$d" ] && ln -sfn "$(readlink "/$d")" "$b/rootfs/$d"; done
  ln -sfn /run "$b/rootfs/var/run"
  printf 'root:x:0:0:root:/root:/bin/sh\n' > "$b/rootfs/etc/passwd"
  printf 'root:x:0:\ndocker:x:999:\n' > "$b/rootfs/etc/group"
  printf '127.0.0.1 localhost engine\n' > "$b/rootfs/etc/hosts"
  cp /etc/resolv.conf "$b/rootfs/etc/resolv.conf"
  [ -e /etc/ld.so.cache ] && cp /etc/ld.so.cache "$b/rootfs/etc/"
  for d in /etc/ssl /etc/ca-certificates /etc/pki /etc/alternatives; do
    [ -d "$d" ] && { mkdir -p "$b/rootfs$d"; binds+=("$d:ro"); }
  done
  for d in /workspaces/*; do [ -d "$d" ] && { mkdir -p "$b/rootfs$d"; binds+=("$d:$([ -w "$d" ] && echo rw || echo ro)"); }; done
  cp "$spike"/start-engine.sh "$b/rootfs/start-engine.sh"
  # first in PATH: the container runtime under test, and the iptables that gVisor knows
  mkdir -p "$b/rootfs/shim"
  [ -z "$runtime" ] || cp "${SPIKE_RUNTIMES:-/spike-runtimes}/$runtime" "$b/rootfs/shim/runc"
  for d in iptables ip6tables; do ln -sfn "/usr/bin/$d-legacy" "$b/rootfs/shim/$d"; done
  python3 "$spike"/helper.py config "$(id -u)" "$(id -g)" "$at" "${binds[@]}" -- "$@" > "$b/config.json"
}

if [ "$what" = probe ]; then
  bundle "" /bin/sh -c 'mount -t tmpfs t /tmp && echo gvisor-runs'
  timeout 20 "${gv[@]}" --debug "--debug-log=$b/debug/" run -bundle "$b" probe < /dev/null > "$b/said" 2>&1
  code=$?
  grep -qx gvisor-runs "$b/said" && exit
  echo "runsc ended with $code (124: not within 20 s) and said:"
  tail -n 6 "$b/said" | cut -c1-400
  for f in "$b"/debug/*; do
    [ -s "$f" ] || continue
    echo "- log of ${f##*.[0-9][0-9][0-9][0-9][0-9][0-9].}:"
    grep -E '^[WEF][0-9]|FATAL|panic|denied|not permitted' "$f" | grep -vE 'config.go|PERF:|SECURITY:' | tail -n 5 | cut -c1-400
    grep -vE "config.go" "$f" | tail -n 1 | cut -c1-300
  done
  exit 1
fi

run() { timeout -k 5 "${limit:-300}" "${gv[@]}" exec -env PATH=/usr/bin:/usr/sbin -env HOME=/root "$@"; }
d() { run -cwd /workspaces/project engine docker "$@"; }
mkdir -p /out/log
wait_for() { until [ -e "/out/$1" ]; do sleep 0.2; done; }
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }

# --- start
at=memory
[ "$store" = disk ] && at=/store
bundle "$at" /start-engine.sh "$net"
began=$(now)
setsid "${gv[@]}" run -bundle "$b" engine > /out/log/engine 2>&1 < /dev/null &
main=$!
until limit=10 d version > /out/log/version 2>&1; do
  if ! kill -0 $main 2> /dev/null || awk -v s="$(since "$began")" 'BEGIN { exit !(s > 60) }'; then
    echo "the engine did not start; the end of its log:"
    tail -n 25 /out/log/engine
    exit 42
  fi
  sleep 0.3
done
echo "start: $(since "$began") s" > /out/numbers
sleep 3
touch /out/booted
wait_for go-tests

# --- checks. With gVisor on the network of the outer sandbox there are no bridges, so each command has to ask for it.
n=()
[ "$net" = host ] && n=(--network=host)
p=/workspaces/project
context() { mkdir -p "$p/$1"; cat > "$p/$1/Dockerfile"; }

hello() { d run --rm "${n[@]}" hello-world | grep "Hello from Docker"; }
build_apt() {
  context apt <<< $'FROM debian:stable-slim\nRUN apt-get update && apt-get install -y --no-install-recommends jq\nCMD jq --version'
  d build "${n[@]}" -t apt apt && d run --rm "${n[@]}" apt | grep '^jq-'
}
build_users() {
  context users <<< $'FROM alpine\nRUN adduser -D app\nCOPY --chown=app:app f /f\nUSER app\nCMD echo "$(id -un) $(stat -c %U /f)"'
  echo x > "$p/users/f"
  d build "${n[@]}" -t users users && d run --rm "${n[@]}" users | grep '^app app$'
}
build_stages() {
  context stages <<< $'FROM alpine AS one\nRUN echo built > /x\nFROM alpine\nCOPY --from=one /x /x\nCMD cat /x'
  d build "${n[@]}" -t stages stages && d run --rm "${n[@]}" stages | grep '^built$'
}
build_mounts() { # RUN --mount; only to know
  context mounts <<< $'FROM alpine\nRUN --mount=type=cache,target=/c --mount=type=bind,source=f,target=/f cat /f && echo x > /c/x'
  echo from-context > "$p/mounts/f"
  d build --progress=plain --no-cache "${n[@]}" mounts 2>&1 | grep from-context
}
mount_rw() {
  d run --rm "${n[@]}" -v "$p:/src" alpine sh -c 'cat /src/in && echo from-container > /src/out' | grep '^from-host$' && grep from-container "$p/out"
}
mount_ro() { # it can be read, so the write fails for the right reason
  d run --rm "${n[@]}" -v /workspaces/readonly:/src alpine cat /src/in | grep '^from-host$' || return 1
  ! d run --rm "${n[@]}" -v /workspaces/readonly:/src alpine sh -c 'echo changed > /src/in' && grep '^from-host$' /workspaces/readonly/in
}
background() {
  d run -d --name bg "${n[@]}" alpine sleep 3600 || return 1
  local out code
  out=$(d exec bg sh -c 'echo to-out; echo to-err >&2; exit 7' 2> /tmp/err)
  code=$?
  echo "exit $code, out $out, err $(cat /tmp/err)"
  [ "$code" = 7 ] && [ "$out" = to-out ] && grep -q to-err /tmp/err && [ "$(echo to-in | d exec -i bg cat)" = to-in ]
}
interrupt() { # needs the container of `background`
  context slow <<< $'FROM alpine\nRUN echo now-slow && sleep 321'
  python3 "$spike"/helper.py interrupt now-slow python3 "$spike"/helper.py relay "${gv[@]}" exec -env PATH=/usr/bin:/usr/sbin -env HOME=/root -cwd "$p" engine \
    docker build --progress=plain --no-cache "${n[@]}" slow || return 1
  sleep 3
  if run engine pgrep -f 'sleep 32[1]'; then echo "the build goes on"; return 1; fi
  [ "$(d inspect -f '{{.State.Running}}' bg)" = true ]
}
privileged() { # finds the project, so it does look; and nothing of the host that the outer sandbox does not have
  d run --rm --privileged --pid=host "${n[@]}" -v /:/host alpine sh -c '
    ls /host/workspaces/project/in && mount -t tmpfs t /mnt || exit 1
    find /host \( -path /host/proc -o -path /host/var/lib/docker \) -prune -o -name "'"$SPIKE_MARKER"'" -print 2>/dev/null | grep . && exit 1
    ls /dev; for x in /dev/kvm /dev/mem /dev/sd* /dev/vd* /dev/nvme* /host/dev/kvm /host/dev/sd*; do [ -e "$x" ] && { echo "there is $x"; exit 1; }; done
    cat /proc/version; dmesg 2>/dev/null | head -n 3; exit 0'
}
host_port() { # run.sh has seen that the listener answers on the host
  local a
  for a in 127.0.0.1 "$(ip -4 route show default | awk '{print $3; exit}')" 169.254.1.1; do
    [ -n "$a" ] || continue
    if d run --rm --network=host alpine wget -T 3 -qO- "http://$a:$SPIKE_PORT/"; then echo "reached the host at $a"; return 1; fi
  done
  d run --rm "${n[@]}" alpine true
}
plain_run() { # without --network; the registry answers 401 or 404, which is an answer
  local out
  out=$(d run --rm alpine wget -T 10 -O /dev/null https://registry-1.docker.io/v2/ 2>&1)
  echo "$out"
  grep -E 'HTTP/1.1 40[14]' <<< "$out"
}
names() {
  d network create spike && d run -d --rm --name web --network spike alpine sh -c 'echo hi > /i; while true; do nc -l -p 80 < /i; done' || return 1
  d run --rm --network spike alpine sh -c 'sleep 1; nc -w 3 web 80 < /dev/null' | grep '^hi$'
}
mirror() {
  d run -d --name mirror --network=host -e REGISTRY_HTTP_ADDR=127.0.0.1:5555 -e REGISTRY_PROXY_REMOTEURL=https://registry-1.docker.io registry:2 || return 1
  sleep 4
  d pull busybox && d logs mirror > /tmp/mirror 2>&1 && grep 'library/busybox' /tmp/mirror
}

check() { # check NAME: its output goes to a file of its own
  local t
  t=$(now)
  if (set -o pipefail; "$1") > "/out/log/$1" 2>&1; then echo "PASS $1 $(since "$t")" >> /out/results; else echo "FAIL $1 $(since "$t")" >> /out/results; fi
}
d pull alpine > /out/log/pull 2>&1 # the checks side by side then have it
for c in hello build_apt build_users build_stages build_mounts mount_rw mount_ro host_port plain_run names mirror; do check $c & pids+=($!); done
wait "${pids[@]}"
# alone: it walks through all mounts, and a layer that Docker unmounts meanwhile is then busy, as on Linux
check privileged
check background # these two are about signals and running containers: alone, one after the other
check interrupt
touch /out/tested

# --- numbers, one engine at a time
wait_for go-timed
context files <<< $'FROM debian:stable-slim\nRUN for i in 1 2 3 4; do cp -r /usr /copy$i; done; find / -xdev -type f -exec cat {} + > /dev/null; rm -r /copy*'
t=$(now)
d build --no-cache "${n[@]}" files > /out/log/files 2>&1 && echo "build with many files: $(since "$t") s" >> /out/numbers
context big <<< $'FROM alpine\nRUN dd if=/dev/urandom of=/big bs=1M count=1024'
t=$(now)
d build --no-cache "${n[@]}" -t big big > /out/log/big 2>&1 && echo "build of 1 GB: $(since "$t") s" >> /out/numbers
echo "store, on the disk: $(du -sm /store | cut -f1) MB" >> /out/numbers
touch /out/timed
wait_for go-stop
"${gv[@]}" kill engine KILL
wait $main
exit 0
