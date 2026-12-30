#!/bin/bash
# Spike of the change docker-tool: does Docker run in gVisor in a sandbox like that of a tool, without root?
# See README.md. Run it on the host as your normal user:  ./run.sh [--host-docker]
set -u
here=$(cd "$(dirname "$0")" && pwd)
version=20261230.0
sum=6f463958aa5e810876abd5e5d0bcf36e4dbfd3b9777e69c2680ce2d8e025ae90568612e07b5b901ad4fe1a72898c43023fc651ec1e050bde0bac2aefccaad9bf
cache=${XDG_CACHE_HOME:-$HOME/.cache}/isolait-spike-docker
gvisor=$cache/gvisor-$version
required="hello build_apt build_users build_stages mount_rw mount_ro background interrupt privileged host_port"

skip() { echo "SKIP: $1"; exit 3; }
[ "$(id -u)" != 0 ] || skip "run it as your normal user, not as root"
[ "$(uname -m)" = x86_64 ] || skip "only for x86_64"
missing=
for p in bwrap pasta passt python3 curl tar zstd dockerd docker containerd containerd-shim-runc-v2 runc iptables-legacy ip pgrep pkill; do
  case $(command -v "$p") in /usr/*|/bin/*|/sbin/*) ;; *) missing+=" $p" ;; esac
done
[ -z "$missing" ] || skip "not found below /usr:$missing"
why=$(bwrap --unshare-user --ro-bind / / unshare -U true 2>&1) || skip "nested user namespaces are blocked here (${why##*$'\n'}); run it in a normal terminal, not in isolait"

free=$(awk '/^MemAvailable/ { print int($2 / 1048576) }' /proc/meminfo)
[ "$free" -ge 10 ] || skip "10 GB of free memory are needed, there are $free: two engines can take 4 GB each"

# --- everything that is made is in one folder, which goes away at the end
mkdir -p "$cache"
w=$(mktemp -d "$cache/run.XXXXXX")
unit=isolait-spike-$$
# shellcheck disable=SC2329  # the trap calls it
cleanup() {
  trap - EXIT INT TERM
  systemctl --user kill --signal=KILL "$unit-*.scope" 2> /dev/null
  pkill -KILL -f -- "$w/" # what pasta and bwrap have in their arguments, for when there is no scope
  local left
  left=$(jobs -p)
  # shellcheck disable=SC2086
  [ -z "$left" ] || kill $left 2> /dev/null
  wait 2> /dev/null
  rm -rf "$w"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ ! -x "$gvisor/runsc" ]; then
  echo "getting gVisor $version (66 MB)"
  curl -fsSL --retry 2 -o "$w/gvisor.tar.zstd" "https://storage.googleapis.com/gvisor/releases/release/$version/x86_64/gvisor.tar.zstd" || skip "gVisor could not be downloaded"
  echo "$sum  $w/gvisor.tar.zstd" | sha512sum -c --quiet || { echo "FAIL: the checksum of gVisor is wrong"; exit 1; }
  mkdir "$w/gvisor"
  { tar --zstd -xf "$w/gvisor.tar.zstd" -C "$w/gvisor" && mv "$w/gvisor" "$gvisor"; } || skip "gVisor could not be unpacked"
fi

# the newest runc finds a new mount by looking up ".." in a restricted root, which gVisor answers differently: these do not
runtimes=$cache/runtimes
mkdir -p "$runtimes"
fetch() { # fetch NAME SHA256 URL
  [ -x "$runtimes/$1" ] && return
  curl -fsSL --retry 2 -o "$w/$1" "$3" || skip "$1 could not be downloaded"
  echo "$2  $w/$1" | sha256sum -c --quiet || { echo "FAIL: the checksum of $1 is wrong"; exit 1; }
  chmod +x "$w/$1" && mv "$w/$1" "$runtimes/$1"
}
fetch crun-1.32 5774caf8c8829ddd80581b8cb43b49ead741bc07d647c80b857d66674764bae7 https://github.com/containers/crun/releases/download/1.32/crun-1.32-linux-amd64
fetch runc-1.6.0 84da88622bbfa6dcccf52262ef52e81847ff5831190be71fdc7db1358bd199a4 https://github.com/opencontainers/runc/releases/download/v1.6.0/runc.amd64

# --- the outer sandbox, as internal/sandbox makes that of a tool, but with user namespaces
marker=host-marker-$$
touch "$w/$marker"
mkdir "$w/empty"
(cd "$w/empty" && exec python3 -c 'import http.server
s = http.server.HTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
print(s.server_port, flush=True); s.serve_forever()') > "$w/port" 2> /dev/null < /dev/null &
for _ in {1..50}; do [ -s "$w/port" ] && break; sleep 0.1; done
port=$(cat "$w/port")
curl -fs -o /dev/null "http://127.0.0.1:$port/" || { echo "FAIL: the listener on the host does not answer"; exit 1; }

outer() { # outer DIR FILTER COMMAND...: DIR has out, store, project and readonly
  local dir=$1 filter=$2 d a
  shift 2
  a=(--unshare-user --unshare-pid --unshare-ipc --unshare-uts --unshare-cgroup-try --uid "$(id -u)" --gid "$(id -g)"
    --die-with-parent --new-session --cap-drop ALL --clearenv --ro-bind /usr /usr)
  for d in /bin /sbin /lib /lib64; do [ -L $d ] && a+=(--symlink "$(readlink "$d")" "$d"); done
  for d in /etc/ssl /etc/ca-certificates /etc/pki /etc/alternatives /etc/ld.so.cache; do [ -e $d ] && a+=(--ro-bind "$d" "$d"); done
  a+=(--dev /dev --proc /proc --tmpfs /tmp)
  [[ " ${loose:-} " = *" noprocmask "* ]] || a+=(--ro-bind /dev/null /proc/keys --ro-bind /dev/null /proc/key-users)
  a+=(--ro-bind "$w/resolv.conf" /etc/resolv.conf --ro-bind "$here" /spike --ro-bind "$gvisor" /spike-gvisor --ro-bind "$runtimes" /spike-runtimes
    --bind "$dir/out" /out --bind "$dir/store" /store
    --bind "$dir/project" /workspaces/project --ro-bind "$dir/readonly" /workspaces/readonly
    --setenv SPIKE_LOOSE "${loose:-}" --setenv PATH /usr/bin:/usr/sbin --setenv HOME /tmp --setenv SPIKE_MARKER "$marker" --setenv SPIKE_PORT "$port")
  # pasta stands for netd: a network of its own, from which the loopback of the host cannot be reached
  # shellcheck disable=SC2016
  pasta --quiet -4 --config-net --no-map-gw --dns-forward 10.0.2.3 -t none -u none -T none -U none -- \
    bash -c 'f=$1; shift; exec bwrap --seccomp 9 "$@" 9< "$f"' _ "$filter" "${a[@]}" -- "$@"
}
echo "nameserver 10.0.2.3" > "$w/resolv.conf"
folder() { mkdir -p "$1"/{out,store,project,readonly} && echo from-host > "$1/project/in" && echo from-host > "$1/readonly/in"; }

# --- which calls of isolait's filter runsc needs: each is denied alone, a few at a time
if [ "$(python3 "$here/helper.py" listener)" = taken ]; then
  export SPIKE_NO_LISTENER=yes
  python3 "$here/helper.py" selftest > /dev/null || { echo "FAIL: the filter does not do what it should"; exit 1; }
fi
python3 "$here/helper.py" filter > "$w/none.bpf"
probe() { # probe NET NAME CALL...
  local net=$1 name=$2
  shift 2
  folder "$w/p-$net-$name"
  python3 "$here/helper.py" filter "$@" > "$w/$net-$name.bpf"
  outer "$w/p-$net-$name" "$w/$net-$name.bpf" /spike/inside.sh probe "$net" > "$w/p-$net-$name.log" 2>&1 && touch "$w/ok-$net-$name"
}
mapfile -t calls < <(python3 "$here/helper.py" names)
jobs_max=$(($(nproc) / 2)); [ $jobs_max -gt 6 ] && jobs_max=6; [ $jobs_max -lt 1 ] && jobs_max=1
echo "gVisor in the outer sandbox:"
echo "  kernel $(uname -r), $(bwrap --version), $(pasta --version | head -n 1)"
[ -z "${SPIKE_NO_LISTENER:-}" ] || echo "  the one seccomp listener is taken, by WSL or a sandbox around this: gVisor is told that there are none, and uses its slower way"
# the control: gVisor on the host itself, with no sandbox around it
mkdir "$w/bare"
if SPIKE_DIR=$here SPIKE_GVISOR=$gvisor SPIKE_TMP=$w/bare python3 "$here/helper.py" under "$w/none.bpf" "$here/inside.sh" probe none > "$w/bare.log" 2>&1; then
  echo "  it starts on this host without the outer sandbox"
else
  echo "  it does not even start without the outer sandbox:"
  sed 's/^/    /' "$w/bare.log"
fi
declare -A looser=()
ways=(noprocmask rootless nodirectfs nocgroup noraw ondisk)
# shellcheck disable=SC2043  # `host` works too, but then a plain `docker run` has no network
for net in sandbox; do
  loose=
  probe $net baseline
  if [ ! -e "$w/ok-$net-baseline" ]; then
    echo "  with --network=$net it does not start as planned:"
    sed 's/^/    /' "$w/p-$net-baseline.log"
    probes=()
    for v in "${ways[@]}"; do loose=$v probe $net "$v" & probes+=($!); done
    wait "${probes[@]}"
    loose="noprocmask nodirectfs nocgroup noraw ondisk" probe $net all-looser # `rootless` needs another config
    helps=()
    for v in "${ways[@]}"; do [ -e "$w/ok-$net-$v" ] && helps+=("$v"); done
    if [ ${#helps[@]} -gt 0 ]; then
      looser[$net]=${helps[0]}
    elif [ -e "$w/ok-$net-all-looser" ]; then
      looser[$net]="noprocmask nodirectfs nocgroup noraw ondisk"
    else
      echo "  FAIL: with --network=$net nothing of this helps: ${ways[*]}. With all of it:"
      sed 's/^/    /' "$w/p-$net-all-looser.log"
      continue
    fi
    echo "  it starts with any one of: ${helps[*]:-none, only with all of ${ways[*]}}. Going on with: ${looser[$net]}"
  fi
  loose=${looser[$net]:-}
  # what the first run found; only when that is not enough, each call is tried
  known="pivot_root umount2 mount mount_setattr"
  rest=()
  for c in "${calls[@]}"; do [[ " $known " = *" $c "* ]] || rest+=("$c"); done
  probe $net rest "${rest[@]}"
  if [ -e "$w/ok-$net-rest" ]; then
    echo "  PASS: with --network=$net and isolait's filter without: $known"
    continue
  fi
  probes=()
  for c in "${calls[@]}"; do
    probe $net "$c" "$c" &
    probes+=($!)
    while [ "$(jobs -rp | wc -l)" -gt $jobs_max ]; do sleep 0.05; done # one of them is the listener
  done
  wait "${probes[@]}"
  need=() rest=()
  for c in "${calls[@]}"; do if [ -e "$w/ok-$net-$c" ]; then rest+=("$c"); else need+=("$c"); fi; done
  probe $net rest "${rest[@]}"
  echo "  PASS: with --network=$net; calls that it needs: ${need[*]:-none}"
  if [ -e "$w/ok-$net-rest" ]; then echo "  PASS: with all others denied"; else echo "  FAIL: with all others denied at once"; cp "$w/none.bpf" "$w/$net-rest.bpf"; fi
done
[ -e "$w/sandbox-rest.bpf" ] || { echo "RESULT: FAIL, gVisor does not run in there"; exit 1; }

# --- one engine for each container runtime, side by side
running=(crun-1.32 runc-1.6.0)
export -f outer
export w here gvisor runtimes marker port
scope=()
if systemd-run --user --scope --quiet --unit="$unit-try" true 2> /dev/null; then scope=(yes); else echo "SKIP: memory and processes, because there is no user manager of systemd"; fi
engine() { # the first combination that starts goes on to the checks
  local kind=$1 filter store at f try=0
  export loose=${looser[sandbox]:-}
  for filter in rest none; do
    for store in disk memory; do
      try=$((try + 1)) at=$w/$kind
      rm -rf "$at" && folder "$at"
      f=$w/none.bpf
      [ $filter = rest ] && f=$w/sandbox-rest.bpf
      echo "filter $filter, store $store, looser than planned: ${loose:-nothing}" > "$at/out/how"
      if [ ${#scope[@]} -gt 0 ]; then
        # shellcheck disable=SC2016
        systemd-run --user --scope --quiet --unit="$unit-$kind-$try" -p TasksMax=4096 bash -c \
          'cut -d: -f3 /proc/self/cgroup > "$1/out/cgroup"; outer "$@"' _ \
          "$at" "$f" /spike/inside.sh engine sandbox $store "$kind" > "$w/$kind-$try.log" 2>&1
      else
        outer "$at" "$f" /spike/inside.sh engine sandbox $store "$kind" > "$w/$kind-$try.log" 2>&1
      fi
      [ -e "$at/out/booted" ] && return
    done
  done
  touch "$w/$kind/out/gone"
}

memory() { # what the programs hold; the file cache of a store on the disk is counted apart, the kernel can drop it
  local cg
  cg=/sys/fs/cgroup$(cat "$1/out/cgroup" 2> /dev/null) || return
  [ -r "$cg/memory.stat" ] || return
  awk '$1 == "anon" || $1 == "shmem" { a += $2 } $1 == "file" { f = $2 } $1 == "shmem" { s = $2 }
    END { printf "%d MB, and %d MB of file cache", a / 1048576, (f - s) / 1048576 }' "$cg/memory.stat"
}
tell() { local kind; for kind in "${up[@]}"; do touch "$w/$kind/out/$1"; done; }
until_all() { # until each engine has written a file, or has ended
  local kind
  for kind in "${up[@]}"; do until [ -e "$w/$kind/out/$1" ] || ! kill -0 "${pid[$kind]}" 2> /dev/null; do sleep 0.2; done; done
}

declare -A pid=()
for kind in "${running[@]}"; do engine "$kind" & pid[$kind]=$!; done
up=()
for kind in "${running[@]}"; do
  until [ -e "$w/$kind/out/booted" ] || ! kill -0 "${pid[$kind]}" 2> /dev/null; do sleep 0.2; done
  if [ -e "$w/$kind/out/booted" ]; then up+=("$kind"); fi
done
idle=()
for kind in "${up[@]}"; do idle+=("$(memory "$w/$kind")"); done
tell go-tests
[ ${#up[@]} -gt 0 ] && echo "the checks run (a few minutes: they download images)"
until_all tested
for kind in "${up[@]}"; do # one after the other, as they are timed
  touch "$w/$kind/out/go-timed"
  until [ -e "$w/$kind/out/timed" ] || ! kill -0 "${pid[$kind]}" 2> /dev/null; do sleep 0.2; done
done

# --- what came out
good=
i=0
for kind in "${running[@]}"; do
  echo
  at=$w/$kind
  if [ ! -e "$at/out/booted" ]; then
    echo "=== $kind: FAIL, the engine does not start. The last tries:"
    for l in "$w/$kind"-[1-4].log; do echo "  -- $l" | sed "s#$w/##"; tail -n 14 "$l" | sed 's/^/  /'; done
    continue
  fi
  echo "=== $kind, $(cat "$at/out/how")"
  ok=yes
  for c in $required; do
    line=$(grep -E "^(PASS|FAIL) $c " "$at/out/results" 2> /dev/null)
    echo "  ${line:-FAIL $c (did not run)}"
    if [[ $line != PASS* ]]; then ok=; tail -n 15 "$at/out/log/$c" 2> /dev/null | sed 's/^/      /'; fi
  done
  echo "  only to know:"
  for c in build_mounts plain_run names mirror; do
    line=$(grep -E "^(PASS|FAIL) $c " "$at/out/results" 2> /dev/null)
    echo "  ${line:-FAIL $c (did not run)}"
    [[ $line == PASS* ]] || tail -n 5 "$at/out/log/$c" 2> /dev/null | sed 's/^/      /'
  done
  sed 's/^/  /' "$at/out/numbers"
  if [ ${#scope[@]} -gt 0 ]; then
    echo "  memory when idle: ${idle[$i]}"
    echo "  memory after the builds: $(memory "$at")"
    echo "  most processes and threads at once: $(cat "/sys/fs/cgroup$(cat "$at/out/cgroup")/pids.peak" 2> /dev/null || echo unknown) of 4096"
  fi
  i=$((i + 1))
  [ -n "$ok" ] && good+=" $kind"
done
tell go-stop
for _ in {1..50}; do # until the engines have ended, so that nothing disturbs what is timed next
  left=
  for kind in "${up[@]}"; do kill -0 "${pid[$kind]}" 2> /dev/null && left=yes; done
  [ -z "$left" ] && break
  sleep 0.2
done

if [ "${1:-}" = --host-docker ]; then
  echo
  mkdir "$w/files"
  # shellcheck disable=SC2016
  printf 'FROM debian:stable-slim\nRUN for i in 1 2 3 4; do cp -r /usr /copy$i; done; find / -xdev -type f -exec cat {} + > /dev/null; rm -r /copy*\n' > "$w/files/Dockerfile"
  if docker pull -q debian:stable-slim > /dev/null 2>&1; then
    t=$(date +%s.%N)
    docker build -q --no-cache "$w/files" > "$w/image" 2>&1 &&
      echo "the build with many files in the Docker of the host: $(awk -v a="$t" -v b="$(date +%s.%N)" 'BEGIN { printf "%.1f", b - a }') s" && docker rmi "$(cat "$w/image")" > /dev/null
  else
    echo "SKIP: the Docker of the host does not answer"
  fi
fi

echo
if [ -n "$good" ]; then echo "RESULT: PASS with$good"; else echo "RESULT: FAIL"; exit 1; fi
