#!/usr/bin/env python3
"""What the spike cannot do well in bash: a seccomp filter, an OCI config and an interrupted command."""
import json
import os
import signal
import struct
import subprocess
import sys
import time

# denyTable of internal/sandbox/seccomp.go, with the numbers of x86_64. The filter is for finding out what runsc needs;
# the real one stays in Go.
DENIED = {
    "keyctl": 250, "add_key": 248, "request_key": 249,
    "syslog": 103, "perf_event_open": 298, "bpf": 321, "kcmp": 312, "lookup_dcookie": 212,
    "process_vm_readv": 310, "process_vm_writev": 311, "userfaultfd": 323, "move_pages": 279, "migrate_pages": 256,
    "mbind": 237, "set_mempolicy": 238, "open_by_handle_at": 304, "name_to_handle_at": 303,
    "init_module": 175, "finit_module": 313, "delete_module": 176, "kexec_load": 246, "kexec_file_load": 320,
    "reboot": 169, "swapon": 167, "swapoff": 168, "acct": 163, "quotactl": 179, "iopl": 172, "ioperm": 173,
    "pivot_root": 155, "umount2": 166, "mount": 165, "fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433,
    "mount_setattr": 442, "move_mount": 429, "open_tree": 428,
    "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
    "uselib": 134, "ustat": 136, "modify_ldt": 154, "nfsservctl": 180, "get_kernel_syms": 177, "query_module": 178,
    "sysfs": 139, "_sysctl": 156,
}
EPERM, ENOSYS = 1, 38


def program(names):
    """A filter that denies the named calls and allows all others."""
    def ins(code, jt, jf, k):
        return struct.pack("HBBI", code, jt, jf, k)
    load, equal, ret = 0x20, 0x15, 0x06
    allow, kill, errno = 0x7FFF0000, 0x80000000, 0x00050000
    out = [ins(load, 0, 0, 4), ins(equal, 1, 0, 0xC000003E), ins(ret, 0, 0, kill), ins(load, 0, 0, 0)]
    for n in names:
        out += [ins(equal, 0, 1, DENIED[n]), ins(ret, 0, 0, errno | (ENOSYS if n.startswith("io_uring") else EPERM))]
    return b"".join(out + [ins(ret, 0, 0, allow)])


CAPS = """AUDIT_WRITE CHOWN DAC_OVERRIDE FOWNER FSETID KILL MKNOD NET_BIND_SERVICE NET_ADMIN NET_RAW SETFCAP SETGID SETPCAP
SETUID SYS_ADMIN SYS_CHROOT SYS_PTRACE""".split()


def config(uid, gid, store, binds, argv, cgroup=True):
    """The OCI config of the sandbox: one user ID, as an unprivileged process can map no more."""
    caps = ["CAP_" + c for c in CAPS]
    std = ["nosuid", "noexec", "nodev"]
    mounts = [
        {"destination": "/proc", "type": "proc", "source": "proc"},
        {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "mode=755"]},
        {"destination": "/dev/pts", "type": "devpts", "source": "devpts", "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"]},
        {"destination": "/dev/shm", "type": "tmpfs", "source": "shm", "options": std + ["mode=1777"]},
        {"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": std},
        {"destination": "/sys/fs/cgroup", "type": "cgroup", "source": "cgroup", "options": std + ["rw"]},
        {"destination": "/run", "type": "tmpfs", "source": "run", "options": ["mode=755"]},
        {"destination": "/tmp", "type": "tmpfs", "source": "tmp", "options": ["mode=1777"]},
    ]
    if not cgroup:
        mounts = [m for m in mounts if m["type"] != "cgroup"]
    notes = {}
    if store == "memory":
        mounts.append({"destination": "/var/lib/docker", "type": "tmpfs", "source": "docker", "options": ["size=4g"]})
    elif store:
        # a tmpfs for the programs inside, whose content is one file in this folder of the outer sandbox
        mounts.append({"destination": "/var/lib/docker", "type": "bind", "source": store, "options": ["rw", "rbind"]})
        p = "dev.gvisor.spec.mount.docker."
        notes = {p + "source": store, p + "type": "tmpfs", p + "share": "container", p + "options": "rw,size=8g"}
    for b in binds:
        path, mode = b.rsplit(":", 1)
        mounts.append({"destination": path, "type": "bind", "source": path, "options": ["rbind", mode, "nosuid"]})  # the owners of the host are not mapped
    return {
        "ociVersion": "1.0.2",
        "process": {
            "user": {"uid": 0, "gid": 0}, "args": argv, "cwd": "/",
            "env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"],
            "capabilities": {k: caps for k in ("bounding", "effective", "permitted")},
        },
        "root": {"path": "rootfs"}, "hostname": "engine", "mounts": mounts, "annotations": notes,
        "linux": {
            # no "network": with --network=host, runsc would make a new, empty one instead of using the present one
            "namespaces": [{"type": t} for t in ("pid", "ipc", "uts", "mount", "user")],
            "uidMappings": [{"containerID": 0, "hostID": uid, "size": 1}],
            "gidMappings": [{"containerID": 0, "hostID": gid, "size": 1}],
        },
    }


def interrupt(marker, argv):
    """Runs argv in a process group of its own, sends Ctrl-C when marker is printed; 0 when it then ends in time."""
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True,
                         preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
    signal.signal(signal.SIGALRM, lambda *_: os.killpg(p.pid, signal.SIGKILL))
    signal.alarm(90)
    seen = False
    for line in p.stdout:
        print(line, end="", flush=True)
        if marker in line and not seen:
            seen = True
            time.sleep(2)
            os.killpg(p.pid, signal.SIGINT)
            signal.alarm(20)
    code = p.wait()
    print(f"marker seen: {seen}, exit {code}")
    return 0 if seen and code != -signal.SIGKILL else 1


def main(a):
    if a[0] == "names":
        print("\n".join(DENIED))
    elif a[0] == "filter":
        sys.stdout.buffer.write(program(a[1:]))
    elif a[0] == "config":  # uid gid store|memory|"" bind:ro,bind:rw -- argv
        cut = a.index("--")
        json.dump(config(int(a[1]), int(a[2]), a[3], a[4:cut], a[cut + 1:], "nocgroup" not in os.environ.get("SPIKE_LOOSE", "")), sys.stdout, indent=1)
    elif a[0] == "interrupt":
        return interrupt(a[1], a[2:])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
