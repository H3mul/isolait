# Spike: Docker in gVisor in a tool's sandbox

For the change `docker-tool`, tasks 1.2 and 1.3. Does a Docker engine run in gVisor, in a sandbox like the one of a tool, as a normal user? If not, the change is dropped.

    ./run.sh                  # in a normal terminal of the host; no sandbox of isolait allows it
    ./run.sh --host-docker    # also times one build in the Docker of the host

It takes several minutes and downloads about 80 MB once, and a few images for each engine. Send back all that it prints.

**What it changes:** it makes one folder, `~/.cache/isolait-spike-docker`, with gVisor and the two runtimes in it (checked against fixed checksums); everything else goes away at the end, also after Ctrl-C. It needs no root and does not touch the Docker of the host. Only `--host-docker` does: `debian:stable-slim` and some build cache stay there.

**What it does:**

1. Starts gVisor with isolait's seccomp filter, without the four calls that it was found to need. If that is not enough, it denies each call alone. When gVisor does not start as planned, it prints why, tries one looser setting after the other, and goes on with the first that helps.
2. Starts two engines side by side, one with the container runtime `crun` and one with `runc` 1.6.0, with the smallest filter and the images on the disk first. `runc` 1.6.1, 1.5.4 and 1.4.5 cannot mount a folder into a container in gVisor.
3. Runs the checks in each, and then measures: start, builds, memory, processes, storage.

`RESULT: PASS` means that all the required checks passed for at least one runtime. "only to know" does not count.

**On WSL:** in some network modes, such as `mirrored`, WSL holds the one seccomp listener that a process can have, and gVisor stops with `device or resource busy`. The script sees that and lets the filter of the outer sandbox answer that there are no listeners. gVisor then uses the way that it has for older kernels, which is slower.

**What earlier runs found** (2026-12-29, WSL2): it starts in 1.4 s, takes about 80 MB when idle, and images can lie on the disk. The network of the outer sandbox can be used directly (`--network=host`) or through `passt`; only with `passt` does a plain `docker run` have a network, so that is used here. A build with many files took 21 s, and 4.5 s in the Docker of the host. `runsc exec` does not pass on Ctrl-C, so the script does.

**What stands for something else:** `pasta` stands for `netd`, so the list of allowed hosts is not tested, only that the loopback of the host is out of reach.

Remove it: `rm -r ~/.cache/isolait-spike-docker`. The folder `spikes/docker-tool` goes away when the tool is built.
