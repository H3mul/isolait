# Spike: Docker in gVisor in a tool's sandbox

For the change `docker-tool`, tasks 1.2 and 1.3. Does a Docker engine run in gVisor, in a sandbox like the one of a tool, as a normal user? If not, the change is dropped.

    ./run.sh                  # in a normal terminal of the host; no sandbox of isolait allows it
    ./run.sh --host-docker    # also times one build in the Docker of the host

It takes several minutes and downloads about 66 MB once, and a few images for each engine. Send back all that it prints.

**What it changes:** it makes one folder, `~/.cache/isolait-spike-docker`, with gVisor in it (checked against a fixed checksum); everything else goes away at the end, also after Ctrl-C. It needs no root and does not touch the Docker of the host. Only `--host-docker` does: `debian:stable-slim` and some build cache stay there.

**What it does:**

1. Finds out which calls of isolait's seccomp filter gVisor needs, by denying each one alone. When gVisor does not start as planned, it prints why, tries one looser setting after the other, and goes on with the first that helps.
2. Starts one engine for each way of the network (`host`: the network of the outer sandbox; `sandbox`: with `passt`), with the smallest filter and the images on the disk first.
3. Runs the checks in each, and then measures: start, builds, memory, processes, storage.

`RESULT: PASS` means that all the required checks passed for at least one way of the network. "only to know" does not count.

**On WSL:** in some network modes, such as `mirrored`, WSL holds the one seccomp listener that a process can have, and gVisor stops with `device or resource busy`. The script sees that and lets the filter of the outer sandbox answer that there are no listeners. gVisor then uses the way that it has for older kernels, which is slower.

**What stands for something else:** `pasta` stands for `netd`, so the list of allowed hosts is not tested, only that the loopback of the host is out of reach.

Remove it: `rm -r ~/.cache/isolait-spike-docker`. The folder `spikes/docker-tool` goes away when the tool is built.
