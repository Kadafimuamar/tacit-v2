"""Run one command inside a chroot: python3 -I chroot-run.py ROOT CWD [NAME=VALUE ...] PROGRAM [ARGS...]

PROGRAM is an absolute path inside ROOT. The environment is fixed: HOME=/root, PATH=/usr/bin, LC_ALL=C, TZ=UTC, plus
the NAME=VALUE pairs given, nothing else, so a build sees only what ROOT holds. Needs root (CAP_SYS_CHROOT); it makes no
namespaces, so it also runs in unprivileged containers such as Vast boxes.
"""
import os, sys
root, cwd, rest = sys.argv[1], sys.argv[2], sys.argv[3:]
env = {'HOME': '/root', 'PATH': '/usr/bin', 'LC_ALL': 'C', 'TZ': 'UTC'}
while rest and not rest[0].startswith('/'):
    k, v = rest.pop(0).split('=', 1)
    env[k] = v
os.chroot(root)
os.chdir(cwd)
os.execve(rest[0], rest, env)
