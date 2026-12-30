#!/usr/bin/env python3
"""Run with sudo on each Spark and put the union of the outputs in shortcuts.txt before install.sh.
Lists links from program folders into places whose content may change; a new one makes the service refuse to start."""
import os
for top in ("/etc", "/usr", "/opt", "/boot", "/snap"):
    for folder, dirs, files in os.walk(top):
        for name in dirs + files:
            path = os.path.join(folder, name)
            if os.path.islink(path):
                target = os.path.realpath(path)
                if target.startswith(("/var/", "/run/", "/tmp/", "/home/", "/dev/shm/", "/mnt/", "/media/")):
                    print(path + " " + target)
