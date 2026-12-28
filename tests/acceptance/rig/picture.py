# SPDX-License-Identifier: GPL-3.0-or-later
"""Compares screenshots. Needs Pillow on the machine that runs the tests, or does it in the container."""
import subprocess

import phone

SCRIPT = """import sys, json
from PIL import Image, ImageChops
import numpy
a, b = (Image.open(sys.argv[i]).convert('RGB') for i in (1, 2))
if a.size != b.size:
    print(1.0); sys.exit()
d = numpy.asarray(ImageChops.difference(a, b)).max(axis=2)
for x, y, w, h in json.loads(sys.argv[3]):
    d[int(y):int(y + h), int(x):int(x + w)] = 0
print((d > 24).mean())
"""


def difference(first, second, ignore=()):
    """Share of the pixels that differ visibly, 0 to 1. `ignore`: rectangles in points."""
    import json
    import os
    folder = os.path.dirname(first)
    r = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--entrypoint", "python3", "-v", folder + ":/p:ro",
                        phone.IMAGE, "-c", SCRIPT, "/p/" + os.path.basename(first), "/p/" + os.path.basename(second),
                        json.dumps([[v * phone.SCALE for v in rect] for rect in ignore])], capture_output=True, text=True, check=True)
    return float(r.stdout)


def clock(p):
    """Where time and date are on the lock screen and in the status bar."""
    return [(0, 0, phone.WIDTH, 30)] + [[n["rect"][0] - 8, n["rect"][1] - 8, n["rect"][2] + 16, n["rect"][3] + 16]
                                        for n in p.screen("kscreenlocker_greet") if n["role"] == "label" and n["rect"][1] < 260]
