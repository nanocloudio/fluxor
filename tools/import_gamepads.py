#!/usr/bin/env python3
"""Make `gamepads.txt` from SDL's community gamepad database.

    tools/import_gamepads.py path/to/gamecontrollerdb.txt \
        > src/platform/wasm/host/gamepads.txt

Keeps the rows whose numbering is a kernel input device's and that name a
vendor and a product, and writes each as the standard pad's seventeen
buttons and four axes, in order, each naming where the device has it.
"""

import sys

# The standard pad, in the order of `input::gamepad`'s button indexes, then
# its axes.
FIELDS = [
    "a", "b", "x", "y", "leftshoulder", "rightshoulder", "lefttrigger",
    "righttrigger", "back", "start", "leftstick", "rightstick", "dpup",
    "dpdown", "dpleft", "dpright", "guide", "leftx", "lefty", "rightx",
    "righty",
]

HEADER = """\
# Gamepads whose own numbering is not the standard pad's, by vendor, product
# and version: which of the device's buttons, axes and hats each part of the
# standard pad is.
#
# This is an altered extract of SDL_GameControllerDB, made by
# tools/import_gamepads.py: not the original, and in another format. The original
# is https://github.com/mdqinc/SDL_GameControllerDB, under this licence:
#
#   Copyright (C) 1997-2025 Sam Lantinga <slouken@libsdl.org>
#
#   This software is provided 'as-is', without any express or implied
#   warranty.  In no event will the authors be held liable for any damages
#   arising from the use of this software.
#
#   Permission is granted to anyone to use this software for any purpose,
#   including commercial applications, and to alter it and redistribute it
#   freely, subject to the following restrictions:
#
#   1. The origin of this software must not be misrepresented; you must not
#      claim that you wrote the original software. If you use this software
#      in a product, an acknowledgment in the product documentation would be
#      appreciated but is not required.
#   2. Altered source versions must be plainly marked as such, and must not be
#      misrepresented as being the original software.
#   3. This notice may not be removed or altered from any source distribution.
#
# A row is
#
#   <vendor> <product> <version> <21 parts, comma-separated> <name>
#
# the ids in hex. The parts are the standard pad's buttons 0 to 16 and then
# its axes 0 to 3 (`input::gamepad`). Each is a button's number `4`; an axis
# `a2`, one half of it `+a2` or `-a2`, or turned round `a2~`; a hat's
# direction `h0.1` (1 up, 2 right, 4 down, 8 left); or nothing, for a part
# the pad does not have. Numbers count the device's buttons and axes in the
# order its kernel driver reports them, the hats' axes apart.
"""


def part(source):
    """A source as the table writes it, or None for one it cannot."""
    if source.startswith("b"):
        return source[1:]
    if source.startswith("h") or source.lstrip("+-").startswith("a"):
        return source
    return None


def main():
    rows = {}
    for line in open(sys.argv[1], encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#") or "platform:Linux" not in line:
            continue
        guid, name, *fields = line.split(",")
        # A few rows stand for a driver rather than a device.
        if len(guid) != 32:
            continue
        raw = bytes.fromhex(guid)
        vendor, product, version = (
            int.from_bytes(raw[at:at + 2], "little") for at in (4, 8, 12))
        # A device with no ids is named by text in place of them.
        if vendor == 0 or product == 0 or raw[6:8] != b"\0\0" or raw[10:12] != b"\0\0":
            continue
        where = dict(f.split(":", 1) for f in fields if ":" in f)
        parts = [where.get(f, "") for f in FIELDS]
        parts = ["" if p == "" else part(p) for p in parts]
        if None in parts:
            continue
        rows.setdefault((vendor, product, version), (",".join(parts), name))
    sys.stdout.write(HEADER)
    for (vendor, product, version), (parts, name) in sorted(rows.items()):
        print(f"{vendor:04x} {product:04x} {version:04x} {parts} {name}")


if __name__ == "__main__":
    main()
