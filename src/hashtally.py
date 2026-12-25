#!/usr/bin/python3
# not "env python3": the GTK bindings are distro packages for the system's Python; a conda, pyenv or venv python3 first in PATH has none
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 DigitGram
"""HashTally: create and verify checksums from the Nautilus context menu.

Entry point and command line. Nautilus scripts and double-clicks both end up here:
  hashtally.py [--verify|--create|--compare|--compare-files|--settings] FILE...
The mode decides which window ui_gtk.py opens; core.py does the actual work. Started from a terminal (stdout is one) or
without a display (cron, ssh), the answer is text instead (cli.py), unless --gui asks for the window.
"""
import argparse
import os
import sys

import core
import i18n
from i18n import _

MODES = {
    "verify": "verify the given hash files (default when files are given)",
    "create": "create a hash file for the given files or folders",
    "compare": "show hashes of a file, compare them with a pasted value, or compare two files",
    "compare-files": "tell whether two files are identical",
    "settings": "open the settings",
    "install-scripts": "(re)create the Nautilus right-click entries",
    "remove-scripts": "remove the Nautilus right-click entries",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", help="files or folders to work on; without any, a window asks for them")
    group = parser.add_mutually_exclusive_group()
    for mode, text in MODES.items():
        group.add_argument(f"--{mode}", dest="mode", action="store_const", const=mode, help=text)
    parser.add_argument("--gui", action="store_true", help="open the window even when started from a terminal")
    parser.add_argument("-q", "--quiet", action="store_true", help="in a terminal: no banner and only the files that are not fine")
    parser.add_argument("--strict", action="store_true", help="with --verify: a missing file is a failure too, as for a backup; always answers as text, so scripts can use it")
    parser.add_argument("--algo", choices=core.ALGOS, help="with --create in a terminal: the algorithm (default: from the settings)")
    parser.add_argument("-o", "--output", help="with --create in a terminal: the hash file to write")
    parser.add_argument("--force", action="store_true", help="with --create in a terminal: replace an existing hash file")
    parser.add_argument("--update", action="store_true", help="with --create in a terminal: add the new and changed files to an existing hash file")
    parser.add_argument("--prune", action="store_true", help="with --update: also drop the entries of files that no longer exist")
    parser.add_argument("--stdin", action="store_true", help="read the files from standard input, separated by zero bytes: the Files extension's way, as the length of a command line is limited")
    parser.add_argument("--forget", action="store_true", help=argparse.SUPPRESS)  # with --remove-scripts, for the .deb: installed again, its first start creates the entries again
    parser.add_argument("--version", action="version", version=f"HashTally {core.__version__}")
    args = parser.parse_args()
    if args.stdin:
        args.files += [os.fsdecode(name) for name in sys.stdin.buffer.read().split(b"\0") if name]
    if args.prune and not args.update:
        parser.error("--prune only works together with --update")  # not silently ignored: the entries would stay
    if args.strict and (args.gui or args.mode != "verify" and (args.mode or not args.files)):
        parser.error("--strict only works with --verify and without --gui")  # a script must not take another answer, or a window, for a passed check

    cfg = core.load_config()
    i18n.set_language(cfg["language"])
    core.sync_entries()  # an outdated extension is replaced; without python3-nautilus the Scripts entries come back
    if args.mode in ("install-scripts", "remove-scripts"):
        error = core.install_scripts(remove_only=args.mode == "remove-scripts")
        if args.forget and core.load_config()["entries_created"]:
            core.set_option("entries_created", False)
        sys.exit(error)  # a text, or None

    paths = [os.path.abspath(f) for f in args.files]
    mode = args.mode or ("verify" if paths else "start")
    display = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    if mode not in ("start", "settings") and not args.gui and (args.strict or sys.stdout.isatty() or not display):  # Nautilus scripts and launchers have a display but no terminal: they get the window
        import cli
        sys.exit({"verify": lambda: cli.verify(paths, args.quiet, args.strict), "compare": lambda: cli.compare(args.files, args.quiet),
                  "compare-files": lambda: cli.compare_two(args.files, args.quiet),
                  "create": lambda: cli.create(paths, args.algo, args.output, args.force, args.quiet, args.update, args.prune)}[mode]())
    try:
        import ui_gtk  # imported late: the script modes above work without GTK
    except (ImportError, ValueError):  # python3-gi, GTK 4 or libadwaita >= 1.5 missing
        sys.exit(_("HashTally needs GTK 4 with libadwaita 1.5 or newer (python3-gi, gir1.2-adw-1)."))
    ui_gtk.run(mode, paths)


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="replace")  # a file name need not be UTF-8
    try:
        main()
    except KeyboardInterrupt:
        print(file=sys.stderr)  # the progress bar's line ends here
        sys.exit(130)
