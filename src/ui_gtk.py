# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 DigitGram
# ruff: noqa: E402
"""GTK 4 / libadwaita front end: one window class per action.

    StartWindow     without files: drop some or choose what to do
    VerifyWindow    open a hash file and check every file it lists: a ring and the verdict on top, the problems
                    below grouped by kind, the files that are fine folded away; plus the GPG signature when one
                    is found next to the file
    CreateWindow    pick an algorithm and write a new hash file for the selected files
    CompareWindow   show all hashes of one file and compare them with a pasted value;
                    CompareFilesWindow: two files, identical or not
    SettingsWindow  language, default algorithm, clipboard behaviour, compare algorithms, About

All windows derive from BaseWindow and open with the same Hero: a Ring, a big title and a line of detail.
Long-running work (reading files) runs in a Job thread, because GTK widgets may only be touched from the
main thread: the thread reports back with GLib.idle_add (the verify window reads its rows on a timer instead).
Shared parts are in ui_common.py, one window per ui_*.py module.
The logic itself (parsing, hashing, settings) lives in core.py; this file only shows it.
"""
import os
import sys

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk

import core
from core import APP_ID
from i18n import _
from ui_common import BaseWindow, CSS, Hero, soon, status_page, weekly_update_check
from ui_verify import read_list, SignedFileWindow, VerifyWindow
from ui_create import CreateWindow
from ui_compare import CompareFilesWindow, CompareWindow
from ui_settings import SettingsWindow
from ui_start import StartWindow


def load_css():
    provider = Gtk.CssProvider()
    provider.load_from_string(CSS)
    Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), provider,
                                              Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)


def _look(path):
    """What `path` opens, as (path, its read_list, None) for a hash file and (path, None, the file it signs) for a detached signature
    (install.sh.asc). That of a hash list opens the list (SHA256SUMS.asc: SHA256SUMS), which finds the signature itself."""
    try:
        target = core.signed_file(path)
    except OSError:
        target = None  # the verify window says it cannot read the file
    if target is None:
        return path, read_list(path), None
    found = read_list(target) if os.path.isfile(target) else None
    return (target, found, None) if found and found[1] else (path, None, target)


def verify_windows(app, paths):
    """The windows for these hash files and signatures. Reading a big list takes seconds: until then, a single one that says so."""
    windows, waiting = [], None

    def found(looks, error):
        if waiting and not waiting.get_application():  # closed meanwhile
            return
        windows.extend(_windows_for(app, looks or [(path, (b"", [], error), None) for path in paths]))
        if waiting:
            for window in windows:
                window.present()
            waiting.destroy()  # last: the app ends with its last window
    soon(lambda: [_look(path) for path in paths], found)
    if windows:
        return windows
    waiting = BaseWindow(app, _(core.SCRIPT_ACTIONS["--verify"]), size=(VerifyWindow.WIDTH, 300))
    waiting.passing = True
    hero = Hero()
    hero.set_valign(Gtk.Align.CENTER)
    hero.ring.show([("accent", 0.25)], "")
    hero.set(_("Reading hash file …"))
    waiting.show_page("looking", hero)
    return [waiting]


def _windows_for(app, looks):
    """A window per hash file, also if its signature was selected with it. Files without checksums share one: a few hundred photos sent here
    by a slip in the Scripts menu must not open a window each."""
    looks = {look[0]: look for look in looks}.values()
    windows = [SignedFileWindow(app, path, signed) if signed else VerifyWindow(app, path, found) for path, found, signed in looks]
    empty = [window for window in windows if window.job is None]  # ended on "No checksums found" or "Cannot read file"
    if len(empty) < 2:
        return windows
    for window in empty:
        window.destroy()
    names = [os.path.basename(look[0]) for look, window in zip(looks, windows) if window in empty]
    shared = BaseWindow(app, _("No checksums found"), size=(420, 420))
    shared.show_page("error", status_page("dialog-warning-symbolic", _("No checksums found"), "\n".join(names[:10] + ["…"] * (len(names) > 10))))
    return [window for window in windows if window not in empty] + [shared]


def pick_second(app, first):
    """One file selected: ask for the one to compare it with (Files cannot select across folders), then compare."""
    def chosen(dialog, result):
        try:
            second = dialog.open_finish(result).get_path()
        except GLib.Error:  # cancelled
            second = None
        if second:
            CompareFilesWindow(app, [first, second]).present()
        app.release()

    app.hold()  # no window yet while the dialog is open
    Gtk.FileDialog(title=_("Choose the second file"), initial_folder=Gio.File.new_for_path(os.path.dirname(first))).open(None, None, chosen)


def open_task(app, mode, paths):
    """Shows the window(s) for `mode` and returns them; none while a dialog asks for a second file."""
    if mode == "start":
        windows = [StartWindow(app, lambda mode, paths: open_task(app, mode, paths))]
    elif mode == "settings":
        windows = [SettingsWindow(app)]
    elif not paths:  # e.g. the Scripts menu of Files' empty background
        windows = [BaseWindow(app, _("No file selected"), size=(420, 300))]
        windows[0].show_page("error", status_page("dialog-warning-symbolic", _("No file selected")))
    elif mode == "verify":
        windows = verify_windows(app, paths)
    elif mode == "create":
        windows = [CreateWindow(app, paths)]
    elif len(paths) == 2 and all(os.path.isfile(p) for p in paths):
        windows = [CompareFilesWindow(app, paths)]
    elif mode == "compare":
        windows = [CompareWindow(app, paths)]
    elif len(paths) == 1 and os.path.isfile(paths[0]):
        pick_second(app, paths[0])
        return []
    else:
        windows = [BaseWindow(app, _("Compare files"), size=(480, 420))]  # the text may wrap to two lines
        windows[0].show_page("error", status_page("dialog-warning-symbolic", _("Please select one or two files")))
    for window in windows:
        window.present()
    return windows


def run(mode, paths):
    """Open the window(s) for `mode` and enter the GTK main loop."""
    if not Gdk.Display.get_default():  # GTK would fail with a page of messages, and the exit code would still be 0
        sys.exit(_("HashTally cannot open a window here, as there is no display."))
    GLib.set_prgname(APP_ID)  # window class = app id, so the shell finds our .desktop file and icon
    GLib.set_application_name("HashTally")
    app = Adw.Application(application_id=APP_ID, flags=Gio.ApplicationFlags.NON_UNIQUE)

    def activate(app):
        Gtk.Window.set_default_icon_name(APP_ID)
        load_css()
        fresh = core.first_run_entries()
        windows = open_task(app, mode, paths)
        if fresh and mode in ("start", "settings") and (running := core.files_running(core.file_managers())):
            windows[0].offer_restart(running)
        if windows and mode != "settings":  # the settings window has its own button
            weekly_update_check(app)

    app.connect("activate", activate)
    app.run([])
