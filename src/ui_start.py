# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 DigitGram
# ruff: noqa: E402
"""StartWindow: what HashTally opens without files. Takes dropped files or a click on a task, and hands over to that task's window."""
import os

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk

import core
from i18n import _, _n
from ui_common import BaseWindow, column_page, Hero, soon

TASKS = {"verify": "security-high-symbolic", "create": "document-new-symbolic", "compare": "edit-find-symbolic", "compare-files": "view-dual-symbolic"}


def _named(sums, paths):
    """True when these hash files and signatures say something about each of the `paths`: only then is their result one for those files."""
    names, found = {os.path.basename(p) for p in paths}, set()
    for path in sums:
        signed = core.signed_file(path)
        if signed:
            found.add(os.path.realpath(signed))
        if not signed or os.path.isfile(signed) and core.is_hashfile(signed):  # SHA256SUMS, or SHA256SUMS.gpg, which opens that list
            for entry in core.parse(signed or path):
                if entry.name.replace("\\", "/").rpartition("/")[2] in names and (file := core.resolve(os.path.dirname(path), entry.name)):
                    found.add(os.path.realpath(file))
    return all(os.path.realpath(p) in found for p in paths)


def fitting(paths):
    """(tasks, sums): the tasks for these paths, the likeliest first, and the hash files and signatures among them. Those are verified,
    whatever else could be done with them; a download that comes with its own may also be meant for another task. With one that says
    nothing about the download, verifying is not offered: "1 file matches" would be about another file."""
    if not all(os.path.isfile(p) for p in paths):
        return ["create"], []
    sums = [p for p in paths if core.is_hashfile(p)]
    if sums and _named(sums, others := [p for p in paths if p not in sums]):
        return ["verify", "create"] if others else ["verify"], sums
    return {1: ["compare", "create", "compare-files"], 2: ["compare-files", "create"]}.get(len(paths), ["create"]), []


class StartWindow(BaseWindow):
    """`open_task(mode, paths)` opens the window of a task; this one then closes."""

    def __init__(self, app, open_task):
        super().__init__(app, "HashTally", size=(460, -1))  # as tall as the page
        self.set_title("HashTally")
        self.open_task, self.paths, self.sums = open_task, [], []
        self.dropped = None  # the last files dropped: only the answer about those matters
        self.back = Gtk.Button(icon_name="go-previous-symbolic", tooltip_text=_("Back"), visible=False)
        self.back.connect("clicked", lambda b: self._show([]))
        self.header.pack_start(self.back)
        self.hero, self.rows = Hero(), {}
        for task, icon in TASKS.items():
            row = self.rows[task] = Adw.ActionRow(title=_(core.SCRIPT_ACTIONS[f"--{task}"]), activatable=True)
            row.add_prefix(Gtk.Image(icon_name=icon))
            row.connect("activated", lambda r, task=task: self._run(task))
        self.folder = Gtk.Button(icon_name="folder-open-symbolic", tooltip_text=_("Choose folder"), valign=Gtk.Align.CENTER, css_classes=["flat"])
        self.folder.connect("clicked", lambda b: self._choose("create", folder=True))  # one dialog cannot offer files and folders
        self.rows["create"].add_suffix(self.folder)
        for row in self.rows.values():
            row.add_suffix(Gtk.Image(icon_name="go-next-symbolic"))
        self.list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"])
        page = column_page(self.hero, self.list)[1]
        page.set_propagate_natural_height(True)
        self._show([])
        self.show_page("start", page)
        target = Gtk.DropTarget.new(Gdk.FileList, Gdk.DragAction.COPY)
        target.connect("drop", lambda t, files, x, y: self._dropped(files.get_files()))
        self.toasts.add_css_class("ht-drop")
        self.toasts.add_controller(target)

    def _show(self, paths, tasks=TASKS):
        """All tasks, or with `paths` the `tasks` that fit them."""
        self.paths = paths
        self.back.set_visible(bool(paths))
        self.folder.set_visible(not paths)
        if not paths:
            self.hero.ring.show([], icon="folder-download-symbolic")
            self.hero.set(_("Drop files here"), _("or choose a task"))
        else:
            size = core.human_size(core.total_size(paths))
            self.hero.ring.show([], icon="text-x-generic-symbolic")
            if len(paths) == 1:
                self.hero.set(core.shown(os.path.basename(paths[0])), size)
            else:
                self.hero.set(_n("{n} file, {size}", "{n} files, {size}", len(paths)).format(n=len(paths), size=size), _("What would you like to do?"))
        self.rows["verify"].set_subtitle(_("SHA256SUMS, .sha256, .sfv and others"))
        self.rows["create"].set_subtitle("" if paths else _("For files or a folder"))
        self.rows["compare"].set_subtitle(_("Check a file against the value from a website"))
        self.rows["compare-files"].set_subtitle(_("Choose the second file") if len(paths) == 1 else _("Are two files identical?"))
        self.list.remove_all()
        for task in tasks:
            self.list.append(self.rows[task])

    def _local(self, files):
        """The paths of these Gio.Files, or [] and a message: a place without a path (a phone, some servers) cannot be read."""
        paths = [f.get_path() for f in files]
        if all(paths):
            return paths
        self.toast(_("Cannot read file"))
        return []

    def _dropped(self, files):
        if paths := self._local(files):
            self.dropped = paths
            soon(lambda: fitting(paths), lambda found, error: self._fits(paths, found, error))
            if self.dropped:  # a big hash file takes a while to read
                self.hero.set(_("Reading hash file …"))
        return bool(paths)

    def _fits(self, paths, found, error):
        if paths is not self.dropped or not self.get_application():  # other files were dropped or the window closed meanwhile
            return
        self.dropped = None
        if error:  # a hash file that we may not read
            self._show([])
            self.toast(_("Cannot read file"))
            return
        tasks, self.sums = found
        if len(tasks) == 1:
            GLib.idle_add(self._open, tasks[0], paths)  # not in here: the window must not close inside its own drop signal
        else:
            self._show(paths, tasks)

    def _run(self, task):
        if not self.paths or task == "compare-files" and len(self.paths) == 1:
            self._choose(task, self.paths)
        else:
            self._open(task, self.sums if task == "verify" else self.paths)

    def _choose(self, task, first=(), folder=False):
        """Asks for the files of a task and opens it. `first`: the file that a second one is to be compared with."""
        dialog = Gtk.FileDialog(title=_("Choose the second file") if first else self.rows[task].get_title())
        if first:
            dialog.set_initial_folder(Gio.File.new_for_path(os.path.dirname(first[0])))
        ask, finish = ((dialog.select_folder, dialog.select_folder_finish) if folder else (dialog.open, dialog.open_finish) if task == "compare" or first
                       else (dialog.open_multiple, dialog.open_multiple_finish))

        def chosen(_dialog, result):
            try:
                found = finish(result)
            except GLib.Error:  # cancelled
                return
            if not (paths := self._local([found] if isinstance(found, Gio.File) else list(found))):
                return
            paths = [*first, *paths]
            if task == "compare-files" and len(paths) == 1:  # the two may lie in different folders
                self._choose(task, paths)
            elif task == "compare-files" and len(paths) > 2:
                self.toast(_("Please select one or two files"))
            else:
                self._open(task, paths)
        ask(self, None, chosen)

    def _open(self, task, paths):
        self.open_task(task, paths)
        self.close()
