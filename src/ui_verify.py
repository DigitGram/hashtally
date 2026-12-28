# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 DigitGram
# ruff: noqa: E402
"""VerifyWindow: check every file a hash file lists (ring, verdict, problems grouped by kind, GPG signature)."""
import contextlib
import itertools
import os
import threading
import time
from collections import Counter

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk, Pango

import core
from i18n import N_, _, _n
from ui_common import ALL, badge, BaseWindow, column_page, FilesDialog, group, Hero, ICONS, Job, ListWindow, progress_text, Row, short_path, show_in_folder, signature_row, signature_texts, size_text, status_page
from ui_moved import MovedWindow

# Problem kinds of a checked file that is there, in the order of their groups: (label, icon, colour class); the label
# is translated where it is shown, so a language picked in the settings applies to the next window. A file that is
# not there is no problem as long as others are (see VerifyWindow).
PROBLEMS = {
    "bad": (N_("Mismatch"), "action-unavailable-symbolic", "error"),
    "unknown": (N_("Unknown"), "dialog-warning-symbolic", "error"),
    "error": (N_("Error"), "dialog-warning-symbolic", "error"),
}


# The kinds the overview lists, and the statuses each one holds.
KINDS = {"ok": ("ok",), "moved": ("moved",), "missing": ("missing",), "bad": tuple(PROBLEMS)}
TINTS = {"bad": "error", "unknown": "error", "error": "error", "missing": "warning"}  # the colour of a row that is not fine


CHECKS = threading.BoundedSemaphore(2)  # how many windows read at once: more would only make a hard disk jump between their files


@contextlib.contextmanager
def my_turn(job, wait=lambda: None):
    """Waits until fewer than two windows read; `wait()` runs while others are ahead."""
    while not CHECKS.acquire(timeout=0.2):
        wait()
        job.progress(0)  # shows it, or raises Cancelled if the user gave up
    try:
        job.progress(0)  # the user may have given up just now
        yield
    finally:
        CHECKS.release()


def read_list(path):
    """(bytes, rows, error) of a hash file, for a VerifyWindow. Read once: the list and gpg see the same bytes, even if the file changes.
    A list of 100,000 files takes seconds, so this runs beside the UI thread where it can."""
    try:
        raw, base = core.read_hashfile(path), os.path.dirname(path)
        return raw, [Row(e.name, core.file_size(p) if (p := core.resolve(base, e.name)) else None, e) for e in core.parse(path, raw)], None
    except OSError as exc:
        return b"", [], exc


class KindRow(Adw.ActionRow):
    """One line of the overview: badge, title, how many, and an arrow once there is something to open."""

    def __init__(self, icon, color, button=None, **kw):
        super().__init__(use_markup=False, activatable=False, sensitive=False, **kw)  # grey while it holds nothing
        self.settled = False  # the check is over: only then does an empty line grey its icon, before that a file may still turn up
        self.color, self.muted = color, False  # muted: grey even with files, as when matching proves nothing
        self.badge = badge(icon, color)
        self.add_prefix(self.badge)
        if button:
            self.add_suffix(button)
        self.count = Gtk.Label(css_classes=["numeric"])
        self.add_suffix(self.count)
        self.arrow = Gtk.Image(icon_name="go-next-symbolic", visible=False)
        self.add_suffix(self.arrow)

    def show(self, n):
        self.count.set_label(str(n) if n or self.color not in ("error", "warning") else "–")  # a dash says "none" more quietly than a nought
        self.set_sensitive(n > 0)
        self.set_activatable(n > 0)
        self.arrow.set_visible(n > 0)
        self.badge.set_css_classes(["ht-badge", *([self.color] if self.color and n and not self.muted else []), *(["ht-settled"] if self.settled and not n else [])])  # its disc takes its colour: grey while there is none
        if self.color in ("error", "warning"):  # a problem tints its line and its figure
            for widget, css in ((self, f"ht-tint-{self.color}"), (self.count, self.color)):
                (widget.add_css_class if n else widget.remove_css_class)(css)
            (self.remove_css_class if n else self.add_css_class)("ht-empty")  # no card while there is nothing in it


class DetailWindow(ListWindow):
    """Every file of the list in a table, filtered by kind, filling in while the check runs. A Gtk.ColumnView only draws
    the lines in sight, so tens of thousands of files are no trouble."""

    def __init__(self, parent, kind):
        tabs = ((ALL, None, None), ("ok", "success", None), ("missing", "warning", None), ("bad", "error", None))
        super().__init__(parent, kind, tabs, (860, 480))
        view = Gtk.ColumnView(model=Gtk.NoSelection(model=self.shown),
                              show_row_separators=True, css_classes=["data-table", "ht-table"])
        for title, bind, width in ((_("Status"), self._status, self._status_width()), (_("File"), self._file, 200), (_("Size"), self._size, 90),
                                   (_("Algorithm"), self._algo, 100), (_("Expected hash"), self._expected, 200), (_("Found hash"), self._found, 200)):
            factory = self.factory(self._setup, lambda item, bind=bind: self._bound(item, bind))
            view.append_column(Gtk.ColumnViewColumn(title=title, factory=factory, fixed_width=width, expand=title == _("File"), resizable=True))
        page = self.show_view(view)
        self.signature, self.summary = Gtk.Box(spacing=8, hexpand=True, margin_end=24), Gtk.Box(spacing=6)
        footer = Gtk.Box(margin_start=12, margin_end=12, margin_top=8, margin_bottom=8)
        footer.append(self.signature)
        footer.append(self.summary)
        page.add_bottom_bar(footer)
        self.refresh()

    @staticmethod
    def _status_width():
        """As wide as the longest status word in this language, so none is cut off: a dot, the word, the cell's margins."""
        probe = Gtk.Label()
        words = [_("Verified"), _("Moved"), _("Missing"), _("Pending"), *(_(PROBLEMS[k][0]) for k in PROBLEMS)]
        widths = []
        for word in words:
            probe.set_label("●  " + word)
            widths.append(probe.measure(Gtk.Orientation.HORIZONTAL, -1)[1])
        return max(widths) + 32

    def in_kind(self, row):
        return self.kind == ALL or row.status in KINDS[self.kind]

    def text_of(self, row):
        return self._file(row)[2]

    def refresh(self):
        """The tabs' counts, of the hits during a search, and the footer, always of all files: the signature on the left, the sums on the right."""
        win = self.parent_window
        counts, problems = win.counts, sum(win.counts[k] for k in PROBLEMS)
        found, total = (Counter(row.status for row in self.hits), len(self.hits)) if self.query else (counts, len(win.rows))
        for key, label in ((ALL, _("All")), ("ok", _("Verified")), ("missing", _("Missing")), ("bad", _("Mismatch"))):
            self.tab_labels[key].set_label(f"{label} {total if key == ALL else sum(found[k] for k in KINDS[key])}")
        sig = []
        if win.sig:
            icon, color, title = signature_texts(win.sig)
            title = _("Signature valid") if win.sig.status == "good" else title  # short here: the overview says by whom
            sig = [Gtk.Image(icon_name=icon, css_classes=[color]), Gtk.Label(label=title, tooltip_text=title, ellipsize=Pango.EllipsizeMode.END, css_classes=["dim-label"])]
        parts = [(_n("{n} mismatch", "{n} mismatches", problems).format(n=problems), "error")] if problems else []
        parts.append((_n("{n} file matches", "{n} files match", counts["ok"]).format(n=counts["ok"]) if win._distrusted()
                      else _n("{n} verified", "{n} verified", counts["ok"]).format(n=counts["ok"]), "dim-label"))
        if counts["moved"]:
            parts.append((_n("{n} moved", "{n} moved", counts["moved"]).format(n=counts["moved"]), "dim-label"))
        if counts["missing"]:
            parts.append((_n("{n} missing", "{n} missing", counts["missing"]).format(n=counts["missing"]), "dim-label"))
        if win.outcome == "done":
            parts.append((" · ".join((core.human_size(win.total), core.fmt_duration(win.spent))), "dim-label"))
        dots = [widget for t, c in parts for widget in (Gtk.Label(label="·", css_classes=["dim-label"]), Gtk.Label(label=t, css_classes=[c]))][1:]
        for box, widgets in ((self.signature, sig), (self.summary, dots)):
            while child := box.get_first_child():
                box.remove(child)
            for widget in widgets:
                box.append(widget)

    # -- the cells
    def _setup(self, item):
        label = Gtk.Label(xalign=0, hexpand=True, margin_start=10, margin_end=10, margin_top=9, margin_bottom=9, ellipsize=Pango.EllipsizeMode.END)
        click = Gtk.GestureClick(button=3)  # a right click: copy, show in folder
        click.connect("pressed", lambda g, n, x, y: self._menu(label, label.row))
        label.add_controller(click)
        cell = Gtk.Box()  # fills the cell, and carries the tint of its row: a style class on GTK's own row widget made the list assert
        cell.append(label)
        item.set_child(cell)

    def _bound(self, item, bind):
        cell, row = item.get_child(), item.get_item()
        label = cell.get_first_child()
        label.row = row
        text, css, tip = bind(row)
        label.set_label(text)
        label.set_css_classes(css)
        label.set_tooltip_text(tip or None)
        for tint in ("error", "warning"):  # tinted in the colour of its problem
            cell.remove_css_class(f"ht-tint-{tint}")
        if kind := TINTS.get(row.status):
            cell.add_css_class(f"ht-tint-{kind}")

    def _status(self, row):
        if row.status == "waiting":
            return ("●  " + _("Pending") if self.parent_window.outcome is None else "–"), ["dim-label"], None
        label, _icon, color = PROBLEMS.get(row.status, (None, None, None))
        if row.status == "ok":
            label, color = N_("Verified"), "success"
        elif row.status == "moved":
            label, color = N_("Moved"), "ht-moved"
        elif row.status == "missing":
            label, color = N_("Missing"), "warning"
        return f"●  {_(label)}", [color], None

    def _file(self, row):
        name = core.shown(row.name)
        return name, ["dim-label" if row.status == "ok" else "heading"], core.shown(f"{row.name} → {row.moved}") if row.moved else name  # the files that are fine stay in the background

    def _size(self, row):
        return size_text(row) or "–", ["numeric", *([] if row.status in PROBLEMS else ["dim-label"])], None

    def _algo(self, row):
        """The hash file names it per line (or its length does), so a list from several hash files can mix them."""
        return (core.algo_name(row.entry.algo) if row.entry.algo else "–"), ["dim-label"], None

    @staticmethod
    def _short(digest):
        return f"{digest[:10]}…{digest[-10:]}" if len(digest) > 24 else digest  # the ends are what the eye compares

    def _expected(self, row):
        return self._short(row.entry.digest), ["ht-hash", *(["dim-label"] if row.status == "ok" else [])], row.entry.digest

    def _found(self, row):
        if row.status in ("ok", "moved", "bad"):
            return self._short(row.found), ["ht-hash", "error" if row.status == "bad" else "dim-label"], row.found
        if row.status == "error":
            text = core.shown(row.found)  # the OS message
            return text, ["dim-label"], text
        return "–", ["dim-label"], None

    def _menu(self, widget, row):
        """Copy a hash, or look at the file in its folder."""
        window, box = self.parent_window, Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        popover = Gtk.Popover(child=box, has_arrow=False)
        popover.set_parent(widget)
        popover.connect("closed", lambda p: GLib.idle_add(p.unparent))
        offers = [(_("Copy expected hash"), lambda: window._copy(row.entry.digest))]
        if row.status in ("ok", "moved", "bad"):
            offers.append((_("Copy found hash"), lambda: window._copy(row.found)))
        if path := core.resolve(window.base, row.moved or row.name):
            offers.append((_("Show in folder"), lambda: show_in_folder(window, path)))
        for label, act in offers:
            button = Gtk.Button(label=label, css_classes=["flat"])
            button.connect("clicked", lambda b, act=act: (popover.popdown(), act()))
            box.append(button)
        popover.popup()


class SignedFileWindow(BaseWindow):
    """A detached signature opened on its own (install.sh.asc): gpg checks the file next to it, and the window gives the
    verdict with the same signature row as the hash list's. A file without checksums is the usual case here, a download
    and its signature."""

    def __init__(self, app, sigfile, target):
        name = os.path.basename(target)
        super().__init__(app, os.path.basename(sigfile), size=(VerifyWindow.WIDTH, 200))
        self.args, self.name, self.sig_row = [sigfile, target], name, None
        if not os.path.isfile(target):
            self.job = False  # not None: this window is no "No checksums found" page that verify_windows may merge
            self.show_page("error", status_page("dialog-warning-symbolic", _("The signed file is missing"), name))
            self.grow()
            return
        self.hero = Hero()
        self.hero.ring.show([("accent", 0.25)], "")
        self.hero.set(_("Checking signature …"), core.shown(name))
        self.group = group()
        self.page, scrolled = column_page(self.hero, self.group)
        scrolled.set_propagate_natural_height(True)  # so grow can ask the page how tall it is
        self.show_page("result", scrolled)
        self._check()

    def _check(self):
        """Run gpg in a thread: it reads the whole file, which may be an image of several GB."""
        self.job = Job(0, lambda job: core.verify_signature(self.args), None, self._done)

    def _done(self, sig, error):
        sig = sig or core.Signature("error", detail=str(error))
        icon, color, title = signature_texts(sig)
        detail = core.shown(self.name)
        if sig.status == "good":  # what the verdict means for the file: it is exactly as the signer made it
            title, detail = _("{file} is unchanged").format(file=detail), title
        elif sig.status == "bad":
            title = _("Invalid signature: do not trust this file")
        self.hero.ring.show([(color, 1)], "", icon, plain=sig.status in ("bad", "revoked"))
        self.hero.set(title, detail)
        if self.sig_row:  # the previous result, when checked again
            self.group.remove(self.sig_row)
        self.sig_row = signature_row(sig, self._copy, self._check, _("Invalid signature: do not trust this file"))
        self.group.add(self.sig_row)
        self.grow()


class VerifyWindow(BaseWindow):
    """An overview of fixed size: the Hero sums up, three lines count the files that are verified, missing from the
    folder, or differ, and the signature tells whether the list itself can be trusted. A line with files opens them in
    a DetailWindow. Hashing runs in a Job and counts while it runs; gpg runs alongside.

    Files the list names but the folder lacks are a problem only when none is found: a SHA256SUMS of a distribution
    lists every image, and one downloads one of them."""

    WIDTH = 520
    RESERVE = 60  # room for the results that need more than the page at the start: a bad signature's long note, a longer language

    def __init__(self, app, hashfile, found=None):
        """`found`: what read_list says about the file, if it was asked already."""
        name = os.path.basename(hashfile)
        super().__init__(app, name, size=(self.WIDTH, 200))
        self.base, self.hashfile = os.path.dirname(hashfile), hashfile
        self.detail = self.moved = None  # their windows; before the page that ends here: _on_close asks for them
        self.raw, self.rows, error = found or read_list(hashfile)
        if not self.rows:
            self.show_page("error", status_page("dialog-error-symbolic", _("Cannot read file"), str(error)) if error
                           else status_page("dialog-warning-symbolic", _("No checksums found"), name))
            self.grow()  # the window starts small for the check: this page needs its own height
            return

        self.unlisted = []  # the unlisted files are looked for once, after a complete check
        self.counts = dict.fromkeys(("ok", "moved", "missing", *PROBLEMS), 0)
        self.began = time.time_ns()  # what is changed from here on is newer than this check
        self.store = Gio.ListStore(item_type=Row)  # every file, for the DetailWindow
        self.store.splice(0, 0, self.rows)
        self.connect("destroy", lambda w: self._close_lists())  # the tables go with their window
        self.index = self.checked = self.listed = 0  # the job's row and how many it checked (set by its thread); how many the page lists
        self.at = None  # the place in the queue that the page shows as being checked
        self._plan(list(range(len(self.rows))))
        self.sig = self.sig_row = self.outcome = self.ended = None  # gpg's verdict, its row, how the job ended and, once listed, the check: "done", "cancelled" or the exception
        self.signature_args = core.signature_args(hashfile, self.raw)
        self.editable = core.can_edit(hashfile, self.raw, self.entries)
        self.searched = self.told = False  # the moved files were looked for; the end of the check was announced
        self.side = False  # a _side_job runs
        self.started, self.waiting = time.monotonic(), False  # waiting: for the checks of other windows
        self._build_page()
        self.cancel_btn = Gtk.Button(label=_("Cancel"))
        self.cancel_btn.connect("clicked", self.cancel)
        self.header.pack_start(self.cancel_btn)
        self.grow(self.RESERVE)
        self.job = Job(self.total, self._work, self._progressed, self._ended)
        GLib.timeout_add(30, self._pump)
        if self.signature_args:  # gpg runs alongside the hashing
            self._check_signature()

    @property
    def entries(self):
        return [row.entry for row in self.rows]

    def _build_page(self):
        """Hero, the signature (with the verdict), the file being checked, the three lines."""
        self.hero = Hero()
        self.signature_group = group()
        self.signature_group.set_visible(bool(self.signature_args))
        self.sig_row = Adw.ActionRow(title=_("Checking signature …"), subtitle="\u00a0", use_markup=False)  # two lines, like the row that replaces it
        self.sig_row.add_prefix(Gtk.Spinner(spinning=True, width_request=34))
        self.signature_group.add(self.sig_row)
        self.current = Adw.ActionRow(use_markup=False, title_lines=1)  # one line: a long name must not change the page
        self.current.add_prefix(Gtk.Spinner(spinning=True, width_request=34))
        self.file_bar = Gtk.ProgressBar(valign=Gtk.Align.CENTER, width_request=120)
        self.current.add_suffix(self.file_bar)
        self.all_row = KindRow("view-list-symbolic", None, visible=False)  # takes the place of the file being checked, so nothing moves when that is done
        self.all_row.set_title(_("All files"))
        self.all_row.connect("activated", lambda r: self._open(ALL))
        self.current_group = group(self.current, self.all_row)
        self.search_btn = Gtk.Button(label=_("Search"), valign=Gtk.Align.CENTER, visible=False,
                                     tooltip_text=_("Reads the files that are not listed and compares them with the missing ones"))
        self.search_btn.connect("clicked", lambda b: self._search())
        self.kind_rows = {"ok": KindRow("object-select-symbolic", "success"), "moved": KindRow("mail-forward-symbolic", "ht-moved", visible=False),
                          "missing": KindRow("dialog-warning-symbolic", "warning", self.search_btn),
                          "bad": KindRow(PROBLEMS["bad"][1], "error")}
        self.kind_rows["moved"].set_title(_("Moved"))
        self.kind_rows["missing"].set_title(_("Missing"))
        self.kind_rows["bad"].set_title(_("Mismatch"))
        for kind, row in self.kind_rows.items():
            row.connect("activated", lambda r, kind=kind: self._open(kind))
        self.unlisted_row = KindRow("list-add-symbolic", None, visible=False)  # no verdict: a folder holds more than its list
        self.unlisted_row.set_title(_("Not listed"))
        self.unlisted_row.connect("activated", lambda r: FilesDialog(self.unlisted, self.base, _("Files not listed")).present(self))
        self.files_group = group(*self.kind_rows.values(), self.unlisted_row)
        self.retry_btn = Gtk.Button(label=_("Retry failed"), css_classes=["pill"], sensitive=False)  # always there, so no room stands empty: grey until something failed
        self.retry_btn.connect("clicked", lambda b: self._retry())
        self.update_btn = Gtk.Button(label=_("Update list …"), css_classes=["pill"], visible=False)
        self.update_btn.connect("clicked", lambda b: self._ask_update())
        self.buttons = Gtk.Box(spacing=12, halign=Gtk.Align.CENTER, valign=Gtk.Align.CENTER, vexpand=True)  # in the middle of any room that is left
        self.buttons.append(self.retry_btn)
        self.buttons.append(self.update_btn)
        self.page, scrolled = column_page(self.hero, self.signature_group, self.current_group, self.files_group, self.buttons)
        scrolled.set_propagate_natural_height(True)  # so grow can ask the page how tall it is
        self.page.set_vexpand(True)
        self.page.get_parent().set_vexpand(True)  # the clamp: the page fills a window that is taller than it needs
        self.show_page("result", scrolled)
        self._progressed(0)
        self._show_counts()

    def _on_close(self, *args):
        self._close_lists()
        return super()._on_close(*args)

    def _close_lists(self):
        for window in (self.detail, self.moved):
            if window:
                window.destroy()
        self.detail = self.moved = None

    def is_watched(self):
        return any(window and window.is_active() for window in (self, self.detail, self.moved))

    def _redraw_lists(self):
        """Many rows changed."""
        if self.moved and not self.counts["moved"]:  # nothing left to show; not close(): that would only end a question it asks
            self.moved.destroy()
            self.moved = None
        for window in (self.detail, self.moved):
            if window:
                window.redraw()

    def _open_moved(self):
        if not self.moved:
            self.moved = MovedWindow(self)
            self.moved.set_application(self.get_application())
            self.moved.connect("close-request", lambda w: setattr(self, "moved", None))
        self.moved.present()

    def _open(self, kind):
        if kind == "moved":
            return self._open_moved()
        if self.detail:
            self.detail.search.set_search_mode(False)  # the line that was clicked counts all files of its kind
            self.detail.show_kind(kind)
        else:
            self.detail = DetailWindow(self, kind)
            self.detail.set_application(self.get_application())
            self.detail.connect("close-request", lambda w: setattr(self, "detail", None))  # not "destroy": that waits for the last reference, which this window holds
        self.detail.present()

    # -- checking
    def _plan(self, queue):
        """The files the job checks, by row: all of them, or the failed ones again; with the bytes before each."""
        self.queue = queue
        self.total = sum(self.rows[i].size or 0 for i in queue)
        self.offsets = [0, *itertools.accumulate(self.rows[i].size or 0 for i in queue)]

    def _work(self, job):
        """In the job's thread. It only counts on: the page reads the rows in _pump, on its own clock."""
        def wait():
            self.waiting = True
        with my_turn(job, wait):
            if self.waiting:
                self.waiting, self.started = False, time.monotonic()
            return self._check_files(job)

    def _check_files(self, job):
        for pos, i in enumerate(self.queue):
            job.progress(0)  # a file that is missing is not read: without this, Cancel would wait for the next one that is there
            self.index = pos
            row = self.rows[i]
            row.status, row.found = core.check(self.base, row.entry, job.progress)
            self.checked = pos + 1
        if self.unlisted or len(self.queue) == len(self.rows) and core.load_config()["unlisted"]:  # off by default; "Retry failed" only looks again if there were some
            self.unlisted = self._find_unlisted()
        return True

    def _find_unlisted(self, moved=()):
        """The files in the list's own folders that are news for it; `moved`: names that a search has just found."""
        known = {*moved, *(row.moved for row in self.rows if row.moved)}
        return [f for f in core.unlisted_files(self.base, self.entries, self.hashfile) if os.path.relpath(f, self.base) not in known]

    FAILED = ("bad", "error", "missing")  # what a second look can change: a file fetched again, or put in the folder

    def _retry(self):
        """Check again the files that failed, and only those; what is fine is not hashed twice."""
        queue = [i for i, row in enumerate(self.rows) if row.status in self.FAILED]
        listed = {row.name for row in self.rows}
        for i in queue:
            row = self.rows[i]
            self.counts[row.status] -= 1
            row.status, row.found = "waiting", None
            row.name = core.real_name(self.base, row.name, listed)  # a file that arrived meanwhile may have the other spelling
            row.entry = row.entry._replace(name=row.name)
            row.size = core.file_size(path) if (path := core.resolve(self.base, row.name)) else None  # it may be another file now
        self._plan(queue)
        self.index = self.checked = self.listed = 0
        self.at = self.outcome = self.ended = None
        for row in self.kind_rows.values():
            row.settled = False
        self.started, self.searched, self.told = time.monotonic(), False, False
        self._busy(True)
        self._show_counts()
        self._redraw_lists()
        self._progressed(0)
        self.job = Job(self.total, self._work, self._progressed, self._ended)
        GLib.timeout_add(30, self._pump)

    def _busy(self, on):
        """While files are read, the page shows which and offers Cancel; nothing else can be started."""
        self.cancel_btn.set_visible(on)
        self.current.set_visible(on)
        self.all_row.set_visible(not on)
        self.all_row.show(len(self.rows))
        done = not on and self.outcome == "done"
        self.retry_btn.set_sensitive(done and any(row.status in self.FAILED for row in self.rows))
        safe = done and not self._distrusted()  # a forged list is not worth any work
        self.search_btn.set_visible(safe and not self.searched and self.counts["missing"] > 0 and len(self.rows) > 1)  # a list of one file is a download's: its folder holds other things
        self.update_btn.set_visible(safe and self.editable and bool(self.unlisted or self.counts["moved"] or self.counts["missing"]))
        self.unlisted_row.set_visible(done and bool(self.unlisted))
        self.unlisted_row.show(len(self.unlisted))
        if self.moved:
            self.moved.redraw()  # its buttons are grey meanwhile

    def _pump(self):
        """Brings the page up to the job, 20 ms of work at most per call: entries that need no reading (not in the folder,
        an unknown format) are checked by the thousand in an instant, and an update each would freeze the window."""
        if self.at != self.index:
            self._checking(self.index)
        stop, listed = time.monotonic() + 0.02, self.listed
        while self.listed < self.checked and time.monotonic() < stop:
            self._checked(self.listed)
            self.listed += 1
        if self.listed > listed:
            self._show_counts()
        if self.ended is None or self.listed < self.checked:
            return GLib.SOURCE_CONTINUE
        self._finished()
        return GLib.SOURCE_REMOVE

    def _checking(self, index):
        row, self.at = self.rows[self.queue[index]], index
        self.current.set_title(core.shown(row.name))
        self.current.set_tooltip_text(core.shown(row.name))  # the name may be cut off
        self.current.set_subtitle(" · ".join(filter(None, (core.algo_name(row.entry.algo), size_text(row)))))
        self._progressed(self.offsets[index] / max(self.total, 1))  # the Hero counts on at once, even for files too small to report progress

    def _checked(self, pos):
        i = self.queue[pos]
        self.counts[self.rows[i].status] += 1
        self.store.items_changed(i, 1, 1)  # it may belong to another tab of the DetailWindow now
        if self.detail:
            self.detail.redraw(self.rows[i])

    def _progressed(self, frac):
        row = self.rows[self.queue[self.index]]
        if row.size:
            self.file_bar.set_fraction(min(max((frac * self.total - self.offsets[self.index]) / row.size, 0), 1))
        if self.waiting:
            self.hero.set(_("Waiting for other checks …"))
        elif self.outcome is None:
            self.hero.ring.show([("accent", frac)], f"{frac:.0%}")
            self.hero.set(_("Checking file {i} of {n}").format(i=self.index + 1, n=len(self.queue)),
                          progress_text(frac, self.total, time.monotonic() - self.started))

    def _ended(self, _result, error):
        self.ended, self.spent = error or "done", time.monotonic() - self.started  # the verdict waits until _pump lists every row

    def _finished(self):
        self.outcome = self.ended
        for row in self.kind_rows.values():
            row.settled = self.outcome == "done"
        self._show_result()

    def _show_counts(self):
        totals = {kind: sum(self.counts[k] for k in KINDS[kind]) for kind in KINDS}
        for kind, n in totals.items():
            self.kind_rows[kind].show(n)
        self.kind_rows["moved"].set_visible(totals["moved"] > 0)
        self.kind_rows["ok"].set_title(_("Matches") if self._distrusted() else _("Verified"))
        if self.detail:
            self.detail.refresh()

    # -- moved files, and a list that follows them
    def _side_job(self, title, work, on_done, reads=True):
        """More work after the check; the verdict stays on the page. `on_done(result)` runs if it went well.
        `reads`: it reads whole files, so it waits for its turn."""
        self.side = True
        self._busy(True)
        self.current.set_title(title)
        self.current.set_subtitle("")
        self.current.set_tooltip_text(None)
        self.file_bar.set_fraction(0)
        started = time.monotonic()

        def ended(result, error):
            self.side = False
            if not self.get_application():  # closed meanwhile
                return
            if not error:
                on_done(result)
            elif error != "cancelled":
                self.toast(core.shown(str(error)))
            self._show_result()
            if error != "cancelled":
                self.announce(self.hero.title.get_label(), os.path.basename(self.hashfile), time.monotonic() - started)

        def turn(job):
            with my_turn(job) if reads else contextlib.nullcontext():
                return work(job)
        self.job = Job(1, turn, self.file_bar.set_fraction, ended)

    def _search(self):
        """Looks for the missing files among those that are not listed: the same content under another name or in another folder."""
        missing = {i: row.entry for i, row in enumerate(self.rows) if row.status == "missing"}

        def work(job):
            known = {row.moved for row in self.rows if row.moved}  # by an earlier search
            files = [f for f in core.unlisted_files(self.base, self.entries, self.hashfile, everywhere=True, progress=job.progress)
                     if os.path.relpath(f, self.base) not in known]
            job.expect(core.total_size(files))
            stamps = {os.path.relpath(f, self.base): core.file_stamp(f) for f in files}  # before they are read: a later change must show
            moved = {i: (name, core.old_name(self.base, missing[i], name), stamps[name]) for i, name in core.find_moved(missing, self.base, files, job.progress).items()}
            return self._find_unlisted(name for name, _old, _stamp in moved.values()), moved

        def done(result):
            self.unlisted, moved = result
            self.searched = True
            for i, (name, old, stamp) in moved.items():
                row = self.rows[i]
                row.status, row.found, row.moved, row.old, row.stamp = "moved", row.entry.digest, name, old, stamp
                row.size = stamp and stamp[2]
            self.counts["moved"] += len(moved)
            self.counts["missing"] -= len(moved)
            self._redraw_lists()
            if not moved:
                self.toast(_("No moved files found"))
        self._side_job(_("Searching for moved files …"), work, done)

    def restore(self, rows):
        """Gives moved files their old name and folder back. What cannot go back stays, with the reason in its line."""
        chosen, files = {(row.old, row.moved) for row in rows}, {}
        for row in self.rows:  # not `rows`: the list may have been updated while a dialog asked, and may have two checksums for one file
            if row.status == "moved" and (row.old, row.moved) in chosen:
                files.setdefault((row.old, row.moved), []).append(row)
        if not files or not self.can_restore():
            return

        def work(job):
            job.expect(len(files))
            tried = []
            with contextlib.suppress(core.Cancelled):  # what is done so far still has to show
                for same in files.values():
                    job.progress(1)
                    try:
                        core.restore_file(self.base, same[0].old, same[0].moved, same[0].stamp)
                        tried.append((same, None))
                    except OSError as exc:
                        tried.append((same, str(exc)))
            return tried

        def done(tried):
            restored = 0
            for same, note in tried:
                restored += not note
                for row in same:
                    row.note = note
                    if not note:
                        row.name, row.status, row.moved = row.old, "ok", None
                        row.entry = row.entry._replace(name=row.old)
                        self.counts["ok"] += 1
                        self.counts["moved"] -= 1
            self._redraw_lists()
            if restored:
                self.toast(_n("{n} file restored", "{n} files restored", restored).format(n=restored))
        self._side_job(_("Restoring files …"), work, done, reads=False)

    def can_restore(self):
        waiting = self.signature_args and self.sig is None  # gpg has not answered yet
        return self.outcome == "done" and not self.side and not waiting and not self._distrusted()

    def _ask_update(self):
        """What the list should take over: moved and new files at once, dropping the missing ones only if the user says so."""
        moved = {i: row.moved for i, row in enumerate(self.rows) if row.status == "moved"}
        gone = {i for i, row in enumerate(self.rows) if row.status == "missing"}
        added = self.unlisted
        size = core.human_size(core.total_size(added))
        choices = ((moved, _n("Correct {n} moved file", "Correct {n} moved files", len(moved)), _("The checksums stay the same"), True),
                   (added, _n("Add {n} new file", "Add {n} new files", len(added)), _("Not listed, {size}").format(size=size), True),
                   (gone, _n("Remove {n} missing file", "Remove {n} missing files", len(gone)), _("No longer reported as missing"), False))
        problems, box = sum(self.counts[k] for k in PROBLEMS), Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"])
        switches = []
        for found, title, subtitle, on in choices:
            switches.append(Adw.SwitchRow(title=title.format(n=len(found)), subtitle=subtitle, active=on and bool(found)))
            if found:
                box.append(switches[-1])
        box.set_size_request(min(400, self.get_width() - 64), -1)
        dialog = Adw.AlertDialog(heading=_("Update hash file"), extra_child=box)
        dialog.add_response("cancel", _("Cancel"))
        dialog.add_response("update", _("Update"))
        dialog.set_response_appearance("update", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_close_response("cancel")

        def picked():
            return [found if switch.get_active() else type(found)() for (found, *_rest), switch in zip(choices, switches)]

        def show(*args):
            _moved, new, dropped = picked()
            n = len(self.rows) + len(new) - len(dropped)
            text = _n("{name} will then have {n} entry.", "{name} will then have {n} entries.", n).format(name=core.shown(os.path.basename(self.hashfile)), n=n)
            if problems:
                text += " " + _n("{n} file with problems keeps its old checksum.", "{n} files with problems keep their old checksums.", problems).format(n=problems)
            dialog.set_body(text)
            dialog.set_response_enabled("update", n > 0 and any(switch.get_active() for switch in switches))
        for switch in switches:
            switch.connect("notify::active", show)
        show()
        dialog.choose(self, None, lambda d, res: d.choose_finish(res) == "update" and self._update(*picked()))

    def _update(self, moved, added, gone):
        """Writes the list, then takes it over without reading the files again: each keeps the result it had."""
        if self.side or self.outcome is None:  # files are being restored or read: the dialog was open meanwhile
            GLib.timeout_add(100, lambda: self.get_application() and self._update(moved, added, gone))
            return
        if self.outcome != "done":  # cancelled: what is true now is not known
            return
        moved = {i: name for i, name in moved.items() if self.rows[i].moved == name}  # the others were restored
        gone = {i for i in gone if self.rows[i].status == "missing"}  # the others were found
        unlisted = set(self.unlisted)
        added = [f for f in added if f in unlisted]
        checked = None if any(self.counts[k] for k in PROBLEMS) else self.began

        def work(job):
            there = {i: name for i, name in moved.items() if core.file_stamp(os.path.join(self.base, name)) == self.rows[i].stamp}  # still, after the search
            new = [f for f in added if os.path.isfile(f)]
            job.expect(core.total_size(new))
            core.edit_hashfile(self.hashfile, self.raw, there, gone, new, checked, job.progress)
            return read_list(self.hashfile), {id(self.rows[i]) for i in there}

        def done(result):
            kept = [row for i, row in enumerate(self.rows) if i not in gone]
            before = len(self.rows)
            (self.raw, self.rows, _error), corrected = result
            for row, old in itertools.zip_longest(self.rows, kept):
                if not old:
                    row.status, row.found = "ok", row.entry.digest
                    continue
                for key in ("status", "found", "moved", "old", "stamp", "note", "size"):
                    setattr(row, key, getattr(old, key))
                if id(old) in corrected:  # it is where the list says now
                    row.status, row.moved = "ok", None
            self.counts.update(dict.fromkeys(self.counts, 0) | Counter(row.status for row in self.rows))
            self.store.splice(0, before, self.rows)
            taken = set(added)
            self.unlisted = [f for f in self.unlisted if f not in taken]
            if self.detail:
                self.detail._searched(self.detail.entry)
            self._redraw_lists()
            self.toast(_("Hash file updated"))
        self._side_job(_("Updating hash file …"), work, done)

    # -- signature
    def _check_signature(self):
        """Run gpg alone, so checking again never re-hashes the files."""
        Job(0, lambda job: core.verify_signature(self.signature_args, self.raw), None, self._signature_done)

    def _signature_done(self, sig, error):
        self.sig = sig or core.Signature("error", detail=str(error))  # error: gpg hung or crashed
        if self.sig_row:  # drop the previous result
            self.signature_group.remove(self.sig_row)
        self.sig_row = signature_row(self.sig, self._copy, self._check_signature)
        self.signature_group.add(self.sig_row)
        self._show_result()

    def _distrusted(self):
        return self.sig is not None and self.sig.status in ("bad", "revoked")  # a revoked key may mean a stolen one

    # -- the verdict
    def _show_result(self):
        """The Hero once the files are checked. It waits for gpg unless a file failed already, so it never sits
        calm before a "do not trust this hash file"; a bad signature then outranks every file result."""
        distrusted = self._distrusted()
        self.kind_rows["ok"].muted = distrusted  # matching a forged list proves nothing: grey, not green
        self.kind_rows["ok"].set_subtitle(_("Without a valid signature this says nothing about whether the files are genuine.") if distrusted else "")
        self._show_counts()
        if self.outcome is None:
            return
        if not self.side:  # gpg may answer while the moved files are looked for
            self._busy(False)
        if self.outcome == "done" and self.signature_args and self.sig is None and not self.counts["bad"]:  # the files are done, gpg is not: say what it waits for
            self.hero.ring.show([("accent", 1)], "100%")
            self.hero.set(_("Checking signature …"))
            return
        ok, missing = self.counts["ok"], self.counts["missing"]
        moved, problems = self.counts["moved"], sum(self.counts[k] for k in PROBLEMS)
        found = ok + moved + problems  # files that are there and were checked
        total = found + missing
        n = max(total, 1)
        # one rule for every result: green what matches, red what differs, yellow what is not in the folder; as in the lines below
        parts = [("success", ok / n), ("ht-moved", moved / n), ("error", problems / n), ("warning", missing / n)]
        figure, icon, emblem = f"{ok + moved}/{total}", None, False
        lines, details = [], []  # the notes on the result; the figures, last
        if distrusted:
            parts, icon, title, lines = [("error", 1)], "emblem-important-symbolic", signature_texts(self.sig)[2], []  # an exclamation mark in a disc, as big as the ring
        elif self.outcome == "cancelled":
            title = _("Cancelled")
        elif self.outcome != "done":
            title, lines = _("Error"), [str(self.outcome)]
        elif not found:  # a wrong folder, or the downloads went elsewhere
            parts, icon, title, lines = [("warning", 1)], ICONS["warning"], _("None of the files were found"), [short_path(self.base)]
        elif not problems:  # the check only when the whole ring is green
            icon = None if missing or moved else ICONS["success"]
            emblem = bool(icon) and bool(self.sig and self.sig.status != "good")  # the files are fine, but nothing vouches for the list: key missing or expired, or gpg failed (a bad signature never gets here)
            title = _n("{n} file matches", "{n} files match", ok + moved).format(n=ok + moved)
        elif problems == self.counts["bad"]:
            title = _n("{n} file differs", "{n} files differ", problems).format(n=problems)
        elif not self.counts["bad"]:
            title = _n("{n} file could not be checked", "{n} files could not be checked", problems).format(n=problems)
        else:
            title = _n("{n} file with problems", "{n} files with problems", problems).format(n=problems)
        if moved and self.outcome == "done" and not distrusted:
            text = _n("{n} moved", "{n} moved", moved) if problems else _n("{n} of them is now in a different location", "{n} of them are now in a different location", moved)
            lines.append(text.format(n=moved))
        if found and self.outcome == "done" and not distrusted:
            details = [" · ".join((core.human_size(sum(r.size or 0 for r in self.rows)), core.fmt_duration(self.spent)))]  # the counts are in the lines below
        self.hero.ring.show(parts, figure, icon, plain=distrusted, emblem=emblem)
        self.hero.set(title, "\n".join(lines + details))
        self.grow()
        if self.outcome != "cancelled" and not self.told:
            self.told = True
            self.announce(title, os.path.basename(self.hashfile), self.spent)
