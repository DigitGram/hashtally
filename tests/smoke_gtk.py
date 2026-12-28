# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 DigitGram
"""GTK smoke test: the verify window must hand gpg and the list the same bytes it read once, whatever the file becomes after;
the windows group, order and word their results as designed.
Run on a desktop, without opening windows on it and without touching its portals or session bus:
  R=$(mktemp -d); chmod 700 $R
  xvfb-run -a env -u WAYLAND_DISPLAY -u DBUS_SESSION_BUS_ADDRESS GDK_BACKEND=x11 XDG_RUNTIME_DIR=$R GDK_DEBUG=no-portals \\
      GTK_USE_PORTAL=0 /usr/bin/python3 tests/smoke_gtk.py
(needs python3-gi, python3-gi-cairo, gir1.2-adw-1; CI runs the same file in a clean runner with `xvfb-run -a dbus-run-session`)"""
import hashlib
import http.client
import os
import sys
import tempfile
import threading
import traceback
import time
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
scratch = tempfile.TemporaryDirectory()  # the settings are read at import: the test must never touch the real ones
os.environ.update(GSETTINGS_BACKEND="memory", GTK_A11Y="none", XDG_CONFIG_HOME=scratch.name)
import core  # noqa: E402
import i18n  # noqa: E402
import ui_common  # noqa: E402
import ui_compare  # noqa: E402
import ui_create  # noqa: E402
import ui_gtk  # noqa: E402
import ui_settings  # noqa: E402
import ui_start  # noqa: E402
import ui_moved  # noqa: E402
import ui_verify  # noqa: E402
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

A = hashlib.sha256(b"alpha").hexdigest()
SIGNED = f"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{A}  a.txt\n-----BEGIN PGP SIGNATURE-----\n\nAAAA\n-----END PGP SIGNATURE-----\n".encode()
EVIL = f"{A}  evil.exe\n".encode()


def asked(app, first, later):
    """(what gpg is given, the names in the table) when the file reads as `first` and is `later` on disk right after."""
    calls, windows = [], []
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "SUMS")
        path.write_bytes(first)

        def read(p):
            data = Path(p).read_bytes()
            Path(p).write_bytes(later)  # the swap an attacker with write access to the folder makes
            return data

        def verify(args, data=None):
            calls.append(data)
            return core.Signature("good", "AB12", "Real Publisher", "A" * 40)

        with mock.patch.object(core, "read_hashfile", read), mock.patch.object(core, "verify_signature", verify):
            window = ui_verify.VerifyWindow(app, str(path))
            windows.append(window)
            end = time.monotonic() + 1.5
            while time.monotonic() < end:  # the signature job runs in a thread and reports through the main loop
                GLib.MainContext.default().iteration(False)
            if window.signature_args:  # "Check again" must ask about the same bytes, not the file as it is now
                window._check_signature()
                end = time.monotonic() + 1.5
                while time.monotonic() < end:
                    GLib.MainContext.default().iteration(False)
        names = [row.name for row in window.rows]
        window.destroy()
    return calls, names


def spin(seconds=0.6):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        GLib.MainContext.default().iteration(False)


def wait(until, seconds=5):
    """Run the main loop until `until()` is true (the jobs report through it), at most `seconds`."""
    end = time.monotonic() + seconds
    while not until() and time.monotonic() < end:
        GLib.MainContext.default().iteration(False)
    return until()


def order(window):
    """The groups of a verify page, top to bottom, by the name the window keeps them under."""
    names = {window.hero: "hero", window.current_group: "slot", window.files_group: "files", window.signature_group: "signature", window.buttons: "retry"}
    child, seen = window.page.get_first_child(), []
    while child:
        if child.get_visible():
            seen.append(names[child])
        child = child.get_next_sibling()
    return seen


def verify(app, sums, files=(), sig=None, until=lambda w: w.outcome, seconds=5):
    """A verify window over a folder with `files` (name -> bytes) and the hash file text `sums`, once `until` holds;
    `sig` is gpg's answer, or a function that gives it."""
    tmp = tempfile.TemporaryDirectory()
    for name, data in dict(files).items():
        Path(tmp.name, name).parent.mkdir(exist_ok=True)
        Path(tmp.name, name).write_bytes(data)
    Path(tmp.name, "SUMS").write_bytes(sums)
    with mock.patch.object(core, "verify_signature", sig if callable(sig) else lambda args, data=None: sig):
        window = ui_verify.VerifyWindow(app, str(Path(tmp.name, "SUMS")))
        window.present()
        wait(lambda: until(window), seconds)
    window.tmp = tmp  # the folder lives as long as the window
    return window


def counts_open_their_files(app):
    """Three lines count the files; a line with files opens them in a table of their own, filtered by its kind."""
    window = verify(app, f"{A}  gone.txt\n{A}  a.txt\n{'0' * 64}  b.txt\n".encode(), {"a.txt": b"alpha", "b.txt": b"alpha"})
    seen = [order(window), window.hero.title.get_label(), window.hero.detail.get_label().split(" · ")[0],
            [(row.count.get_label(), row.get_sensitive()) for row in window.kind_rows.values() if row.get_visible()]]
    window._open("bad")
    spin(0.2)
    seen += [window.detail.shown.get_n_items(), window.detail.tab_labels["bad"].get_label()]
    window._open("missing")
    window.detail.show_kind(ui_verify.ALL)
    seen.append(window.detail.shown.get_n_items())
    window.destroy()
    return seen == [["hero", "slot", "files", "retry"], "1 file differs", "10 B",
                    [("1", True)] * 3, 1, "Mismatch 1", 3] or seen


def search_filters_the_files(app):
    """The search looks in the whole name, folder included, whatever the case; the tabs count its hits, and a click in the overview starts afresh."""
    window = verify(app, f"{A}  2025/Beach.txt\n{'0' * 64}  2025/party.txt\n{A}  beach-gone.txt\n".encode(), {"2025/Beach.txt": b"alpha", "2025/party.txt": b"alpha"})
    window._open("all")
    detail = window.detail

    def look_for(text):
        detail._find()
        detail.entry.set_text(text)
        wait(lambda: detail.query == text.strip().lower())  # the entry waits for a pause in the typing
        return detail.shown.get_n_items(), [detail.tab_labels[kind].get_label().split()[-1] for kind in ("all", "ok", "missing", "bad")], detail.nothing.get_visible()

    seen = [look_for("BEACH"), look_for("2025/ "), look_for("nowhere")]
    detail.search.set_search_mode(False)
    seen.append((detail.query, detail.shown.get_n_items(), detail.nothing.get_visible()))
    look_for("beach")
    window._open("bad")
    seen.append((detail.query, detail.search.get_search_mode(), detail.shown.get_n_items()))
    look_for("beach")
    detail._escape()
    seen.append((detail.query, window.detail is detail))  # Escape leaves the search first, then the window
    detail._escape()
    seen.append(window.detail)
    window.destroy()
    return seen == [(2, ["2", "1", "1", "0"], False), (2, ["2", "1", "0", "1"], False), (0, ["0"] * 4, True), ("", 3, False), ("", False, 1), ("", True), None] or seen


def detail_window_opens_again_after_closing(app):
    """Closed, the table opens as a new window that can be closed again; closing the verify window takes it along."""
    window = verify(app, f"{A}  a.txt\n{'0' * 64}  b.txt\n".encode(), {"a.txt": b"alpha", "b.txt": b"alpha"})
    window._open("all")
    first = window.detail
    first.close()
    spin(0.2)
    window._open("all")
    second = window.detail
    spin(0.2)
    seen = [second is not first, second.is_visible()]
    second.close()
    spin(0.2)
    window._open("bad")
    third = window.detail
    window.close()
    spin(0.2)
    seen += [window.detail is None, third.get_realized()]
    window.destroy()
    return seen == [True, True, True, False] or seen


def failed_files_are_checked_again(app):
    """"Retry failed" checks what failed again, a file fetched anew or put in the folder, and nothing else."""
    window = verify(app, f"{A}  a.txt\n{A}  b.txt\n{A}  gone.txt  \n".encode(), {"a.txt": b"alpha", "b.txt": b"beta"})
    before = (window.retry_btn.get_sensitive(), window.counts["ok"], window.counts["bad"], window.counts["missing"])
    Path(window.tmp.name, "b.txt").write_bytes(b"alpha")  # fetched again
    Path(window.tmp.name, "gone.txt").write_bytes(b"alpha")  # put in the folder; the blanks after its name are the list's own
    window.retry_btn.emit("clicked")
    wait(lambda: window.outcome)
    seen = (before, window.counts["ok"], window.counts["bad"], window.counts["missing"], window.hero.title.get_label(), window.retry_btn.get_sensitive())
    window.destroy()
    return seen == ((True, 1, 1, 1), 3, 0, 0, "3 files match", False) or seen


def user_ids_split_and_keys_need_a_full_fingerprint(app):
    """A user ID falls into name, comment and e-mail; a key is fetched by a full fingerprint only."""
    seen = (core.split_user_id("Jane Doe (work) <jane@example.org>"), core.split_user_id("Plain Name"), core.split_user_id("A (b) (c) <d>"),
            bool(core.import_key("D94AA3F0EFE21092")), bool(core.import_key("")))
    return seen == (("Jane Doe", "work", "jane@example.org"), ("Plain Name", "", ""), ("A (b)", "c", "d"), True, True) or seen


def fingerprint_is_copied_without_spaces(app):
    """The fingerprint is shown in blocks to compare; selected and copied, it has no spaces."""
    fp, got = "843938DF228D22F7B3742BC0D94AA3F0EFE21092", []
    parent = Adw.ApplicationWindow(application=app)
    window = ui_common.SignatureWindow(parent, core.Signature("nokey", "D94AA3F0EFE21092", "", fp), got.append, print)
    window.present()
    spin(0.3)
    label = ui_common._find_label(window, core.format_fingerprint(fp))
    label.select_region(0, -1)
    label.activate_action("clipboard.copy", None)
    spin(0.2)
    window.destroy()
    parent.destroy()
    return got == [fp] or got


def import_asks_twice_and_only_then_fetches(app):
    """Fetching a key takes two yeses, and the second asks whether the fingerprint was compared: "Not yet" fetches nothing."""
    fp, fetched, refreshed = "843938DF228D22F7B3742BC0D94AA3F0EFE21092", [], []
    parent = ui_common.BaseWindow(app, "t")
    window = ui_common.SignatureWindow(parent, core.Signature("nokey", "D94AA3F0EFE21092", "", fp), print, lambda: refreshed.append(True))
    window.present()
    spin(0.3)

    def answer(*words):
        for word in words:
            window.get_visible_dialog().emit("response", word)
            spin(0.3)
    with mock.patch.object(core, "import_key", lambda f: fetched.append(f) or ""):
        window.import_btn.emit("clicked")
        spin(0.3)
        answer("no")  # cancel at the first question
        window.import_btn.emit("clicked")
        spin(0.3)
        answer("yes", "no")  # "Not yet" at the second
        seen = [list(fetched)]
        window.import_btn.emit("clicked")
        spin(0.3)
        answer("yes", "yes")
        wait(lambda: fetched)
    seen += [fetched, refreshed]
    parent.destroy()
    return seen == [[], [fp], [True]] or seen


def empty_lines_stay_grey(app):
    """A line that holds no file is grey and opens nothing."""
    window = verify(app, f"{A}  a.txt\n".encode(), {"a.txt": b"alpha"})
    seen = [(row.count.get_label(), row.get_sensitive(), row.get_activatable()) for row in window.kind_rows.values() if row.get_visible()]
    discs = ["success" in window.kind_rows["ok"].badge.get_css_classes(), "warning" in window.kind_rows["missing"].badge.get_css_classes(),
             "error" in window.kind_rows["bad"].badge.get_css_classes()]
    window.destroy()
    return (seen == [("1", True, True), ("–", False, False), ("–", False, False)] and discs == [True, False, False]) or (seen, discs)  # verified, missing, mismatch; a disc has its colour only with files


def copy_leaves_blocks_out(app):
    """A hash copied by hand from its blocks has no spaces or line breaks, and the window knows it copied it."""
    window = ui_common.BaseWindow(app, "t")
    label = ui_common.hash_label("ab" * 32)
    window.show_page("hash", label)
    window.present()
    label.select_region(4, 30)
    label.activate_action("clipboard.copy", None)
    got = {}
    label.get_clipboard().read_text_async(None, lambda c, r: got.setdefault("text", c.read_text_finish(r)))
    wait(lambda: got)
    window.destroy()
    return got.get("text") == window.copied == ("ab" * 32)[4:27] or (got, window.copied)


def own_hash_copied_by_hand_is_no_match(app):
    """The compare window never takes a hash it showed itself back as "expected", copied by button or by hand."""
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "big.iso").write_bytes(b"alpha")
        window = ui_compare.CompareWindow(app, [str(Path(tmp, "big.iso"))])
        window.present()
        wait(lambda: window.entry)
        label = window.hash_rows["sha256"][0].get_child().get_first_child().get_next_sibling()
        label.select_region(0, -1)
        label.activate_action("clipboard.copy", None)
        spin()
        window._autofill()  # what coming back to the window does
        spin()
        seen = (window.entry.get_text(), window.hero.title.get_label())
        window.destroy()
    return seen == ("", "big.iso") or seen


def names_that_are_no_utf8_open(app):
    """A hash file or a selected file whose name is no UTF-8 still gets its window."""
    with tempfile.TemporaryDirectory() as tmp:
        name = os.fsdecode(b"\xff")
        Path(tmp, name + ".sha256").write_text(f"{A}  a.txt\n")
        Path(tmp, name).write_bytes(b"alpha")
        windows = [ui_verify.VerifyWindow(app, str(Path(tmp, name + ".sha256"))), ui_create.CreateWindow(app, [str(Path(tmp, name))])]
        seen = [windows[0].get_title(), windows[1].name.get_text()]
        for w in windows:
            w.destroy()
    return all("\ufffd" in title for title in seen) or seen


def thousands_never_freeze(app):
    """Entries that need no reading are checked by the thousand at once; the window must keep drawing meanwhile."""
    sums = "".join(f"{'a' * 33}  {i}.txt\n" for i in range(3000)).encode()  # an unknown digest length: each one is a problem row
    longest, last = 0.0, time.monotonic()

    def done(window):
        nonlocal longest, last
        longest, last = max(longest, time.monotonic() - last), time.monotonic()
        return window.outcome
    window = verify(app, sums, until=done, seconds=60)
    seen = (window.outcome, window.counts["unknown"], round(longest, 2))
    window.destroy()
    return (seen[:2] == ("done", 3000) and longest < 0.5) or seen


def gpg_is_awaited_aloud(app):
    """Files done before gpg: the Hero says it waits for the signature, then shows the verdict. A cancelled check is
    not done: it says so at once, never "100 %" and "Checking signature …"."""
    answer = threading.Event()

    def slow_gpg(args, data=None):
        answer.wait(5)
        return core.Signature("good", "AB12", "Real Publisher <a@b.c>", "A" * 40)
    window = verify(app, SIGNED, {"a.txt": b"alpha"}, slow_gpg, lambda w: w.outcome)
    waiting = window.hero.title.get_label()
    window.outcome = "cancelled"  # as if Cancel came before the last file: gpg is still running
    window._show_result()
    cancelled = window.hero.title.get_label()
    window.outcome = "done"
    answer.set()
    wait(lambda: window.sig)
    seen = (waiting, cancelled, window.hero.title.get_label())
    window.destroy()
    return seen == ("Checking signature …", "Cancelled", "1 file matches") or seen


def paths_read_as_in_files(app):
    """~ for the home folder; a network share as its smb:// address, even when GVfs does not map it back itself."""
    seen = (ui_common.short_path(os.path.expanduser("~/Downloads")),
            ui_common.short_path("/run/user/1000/gvfs/smb-share:server=nas,share=media/iso"))
    return seen == ("~/Downloads", "smb://nas/media/iso") or seen


def none_found_is_the_problem(app):
    """Only when no file of the list is in the folder is that the verdict."""
    window = verify(app, f"{A}  gone.txt\n".encode())
    seen = (window.hero.title.get_label(), window.kind_rows["missing"].count.get_label(), window.kind_rows["ok"].get_sensitive())
    window.destroy()
    return seen == ("None of the files were found", "1", False) or seen


def signature_comes_first(app):
    """The signature stands right below the verdict, above the lines."""
    good = core.Signature("good", "AB12", "Real Publisher <a@b.c>", "A" * 40)
    window = verify(app, SIGNED, {"a.txt": b"alpha"}, good, lambda w: w.outcome and w.sig)
    seen = order(window)
    window.destroy()
    return seen == ["hero", "signature", "slot", "files", "retry"] or seen


def bad_signature_takes_over(app):
    """A bad signature takes over the verdict and turns the files' check from green to grey."""
    window = verify(app, SIGNED, {"a.txt": b"alpha"}, core.Signature("bad", "AB12"), lambda w: w.outcome and w.sig)
    seen = (window.hero.title.get_label(), "success" in window.kind_rows["ok"].badge.get_css_classes(), window.kind_rows["ok"].get_title())
    window.destroy()
    return seen == ("Invalid signature: do not trust this hash file", False, "Matches") or seen


def size_is_fixed(app):
    """The window is as big for a clean result as for many problems: nothing grows, so it keeps its place on screen."""
    clean = verify(app, f"{A}  a.txt\n".encode(), {"a.txt": b"alpha"})
    wrong = verify(app, "".join(f"{'0' * 64}  {i}.txt\n" for i in range(6)).encode(), {f"{i}.txt": b"x" for i in range(6)})
    spin()
    seen = (clean.get_default_size(), wrong.get_default_size(), clean.get_height(), wrong.get_height())
    clean.destroy()
    wrong.destroy()
    return seen[0] == seen[1] and seen[2] == seen[3] and 300 < seen[2] <= 900 or seen


def missing_files_show_in_the_ring(app):
    """The check stands only for a whole green ring; entries not in the folder are a yellow part of it, no emblem."""
    clean = verify(app, f"{A}  a.txt\n".encode(), {"a.txt": b"alpha"})
    noted = verify(app, f"{A}  a.txt\n{A}  gone.txt\n".encode(), {"a.txt": b"alpha"})
    seen = [(w.hero.ring.icon.get_visible(), w.hero.ring.arcs["success"].length > 0, w.hero.ring.arcs["warning"].length > 0) for w in (clean, noted)]
    seen.append(noted.hero.ring.label.get_label())
    clean.destroy()
    noted.destroy()
    return seen == [(True, True, False), (False, True, True), "1/2"] or seen


def unchecked_signature_marks_the_green_ring(app):
    """All files fine but the signature does not vouch for the list (key expired or missing, gpg failed): the check keeps a
    small warning triangle; with a good signature it stands alone."""
    expired = core.Signature("expired", "AB12", "Old <o@x.org>", "A" * 40)
    good = core.Signature("good", "AB12", "Real <r@x.org>", "A" * 40)
    seen = []
    for sig in (expired, core.Signature("nokey", "AB12", "", "A" * 40), core.Signature("error", detail="gpg is not installed"), good):
        window = verify(app, SIGNED, {"a.txt": b"alpha"}, sig, lambda w: w.outcome and w.sig)
        seen.append(window.hero.ring.emblem.get_visible())
        window.destroy()
    return seen == [True, True, True, False] or seen


def ring_parts_fit(app):
    """Parts follow each other clockwise all round, a gap between any two; a tiny share keeps a place of its own,
    even between two big ones. A screen reader sees the ring as a progress bar."""
    ring = ui_common.Ring()
    for parts in ([("success", 0.998), ("error", 0.002)], [("success", 0.499), ("error", 0.001), ("warning", 0.5)]):
        ring.show(parts)
        arcs = [ring.arcs[kind] for kind, _share in parts]
        gaps = [(b.start - a.start - a.length) % 1 for a, b in zip(arcs, arcs[1:] + arcs[:1])]
        if min(gaps) < ring.gap * 0.99 or ring.arcs["accent"].length:
            return parts, gaps
    return ring.get_accessible_role() == Gtk.AccessibleRole.PROGRESS_BAR or ring.get_accessible_role()


def compare_shows_the_verdict(app):
    """The pasted hash decides the Hero: the file before, the verdict after."""
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "big.iso").write_bytes(b"alpha")
        with mock.patch.object(core, "load_config", lambda: {**core.DEFAULTS, "clipboard": False}):
            window = ui_compare.CompareWindow(app, [str(Path(tmp, "big.iso"))])
            wait(lambda: window.entry)
            before = window.hero.title.get_label()
            window.entry.set_text(A)
            after = window.hero.title.get_label()
            window.entry.set_text(hashlib.blake2b(b"alpha").hexdigest())  # as long as a SHA-512: must not read as one that differs
            b2sum = window.hero.title.get_label()
        window.destroy()
    return (before, after, b2sum) == ("big.iso", "SHA-256 matches", "BLAKE2b matches") or (before, after, b2sum)


def autofill_says_where_it_came_from(app):
    """A value from a hash file shows a note under the field with the file's name, until the value is changed."""
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "big.iso").write_bytes(b"alpha")
        Path(tmp, "SHA256SUMS").write_text(f"{A}  big.iso\n")
        with mock.patch.object(core, "load_config", lambda: {**core.DEFAULTS, "clipboard": False}):
            window = ui_compare.CompareWindow(app, [str(Path(tmp, "big.iso"))])
            wait(lambda: window.entry)
            window.is_active = lambda: True
            window._autofill()
            shown, text = True, window.note.get_text()
            window.entry.set_text("abc")
            gone = window.note.get_text().strip() == ""
        window.destroy()
    return (shown, "SHA256SUMS" in text, gone) == (True, True, True) or (shown, text, gone)


def overwrite_is_confirmed(app):
    """A hash file that exists is not replaced before the dialog was answered."""
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "a.txt").write_text("x")
        window = ui_create.CreateWindow(app, [str(Path(tmp, "a.txt"))])
        window.present()
        spin()
        out = Path(window.base, window.name.get_text())
        out.write_text("precious")
        window._start()
        spin()
        dialog = window.get_visible_dialog()
        kept = out.read_text() == "precious" and window.job is None and dialog.get_width() <= window.get_width()  # the question fits the window
        window.destroy()
        return kept


def a_date_on_the_clipboard_is_no_hash(app):
    """It must not push out the value of the hash file next to the download."""
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "big.iso").write_bytes(b"alpha")
        Path(tmp, "SHA256SUMS").write_text(f"{A}  big.iso\n")
        clipboard = mock.Mock()
        clipboard.read_text_finish = lambda result: "Meeting on 20261224 at 9"
        clipboard.read_text_async = lambda cancel, done, force: done(clipboard, None, force)
        window = ui_compare.CompareWindow(app, [str(Path(tmp, "big.iso"))])
        wait(lambda: window.entry)
        window.is_active, window.get_clipboard = lambda: True, lambda: clipboard
        window._autofill()
        title = window.hero.title.get_label()
        window.destroy()
    return title == "SHA-256 matches" or title


def a_slow_folder_never_freezes_the_create_window(app):
    """Looking for the files and comparing them with an existing list run beside the window; an answer that comes too late is dropped."""
    with tempfile.TemporaryDirectory() as tmp:
        a, sums = Path(tmp, "a.txt"), Path(tmp, "SHA256SUMS")
        a.write_bytes(b"alpha")
        sums.write_text(f"{A}  a.txt\n")
        collect, plan = core.collect_files, core.plan_update

        def slowly(real):
            return lambda *args: (time.sleep(0.8), real(*args))[1]
        with mock.patch.object(core, "collect_files", slowly(collect)), mock.patch.object(core, "plan_update", slowly(plan)):
            start = time.monotonic()
            window = ui_create.CreateWindow(app, [str(a), str(a)])  # two items: the name is SHA256SUMS
            opened = time.monotonic() - start < 0.6 and window.stack.get_visible_child_name() == "looking"
            wait(lambda: window.stack.get_visible_child_name() == "options")
            busy = window.start_btn.get_sensitive()  # not before it is known what the list allows
            wait(window.start_btn.get_sensitive)
            offered = window.plan is not None and window.start_btn.get_label() == "Update"
            window.name.set_text("SHA256SUM")
            window.name.set_text("SHA256SUMS")
            window.name.set_text("other")
            spin(1.2)
            stale = window.plan
            gone = ui_create.CreateWindow(app, [str(a)])
            window.name.set_text("SHA256SUMS")
            for closed in (gone, window):
                closed.present()  # GTK does not close a window that was never shown
                closed.close()
            spin(1.2)  # the answers come for windows that are no more
            late = gone.stack.get_visible_child_name(), window.plan
    return (opened, busy, offered, stale, late) == (True, False, True, None, ("looking", None)) or (opened, busy, offered, stale, late)


def many_checks_take_turns(app):
    """A window per hash file, but only two read at a time; one that waits says so and can be cancelled."""
    running, most, lock = [], [], threading.Lock()

    def check(base, entry, progress=None):
        with lock:
            running.append(1)
            most.append(len(running))
        time.sleep(0.4)
        with lock:
            running.pop()
        return "ok", entry.digest
    with tempfile.TemporaryDirectory() as tmp, mock.patch.object(core, "check", check):
        paths = [str(Path(tmp, f"{n}.sha256")) for n in range(5)]
        for path in paths:
            Path(path).write_text(f"{A}  a.txt\n")
        windows = ui_gtk.verify_windows(app, paths)
        waiting = wait(lambda: sum(w.hero.title.get_label() == "Waiting for other checks …" for w in windows) == 3, 2)
        next(w for w in windows if w.waiting).cancel()
        done = wait(lambda: all(w.outcome for w in windows))
        outcomes = sorted(w.outcome for w in windows)
        for window in windows:
            window.destroy()
    return (waiting, done, max(most), outcomes) == (True, True, 2, ["cancelled"] + ["done"] * 4) or (waiting, done, max(most), outcomes)


def cancel_does_not_wait_for_missing_files(app):
    """A list of files that are all missing reads nothing, but Cancel ends it, so that another window gets its turn."""
    checked = []

    def check(base, entry, progress=None):
        checked.append(entry)
        time.sleep(0.02)
        return "missing", None
    with mock.patch.object(core, "check", check):
        window = verify(app, "".join(f"{A}  {n}.txt\n" for n in range(200)).encode(), until=lambda w: checked)
        window.cancel()
        wait(lambda: window.outcome)
    window.destroy()
    return (window.outcome, len(checked) < 100) == ("cancelled", True) or (window.outcome, len(checked))


def a_list_and_its_signature_share_one_window(app):
    with tempfile.TemporaryDirectory() as tmp:
        sums = Path(tmp, "SHA256SUMS")
        sums.write_text(f"{A}  a.txt\n")
        Path(tmp, "SHA256SUMS.gpg").write_text("x")
        with mock.patch.object(core, "verify_signature", lambda args, data=None: core.Signature("nokey")):
            windows = ui_gtk.verify_windows(app, [str(sums), str(sums) + ".gpg"])
            wait(lambda: windows[0].outcome)
        for window in windows:
            window.destroy()
    return len(windows) == 1 or len(windows)


def a_big_list_never_freezes_the_desktop(app):
    """Reading it runs beside the windows: one says so, and makes way for the real ones; closed before, nothing opens any more."""
    real = core.parse
    with tempfile.TemporaryDirectory() as tmp, mock.patch.object(core, "parse", lambda *args: (time.sleep(0.6), real(*args))[1]):
        sums = Path(tmp, "SHA256SUMS")
        sums.write_text(f"{A}  a.txt\n")
        start, others = time.monotonic(), set(app.get_windows())
        waiting, = ui_gtk.open_task(app, "verify", [str(sums)])
        opened = time.monotonic() - start < 0.5 and waiting.stack.get_visible_child_name() == "looking"

        def new():
            return [type(w).__name__ for w in app.get_windows() if w not in others]
        shown = wait(lambda: new() == ["VerifyWindow"])
        for window in set(app.get_windows()) - others:
            window.destroy()
        ui_gtk.open_task(app, "verify", [str(sums)])[0].close()
        start_window, opened_late = ui_start.StartWindow(app, lambda *args: opened_late.append(args)), []
        start_window.present()
        start = time.monotonic()
        start_window._dropped([Gio.File.new_for_path(str(sums))])
        dropped = time.monotonic() - start < 0.5 and start_window.hero.title.get_label() == "Reading hash file …"
        start_window.close()
        spin(1)
        failed = len(set(app.get_windows()) - others)
        with mock.patch.object(ui_gtk, "_look", side_effect=lambda path: (time.sleep(0.4), {}[path])):  # an error nobody expects
            ui_gtk.open_task(app, "verify", [str(sums)])
            failed = (failed, wait(lambda: new() == ["VerifyWindow"]))
        for window in set(app.get_windows()) - others:
            window.destroy()
    return (opened, shown, dropped, failed, opened_late) == (True, True, True, (0, True), []) or (opened, shown, dropped, failed, opened_late)


def the_update_notice_finds_the_window_that_is_open(app):
    """The start window makes way for another one while the answer is on its way; without any window the next start looks again."""
    saved, news, go = [], [], threading.Event()
    with mock.patch.object(core, "update_due", lambda: True), mock.patch.object(core, "newer_release", lambda: go.wait(3) and ("9.9", "page")), \
            mock.patch.object(core, "set_option", lambda *args: saved.append(args[0])), mock.patch.object(ui_common, "update_toast", lambda *args: news.append(args)):
        second = ui_start.StartWindow(app, print)
        first = ui_start.StartWindow(app, print)
        ui_common.weekly_update_check(app)
        first.present()
        first.close()
        go.set()
        wait(lambda: news)
        ok = news == [(second, "9.9", "page")] and saved == ["update_last"]
        others = [w for w in app.get_windows() if isinstance(w, ui_common.BaseWindow)]
        with mock.patch.object(ui_common.BaseWindow, "passing", True):  # only one that is about to go
            ui_common.weekly_update_check(app)
            spin(0.3)
        with mock.patch.object(ui_common, "BaseWindow", type("Other", (), {})):  # no window of ours left
            ui_common.weekly_update_check(app)
            spin(0.3)
        for window in others:
            window.destroy()
    core.update_found = None
    return ok and len(saved) == 1 or (news, saved)


def a_failed_update_check_gives_the_button_back(app):
    window = ui_settings.SettingsWindow(app)
    with mock.patch.object(core, "newer_release", side_effect=http.client.BadStatusLine("odd")):
        window.check_update(window.update_button)
        back = wait(window.update_button.get_sensitive, 2)
    window.destroy()
    return back or "the button stays grey"


def unwritable_folder_stops_before_hashing(app):
    """A folder that cannot be written says so at the click on Create, and the options stay to choose another one."""
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "a.txt").write_text("x")
        window = ui_create.CreateWindow(app, [str(Path(tmp, "a.txt"))])
        with mock.patch.object(tempfile, "TemporaryFile", side_effect=PermissionError(13, "Permission denied")):  # root may write anywhere, so fake it
            window._start()
        stopped = window.job is None and window.stack.get_visible_child_name() == "options"
        window._start()  # the real folder can be written
        created = wait(lambda: window.stack.get_visible_child_name() == "done") and Path(window.out).is_file()
        window.destroy()
    return (stopped, created) == (True, True) or (stopped, created)


def a_name_an_sfv_cannot_hold_keeps_the_options(app):
    """The refusal comes at the click on Create, and the options stay to choose another algorithm."""
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "#1.txt").write_text("x")
        window = ui_create.CreateWindow(app, [str(Path(tmp, "#1.txt"))])
        with mock.patch.object(window, "_algo", return_value="crc32"):
            window._start()
        stopped = window.job is None and window.stack.get_visible_child_name() == "options"
        window._start()
        created = wait(lambda: window.stack.get_visible_child_name() == "done") and Path(window.out).is_file()
        window.destroy()
    return (stopped, created) == (True, True) or (stopped, created)


def start_window_offers_what_fits(app):
    """Files dropped on the start window: a task that is the only one opens at once, otherwise the window shows those that fit."""
    opened, seen = [], []
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "other").mkdir()
        for name, text in (("a.txt", "alpha"), ("b.txt", "beta"), ("resums.txt", "no hashes"), ("SHA256SUMS", f"{A}  a.txt\n"), ("SHA256SUMS.gpg", "x"), ("a.txt.sig", "x"), ("other/a.txt", "bad")):
            Path(tmp, name).write_text(text)

        def drop(*names):
            window = ui_start.StartWindow(app, lambda *args: opened.append(args))
            window.present()
            window._dropped([Gio.File.new_for_path(os.path.join(tmp, name)) for name in names])
            spin(0.1)
            rows = [task for task, row in window.rows.items() if row.get_parent()]
            seen.append((rows, window.back.get_visible(), window in app.get_windows()))
            return window

        one = drop("a.txt")
        one.rows["create"].emit("activated")
        drop("a.txt", "b.txt").back.emit("clicked")  # and back to all tasks
        window = app.get_windows()[0]
        all_again = len([row for row in window.rows.values() if row.get_parent()]) == 4 and not window.back.get_visible()
        window.destroy()
        drop("resums.txt").destroy()  # only its name looks like a hash file
        drop("a.txt", "SHA256SUMS").rows["verify"].emit("activated")  # a download and its hash file
        about = {names: ui_start.fitting([os.path.join(tmp, name) for name in names])[0][0]
                 for names in (("a.txt", "a.txt.sig"), ("a.txt", "SHA256SUMS.gpg"), ("other/a.txt", "SHA256SUMS"), ("b.txt", "SHA256SUMS"), ("a.txt", "b.txt", "SHA256SUMS"), ("b.txt", "a.txt.sig"))}
        for names in (["SHA256SUMS"], ["a.txt.sig"], ["."], ["a.txt", "b.txt", "resums.txt"]):
            drop(*names)
        with mock.patch.object(core, "is_hashfile", side_effect=PermissionError(13, "Permission denied")):  # root may read anything, so fake it
            window = ui_start.StartWindow(app, lambda *args: opened.append(args))
            with mock.patch.object(window, "toast") as toast:
                window._dropped([Gio.File.new_for_path(os.path.join(tmp, "SHA256SUMS"))])
            said = toast.call_args_list == [mock.call("Cannot read file")]
            window.destroy()
    tasks = [(mode, *map(os.path.basename, paths)) for mode, paths in opened]
    fits = [(["create", "compare", "compare-files"], True, True), (["create", "compare-files"], True, True), (["create", "compare", "compare-files"], True, True),
            (["verify", "create"], True, True)]
    ok = seen[:4] == fits and not any(alive for _rows, _back, alive in seen[4:]) and all_again and said and list(about.values()) == ["verify", "verify", "compare-files", "compare-files", "create", "compare-files"]
    return ok and tasks == [("create", "a.txt"), ("verify", "SHA256SUMS"), ("verify", "SHA256SUMS"), ("verify", "a.txt.sig"), ("create", os.path.basename(tmp)),
                            ("create", "a.txt", "b.txt", "resums.txt")] or (seen, all_again, tasks, said, about)


def start_window_asks_for_two_files_to_compare(app):
    """Files from two folders: the first dialog returns one, a second one asks for the other. Cancel keeps the window."""
    opened, answers = [], []

    class Dialog:
        def __init__(self, title):
            answers.append(title)

        def set_initial_folder(self, folder):
            answers.append(folder.get_path())

        def open(self, parent, cancellable, done):
            done(self, "/y/b" if answers.count("/x") == 2 else None)

        def open_multiple(self, parent, cancellable, done):
            done(self, "/x/a")

        def open_finish(self, result):
            if result is None:
                raise GLib.Error("dismissed")
            return Gio.File.new_for_path(result)

        def open_multiple_finish(self, result):
            return [Gio.File.new_for_path(result)]

    window = ui_start.StartWindow(app, lambda *args: opened.append(args))
    window.present()
    with mock.patch.object(ui_start.Gtk, "FileDialog", Dialog):
        window.rows["compare-files"].emit("activated")
        stayed = not opened and window in app.get_windows()
        window.rows["compare-files"].emit("activated")
    spin(0.1)
    closed = window not in app.get_windows()
    return (stayed, closed, opened) == (True, True, [("compare-files", ["/x/a", "/y/b"])]) or (stayed, closed, opened, answers)


def every_mode_opens_its_window(app):
    with tempfile.TemporaryDirectory() as tmp:
        a, b = Path(tmp, "a.txt"), Path(tmp, "b.txt")
        a.write_text("a")
        b.write_text("b")
        got = []
        for mode, paths in (("start", []), ("settings", []), ("verify", []), ("create", [a]), ("compare", [a]), ("compare", [a, b]), ("compare-files", [a, b]), ("compare-files", [a, b, a])):
            windows = ui_gtk.open_task(app, mode, [str(p) for p in paths])
            got.append(type(windows[0]).__name__)
            spin(0.1)
            windows[0].destroy()
    return got == ["StartWindow", "SettingsWindow", "BaseWindow", "CreateWindow", "CompareWindow", "CompareFilesWindow", "CompareFilesWindow", "BaseWindow"] or got


def a_window_without_checksums_closes(app):
    """The page for a file that is no hash file closes like any other window."""
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "notes.txt").write_text("just text\n")
        window = ui_verify.VerifyWindow(app, str(Path(tmp, "notes.txt")))
        closed = window._on_close() is False
        window.destroy()
    return closed


def files_without_checksums_share_one_window(app):
    """Many files that are no hash files give one window that names them; every real hash file keeps its own."""
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "a.txt").write_bytes(b"alpha")
        Path(tmp, "SUMS").write_text(f"{A}  a.txt\n")
        photos = [str(Path(tmp, f"photo{i}.jpg")) for i in range(12)]
        for photo in photos:
            Path(photo).write_text("no hash here\n")
        windows = ui_gtk.verify_windows(app, [*photos, str(Path(tmp, "SUMS"))])
        alone = ui_gtk.verify_windows(app, [photos[0]])  # a single one is shown as before
        wait(lambda: windows[0].outcome)
        seen = (len(windows), isinstance(windows[0], ui_verify.VerifyWindow), len(alone), isinstance(alone[0], ui_verify.VerifyWindow))
        for window in (*windows, *alone):
            window.destroy()
    return seen == (2, True, 1, True) or seen


def create_window_fits_its_page(app):
    """The create window is as tall as its options page needs, also with the warning that a file is replaced: no scrolling."""
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "a.txt").write_text("x")
        Path(tmp, "SHA256SUMS").write_text("old")  # the default name exists: the warning shows
        window = ui_create.CreateWindow(app, [str(Path(tmp, "a.txt"))])
        window.present()
        spin()
        adj = window.stack.get_child_by_name("options").get_vadjustment()
        seen = (adj.get_upper() <= adj.get_page_size() + 1, window.get_height() < 600)
        window.destroy()
    return seen == (True, True) or seen


def settings_tabs_fit_in_every_language(app):
    """The tab names of the settings are written out in full in every language: the switcher gets the width it asks for."""
    def switchers(widget):
        found, child = [], widget.get_first_child()
        while child:
            found += ([child] if isinstance(child, Adw.ViewSwitcher) else []) + switchers(child)
            child = child.get_next_sibling()
        return found

    cut = []
    try:
        for lang in dict.fromkeys(["en", *i18n.languages()]):
            i18n.set_language(lang)
            window = ui_settings.SettingsWindow(app)
            window.present()
            spin()
            switcher = switchers(window)[0]
            wanted = switcher.measure(Gtk.Orientation.HORIZONTAL, -1)[1]
            if switcher.get_width() < wanted:
                cut.append(f"{lang} ({switcher.get_width()} of {wanted} px)")
            window.destroy()
    finally:
        i18n.set_language("en")
    return not cut or f"tab names are cut off in {cut}"


def question_fits_a_fresh_window(app):
    """The settings reopen in a new language and ask about the restart at once, before the window has a width."""
    window = ui_settings.SettingsWindow(app)
    window.present()
    ui_common.warning_dialog(window, "t", "x", "no", "yes", print)
    width = window.get_visible_dialog().get_extra_child().get_size_request()[0]
    window.destroy()
    return 0 < width <= 480 or width


def speed_test_opens_its_window(app):
    """The button measures in a thread and opens a window with a bar per algorithm; no setting changes."""
    window = ui_settings.SettingsWindow(app)
    window.present()
    saved = dict(core.load_config())
    window.speed_button.emit("clicked")
    end = time.monotonic() + 15
    while not window.speed_button.get_sensitive() and time.monotonic() < end:
        spin()
    opened = window.get_visible_dialog() is not None and core.load_config() == saved
    ui_common.SpeedDialog({"crc32": 3000e6, "sha256": 1100e6, "sha512": 500e6, "sha1": 1200e6, "md5": 500e6})  # every kind of remark
    ui_common.SpeedDialog({"crc32": 900e6, "sha256": 300e6, "sha512": 600e6, "sha1": 100e6, "md5": 100e6})
    window.destroy()
    return opened or "no window, or a setting changed"


def two_files_are_compared(app):
    """Two files: identical, different content of the same size, or different sizes (not read at all)."""
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in (("a", b"alpha"), ("b", b"alpha"), ("c", b"alphb"), ("d", b"longer")):
            Path(tmp, name).write_bytes(data)
        seen = []
        for other in "bcd":
            window = ui_compare.CompareFilesWindow(app, [str(Path(tmp, "a")), str(Path(tmp, other))])
            window.present()
            wait(lambda: hasattr(window, "hero"))
            seen.append((window.hero.title.get_label(), window.hero.detail.get_label()))
            folded = getattr(window, "hashes", None)  # closed when identical, open when different, absent when not read
            seen.append(None if folded is None else folded.get_expanded())
            if window.get_focus() is not None:
                return "a hash is selected without being asked"
            if folded is not None:
                before = window.get_default_size()[1]
                folded.set_expanded(not folded.get_expanded())
                wait(lambda: window.get_default_size()[1] != before)  # the window follows the folding, up or down
            window.destroy()
    return seen == [("Files are identical", "SHA-256 matches"), False, ("Files differ", ""), True, ("Files differ", "The files have different sizes"), None] or seen


def unlisted_files_get_a_line_that_is_no_verdict(app):
    """Files in the folder that the list does not name are counted and can be opened; the verdict ignores them."""
    sums, files = f"{A}  a.txt\n{hashlib.sha256(b'beta').hexdigest()}  b.txt\n".encode(), {"a.txt": b"alpha", "b.txt": b"beta", "new.txt": b"x", "other.pdf": b"y"}
    window = verify(app, sums, files)  # off by default
    off = window.unlisted_row.get_visible()
    window.destroy()
    with mock.patch.object(core, "load_config", lambda: {**core.DEFAULTS, "unlisted": True}):
        window = verify(app, sums, files)
        seen = (window.unlisted_row.get_visible(), window.unlisted_row.count.get_label(), window.hero.title.get_label())
        window.destroy()
    return (off, *seen) == (False, True, "2", "2 files match") or (off, *seen)


def moved_files_are_found_and_the_list_follows(app):
    """A search finds missing files under another name, also in a folder that is new to the list; the update corrects the list, and the window goes on with it without reading the files again."""
    lines = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in
                    (("d/a.txt", b"alpha"), ("d/old.txt", b"moved"), ("d/gone.txt", b"gone"), ("d/changed.txt", b"before")))
    window = verify(app, lines.encode(), {"d/a.txt": b"alpha", "later/new.txt": b"moved", "later/other.txt": b"not news", "d/extra.txt": b"extra", "d/changed.txt": b"after"})

    def state():
        return ({k: n for k, n in window.counts.items() if n}, len(window.unlisted), window.search_btn.get_visible(), window.update_btn.get_visible(), window.kind_rows["moved"].get_visible())
    seen = [state()]
    window.search_btn.emit("clicked")
    busy = (window.cancel_btn.get_visible(), window.current.get_visible(), window.update_btn.get_visible(), window.retry_btn.get_sensitive())
    wait(lambda: window.searched and not window.side)
    seen += [busy, state()]
    window._open("moved")
    spin(0.2)
    moved = window.moved
    seen.append((window.detail, moved.shown.get_n_items(), [label.get_label() for label in moved.tab_labels.values()], ui_moved.change(window.rows[1])[0]))
    moved.entry.set_text("later/")
    moved._searched(moved.entry)
    seen.append(moved.shown.get_n_items())
    moved.show_kind("name")
    seen.append(moved.shown.get_n_items())
    window._ask_update()
    dialog = window.get_visible_dialog()
    seen.append((dialog.get_body(), [r.get_active() for r in switches(dialog)]))
    dialog.close()
    old = Path(window.tmp.name, "SUMS").stat().st_mtime_ns
    window._update({1: "later/new.txt"}, list(window.unlisted), {2})
    wait(lambda: not window.side)
    names = [e.name for e in core.parse(str(Path(window.tmp.name, "SUMS")))]
    seen += [state(), names, [row.name for row in window.rows], Path(window.tmp.name, "SUMS").stat().st_mtime_ns == old, window.moved]  # one file differs: the list keeps its date
    window.destroy()
    new = ["d/a.txt", "later/new.txt", "d/changed.txt", "d/extra.txt"]
    return seen == [({"ok": 1, "missing": 2, "bad": 1}, 0, True, True, False), (True, True, False, False),
                    ({"ok": 1, "moved": 1, "missing": 1, "bad": 1}, 1, False, True, True), (None, 1, ["All 1", "Name 0", "Folder 0", "Both 1"], "both"), 1, 0,
                    ("SUMS will then have 5 entries. 1 file with problems keeps its old checksum.", [True, True, False]),
                    ({"ok": 3, "bad": 1}, 0, False, False, False), new, new, True, None] or seen


def switches(widget):
    """The Adw.SwitchRows below `widget`, top to bottom."""
    child, found = widget.get_first_child(), []
    while child:
        found += [child] if isinstance(child, Adw.SwitchRow) else switches(child)
        child = child.get_next_sibling()
    return found


def labels_in(widget):
    """The texts of all visible labels below `widget`."""
    child, found = widget.get_first_child(), []
    while child:
        found += [child.get_label()] if isinstance(child, Gtk.Label) and child.get_visible() else labels_in(child)
        child = child.get_next_sibling()
    return found


def an_open_table_follows_the_check(app):
    """GTK does not draw a line again when only its row changed: the window has to."""
    window = verify(app, f"{A}  a.txt\n{A}  gone.txt\n".encode(), {"a.txt": b"alpha"})
    window._open(ui_verify.ALL)
    wait(lambda: "●  Verified" in labels_in(window.detail))
    row = window.rows[0]
    row.status, row.found = "bad", A
    window._redraw_lists()
    spin(0.3)
    seen = [text for text in labels_in(window.detail) if text.startswith("●  ")]
    Path(window.tmp.name, "gone.txt").write_bytes(b"alpha")
    window._retry()
    wait(lambda: window.outcome)
    spin(0.3)
    seen += [text for text in labels_in(window.detail) if text.startswith("●  ")]
    window.destroy()
    return seen == ["●  Mismatch", "●  Missing", "●  Verified", "●  Verified"] or seen


def moved_files_can_be_restored(app):
    """One file, or all in sight; what cannot go back stays in the window and says why. The window closes after the last one."""
    names = ("one", "two", "three")
    lines = "".join(f"{hashlib.sha256(name.encode()).hexdigest()}  old/{name}\n" for name in names)
    window = verify(app, lines.encode(), {f"new/{name}": name.encode() for name in names})
    base = Path(window.tmp.name)
    window._search()
    wait(lambda: window.searched and not window.side)
    window._open("moved")
    moved, rows = window.moved, list(window.rows)
    window.restore(rows[:1])
    wait(lambda: not window.side)
    seen = [(window.counts["ok"], window.counts["moved"], moved.shown.get_n_items(), moved.tab_labels["all"].get_label(), (base / "old/one").exists())]
    (base / "old/two").write_bytes(b"in the way")
    moved._ask_restore()
    dialog = moved.get_visible_dialog()
    seen.append(dialog.get_body())
    dialog.close()
    window.restore(list(moved.shown))
    wait(lambda: not window.side)
    spin(0.3)
    seen.append((window.counts["ok"], [row.name for row in moved.shown], rows[1].note in labels_in(moved) and rows[1].note, (base / "old/two").read_bytes(), window.moved is moved))
    os.remove(base / "old/two")
    window.restore([rows[1], rows[0]])  # the first is back already
    wait(lambda: not window.side)
    seen.append((window.counts["ok"], window.moved, window.hero.title.get_label(), window.kind_rows["moved"].get_visible()))
    window.destroy()
    return seen == [(1, 2, 2, "All 2", True), "2 files get their old names and folders back. Nothing is overwritten.",
                    (2, ["old/two"], "Something else is now at the old location", b"in the way", True), (3, None, "3 files match", False)] or seen


def moved_files_are_handled_with_care(app):
    """The lists count what a second search adds; nothing can be restored for a forged list or during other work; a file that vanished is not added."""
    hashes = "".join(f"{hashlib.sha256(n.encode()).hexdigest()}  old/{n}\n" for n in ("one", "two"))
    window = verify(app, hashes.encode() + f"{A}  a.txt\n".encode(), {"a.txt": b"alpha", "new/one": b"one", "old/extra": b"extra"})
    base = Path(window.tmp.name)

    def search():
        window._search()
        wait(lambda: window.searched and not window.side)
    search()
    window._open("moved")
    spin(0.2)
    moved = window.moved
    seen = [(len(window.unlisted), moved.tab_labels["all"].get_label(), moved.restore_btn.get_sensitive())]
    window.is_active = lambda: False
    moved.is_active = lambda: True
    seen.append(window.is_watched())
    (base / "new/two").write_bytes(b"two")
    (base / "old/extra").unlink()
    window._retry()
    seen.append(moved.restore_btn.get_sensitive())
    wait(lambda: window.outcome)
    seen.append(len(window.unlisted))  # looked for again
    search()
    seen.append((len(window.unlisted), moved.tab_labels["all"].get_label(), moved.shown.get_n_items(), window.counts["moved"]))
    window.sig = core.Signature("bad")
    window._show_result()
    window.restore(list(window.rows))
    seen.append((moved.restore_btn.get_sensitive(), window.side, (base / "new/one").exists()))
    window.sig = None
    window._show_result()
    moved._ask_restore()  # a question that is open does not keep the window when it has nothing left
    window.restore(list(moved.shown))
    wait(lambda: not window.side)
    seen.append((window.moved, window.counts["ok"], moved.get_visible()))
    window.destroy()
    return seen == [(1, "All 1", True), True, False, 0, (0, "All 2", 2, 2), (False, False, True), (None, 3, False)] or seen


def an_update_keeps_up_with_the_files(app):
    """Between a search and the end of an update files change, vanish, go back or turn up: the list says what is true at the end."""
    one, two = (hashlib.sha256(n).hexdigest() for n in (b"one", b"two"))

    def start(sums, files):
        window = verify(app, sums.encode(), files)
        window._search()
        wait(lambda: window.searched and not window.side)
        return window, Path(window.tmp.name)

    def end(window):
        """The names in the list and the states of its lines, once nothing runs."""
        wait(lambda: window.outcome and not window.side)
        spin(0.3)  # longer than an update waits before it looks again
        wait(lambda: window.outcome and not window.side)
        names = [e.name for e in core.parse(window.hashfile)]
        window.destroy()
        return names, [row.status for row in window.rows]
    sums, files, seen = f"{one}  old/one\n{A}  a\n", {"a": b"alpha", "new/one": b"one", "extra": b"extra", "more": b"more"}, []

    window, base = start(sums, files)
    (base / "new/one").write_bytes(b"changed")
    (base / "extra").unlink()
    window._update({0: "new/one"}, [str(base / "extra"), str(base / "more")], set())
    seen.append(end(window) == (["old/one", "a", "more"], ["moved", "ok", "ok"]))

    window, base = start(sums, files)
    restore = core.restore_file
    with mock.patch.object(core, "restore_file", lambda *a: (time.sleep(0.3), restore(*a))[1]):
        window.restore(window.rows[:1])
        window._update({0: "new/one"}, [], set())
        wait(lambda: not window.side)
    seen.append(end(window) == (["old/one", "a"], ["ok", "ok"]))

    window, base = start(sums + f"{two}  old/two\n", files)
    (base / "new/two").write_bytes(b"two")
    window._search()
    window._update({}, [], {2})
    seen.append(end(window) == (["old/one", "a", "old/two"], ["moved", "ok", "moved"]))

    window, base = start(sums + f"{two}  old/two\n", files)
    check = core.check
    with mock.patch.object(core, "check", lambda *a: (time.sleep(0.3), check(*a))[1]):
        (base / "old").mkdir()
        (base / "old/two").write_bytes(b"two")
        window._retry()
        window._update({}, [str(base / "extra")], set())
        wait(lambda: window.outcome)
    seen.append(end(window) == (["old/one", "a", "old/two", "extra"], ["moved", "ok", "ok", "ok"]))

    window, base = start(sums, files)
    window.restore(window.rows[:1])
    wait(lambda: not window.side)
    (base / "new/one").write_bytes(b"another file by now")
    window._update({}, [str(base / "new/one"), str(base / "extra")], set())  # chosen before the first went back
    seen.append(end(window) == (["old/one", "a", "extra"], ["ok", "ok", "ok"]))

    window, base = start(sums, files)
    (base / "a").write_bytes(b"changed")
    window.counts["ok"], window.counts["error"] = 0, 1  # something for a second look
    window.rows[1].status = "error"
    with mock.patch.object(core, "check", lambda *a: (time.sleep(0.3), check(*a))[1]):
        window._retry()
        window._update({0: "new/one"}, [], set())
        window.cancel()
        wait(lambda: window.outcome)
    seen.append(end(window)[0] == ["old/one", "a"] and window.outcome == "cancelled")

    window = verify(app, f"{one}  sub/one \n{A}  a\n".encode(), {"a": b"alpha"})  # a blank too many, and the file comes back before the search
    (Path(window.tmp.name) / "sub").mkdir()
    (Path(window.tmp.name) / "sub/one").write_bytes(b"one")
    window._search()
    wait(lambda: window.searched and not window.side)
    window._open("moved")
    spin(0.2)
    seen.append(window.moved is not None and ui_moved.change(window.rows[0])[0] == "name")
    window.destroy()
    return seen == [True] * 7 or seen


def a_file_is_found_for_one_line_only(app):
    """Unless both lines mean the same file. What was found is no news for the list, and a second search does not find it again."""
    one, md5 = hashlib.sha256(b"one").hexdigest(), hashlib.md5(b"one").hexdigest()
    seen = []
    window = verify(app, f"{one}  old/one\n{one}  old/uno\n{A}  old/a\n".encode(), {"old/a": b"alpha", "old/renamed": b"one"})
    window.unlisted = [os.path.join(window.tmp.name, "old/renamed")]
    for again in (window._search, window._search, window._retry):
        window.searched = False
        again()
        wait(lambda: window.outcome and not window.side and (window.searched or again == window._retry))
        seen.append((window.counts["moved"], window.counts["missing"], window.unlisted))
    window.destroy()
    window = verify(app, f"{one}  ./one\n{md5}  one\n{A}  a\n".encode(), {"a": b"alpha", "sub/one": b"one"})
    window._search()
    wait(lambda: window.searched and not window.side)
    window.restore(list(window.rows))
    wait(lambda: not window.side)
    seen.append([row.status for row in window.rows])
    window.destroy()
    return seen == [(1, 1, [])] * 3 + [["ok"] * 3] or seen


def nothing_is_restored_before_gpg_has_answered(app):
    answer = threading.Event()
    window = verify(app, f"{hashlib.sha256(b'one').hexdigest()}  old/one\n{A}  a\n".encode(), {"a": b"alpha", "new/one": b"one", "SUMS.asc": b"x"},
                    lambda args, data=None: (answer.wait(10), core.Signature("good", "AB12", "X", "A" * 40))[1])
    window._search()
    wait(lambda: window.searched and not window.side)
    window._open("moved")
    window.restore(list(window.rows))
    seen = [window.side, window.moved.restore_btn.get_sensitive()]
    answer.set()
    wait(lambda: window.sig)
    seen.append(window.moved.restore_btn.get_sensitive())
    window.destroy()
    return seen == [False, False, True] or seen


def thousands_of_moved_files_never_freeze(app):
    """A renamed folder of a big list: the search and the way back leave the window alive."""
    n = 4000
    sums = "".join(f"{hashlib.sha256(str(i).encode()).hexdigest()}  old/{i}\n" for i in range(n)).encode()
    window = verify(app, sums, {f"new/{i}": str(i).encode() for i in range(n)}, seconds=60)
    longest, last = 0.0, time.monotonic()

    def idle():
        nonlocal longest, last
        longest, last = max(longest, time.monotonic() - last), time.monotonic()
        return not window.side
    window._open(ui_verify.ALL)
    spin(0.3)
    last = time.monotonic()
    window._search()
    wait(idle, 60)
    window._open("moved")
    spin(0.3)
    last = time.monotonic()
    window.restore(list(window.moved.shown))
    wait(idle, 60)
    seen = (window.counts["ok"], round(longest, 2))
    window.destroy()
    return (seen[0] == n and longest < 0.6) or seen


def a_signed_list_is_not_edited(app):
    """Changing a signed list would break its signature; one that is forged is not worth a search."""
    sums = f"{A}  a.txt\n{A}  gone.txt\n".encode()
    seen = []
    for sig in (core.Signature("good", "AB12", "X", "A" * 40), core.Signature("bad", "AB12", "X", "A" * 40)):
        window = verify(app, sums, {"a.txt": b"alpha", "SUMS.asc": b"x"}, sig, lambda w: w.outcome and w.sig)
        seen.append((window.update_btn.get_visible(), window.search_btn.get_visible()))
        window.destroy()
    return seen == [(False, True), (False, False)] or seen


def the_end_of_a_long_check_is_announced(app):
    """A notification only when nobody looks and the check took a while; its click brings the window back."""
    window, seen = verify(app, f"{A}  a.txt\n".encode(), {"a.txt": b"alpha"}), []
    with mock.patch.object(ui_common, "Notice", lambda w, title, body: seen.append((title, body))):
        for active, spent in ((True, 9), (False, 1), (False, 9)):
            with mock.patch.object(ui_verify.VerifyWindow, "is_active", lambda w: active):
                window.told, window.spent = False, spent
                window._show_result()
                window._show_result()  # said once
    window.destroy()
    return seen == [("1 file matches", "SUMS")] or seen


def a_job_keeps_the_computer_awake(app):
    """No automatic suspend while files are read; the request ends with the job."""
    awake = []
    with mock.patch.object(Gtk.Application, "inhibit", lambda *a: awake.append("on") or 7), mock.patch.object(Gtk.Application, "uninhibit", lambda a, cookie: awake.append(cookie)):
        for total in (0, 5):
            ended = []
            ui_common.Job(total, lambda job: None, None, lambda *a: ended.append(a))
            wait(lambda: ended)
    return awake == ["on", 7] or awake


def an_existing_hash_file_is_added_to(app):
    """The create window offers to add to an existing hash file, keeps its algorithm and writes only what is new."""
    with tempfile.TemporaryDirectory() as tmp:
        a, b, out = (str(Path(tmp, n)) for n in ("a.txt", "b.txt", "SHA256SUMS"))
        Path(a).write_bytes(b"alpha")
        core.write_hashfile([a], tmp, "sha256", out)
        os.utime(out, (time.time() + 10, time.time() + 10))
        Path(b).write_bytes(b"beta")
        window = ui_create.CreateWindow(app, [a, b])
        window.present()
        spin()
        spin()
        adj = window.stack.get_child_by_name("options").get_vadjustment()
        fits = adj.get_upper() <= adj.get_page_size() + 1  # the window grew for the rows: no scrolling
        offered = (fits, window.update_group.get_visible(), window.update_row.get_selected(), window.start_btn.get_label(), window.choice.get_sensitive())
        window.update_row.set_selected(1)  # replace: the usual page again
        replace = (window.start_btn.get_label(), window.choice.get_sensitive())
        window.update_row.set_selected(0)
        window._start()
        wait(lambda: window.stack.get_visible_child_name() == "done")
        names = [e.name for e in core.parse(out)]
        title = window.hero_title if hasattr(window, "hero_title") else ""
        window.destroy()
    return (offered, replace, names) == ((True, True, 0, "Update", False), ("Create", True), ["a.txt", "b.txt"]) or (offered, replace, names, title)


def about_dialog_fills(app):
    """The About dialog on this libadwaita: version, What's New of this version, the Troubleshooting text and the links."""
    window = ui_settings.SettingsWindow(app)
    window.present()
    window._about()
    spin()
    dialog = window.get_visible_dialog()
    got = dialog and (dialog.get_version(), dialog.get_release_notes_version(), dialog.get_debug_info().split(" (")[0], dialog.get_issue_url())
    if dialog:
        dialog.force_close()
    window.destroy()
    return got == (core.__version__, core.__version__, f"HashTally {core.__version__}", "https://github.com/DigitGram/hashtally/issues") or str(got)

def main():
    app = Adw.Application(application_id=core.APP_ID + ".smoke", flags=Gio.ApplicationFlags.NON_UNIQUE)
    failures = []

    def activate(app):
        try:
            checks(app)
        except Exception:
            failures.append("a check raised: " + traceback.format_exc())
        finally:
            app.quit()

    def checks(app):
        ui_gtk.load_css()
        if asked(app, SIGNED, EVIL) != ([SIGNED, SIGNED], ["a.txt"]):
            failures.append("gpg was not asked about the bytes the list shows")
        if asked(app, EVIL + SIGNED, SIGNED)[0]:
            failures.append("a plain list got a verdict because the file on disk is clear-signed now")
        forged = core.Signature("good", "AB12", "Real Publisher" + " " * 300 + "Fingerprint: " + "B" * 40, "A" * 40)
        row = ui_common.signature_row(forged, print, print)
        if row.get_subtitle_lines() != 1 or row.get_title_lines() != 1:
            failures.append("a user ID can wrap into a line of its own, such as a fake fingerprint line")
        for check in (counts_open_their_files, search_filters_the_files, detail_window_opens_again_after_closing, failed_files_are_checked_again, user_ids_split_and_keys_need_a_full_fingerprint, fingerprint_is_copied_without_spaces, import_asks_twice_and_only_then_fetches, empty_lines_stay_grey, gpg_is_awaited_aloud, paths_read_as_in_files, copy_leaves_blocks_out, own_hash_copied_by_hand_is_no_match,
                      names_that_are_no_utf8_open, thousands_never_freeze, none_found_is_the_problem, signature_comes_first,
                      bad_signature_takes_over, size_is_fixed, missing_files_show_in_the_ring, unchecked_signature_marks_the_green_ring, ring_parts_fit, compare_shows_the_verdict, a_date_on_the_clipboard_is_no_hash, a_slow_folder_never_freezes_the_create_window, many_checks_take_turns, cancel_does_not_wait_for_missing_files, a_list_and_its_signature_share_one_window, a_big_list_never_freezes_the_desktop,
                      the_update_notice_finds_the_window_that_is_open, a_failed_update_check_gives_the_button_back, autofill_says_where_it_came_from,
                      unwritable_folder_stops_before_hashing, a_name_an_sfv_cannot_hold_keeps_the_options, start_window_offers_what_fits, start_window_asks_for_two_files_to_compare, every_mode_opens_its_window, a_window_without_checksums_closes, files_without_checksums_share_one_window, create_window_fits_its_page, question_fits_a_fresh_window, settings_tabs_fit_in_every_language, two_files_are_compared, speed_test_opens_its_window, unlisted_files_get_a_line_that_is_no_verdict, moved_files_are_found_and_the_list_follows, moved_files_can_be_restored, moved_files_are_handled_with_care, an_update_keeps_up_with_the_files, a_file_is_found_for_one_line_only, nothing_is_restored_before_gpg_has_answered, thousands_of_moved_files_never_freeze, an_open_table_follows_the_check, a_signed_list_is_not_edited, the_end_of_a_long_check_is_announced, a_job_keeps_the_computer_awake, an_existing_hash_file_is_added_to, about_dialog_fills):
            if (result := check(app)) is not True:
                failures.append(f"{check.__name__}: {result}")
        if not overwrite_is_confirmed(app):
            failures.append("an existing hash file was replaced without asking, or the question is wider than the window")
        early, late, none = ui_common.time_left(0.5, 4.9), ui_common.time_left(0.25, 60), ui_common.time_left(0, 60)
        if (early, late, none) != ("", "3 min 0 s", ""):
            failures.append(f"time left: {early}, {late}, {none}")  # only after 5 s and with progress
        if core.KEYSERVER.split("//")[-1] not in ui_common.IMPORT_TEXT or core.KEYSERVER not in ui_common.import_command(core.Signature("nokey")):
            failures.append("the import warning or the import command names another keyserver than the one the key is fetched from")
        ui_common.progress_page("t", 100, print)[1](0.5)  # the page builds and takes a fraction
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "big.iso").write_bytes(b"x")
            window = ui_compare.CompareWindow(app, [str(Path(tmp, "big.iso"))])
            names = []

            def labels(widget):  # the labels of a page, depth first
                while widget:
                    if isinstance(widget, Gtk.Label):
                        names.append(widget.get_label())
                    labels(widget.get_first_child())
                    widget = widget.get_next_sibling()
            labels(window.stack.get_child_by_name("progress"))
            if "big.iso" not in names or window.header.get_title_widget().get_subtitle():
                failures.append(f"the progress page does not show the file header: {names}")
        app.quit()

    app.connect("activate", activate)
    app.run([])
    if failures:
        sys.exit("; ".join(failures))
    print("GTK smoke test ok")


if __name__ == "__main__":
    main()
