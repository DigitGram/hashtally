# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 DigitGram
# ruff: noqa: E402
"""MovedWindow: the files a search found elsewhere, and for each what changed: its name, its folder or both."""
import os
from collections import Counter

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import GLib, Gtk, Pango

import core
from i18n import N_, _
from ui_common import ALL, badge, ListWindow, show_in_folder

# What can change, by (name, folder): (kind, heading, colour class, icon). Tabs and rows share the last two.
CHANGES = {(True, False): ("name", N_("Name changed"), "ht-moved", "document-edit-symbolic"),
           (False, True): ("folder", N_("Folder changed"), "ht-folder", "folder-symbolic"),
           (True, True): ("both", N_("Name and folder changed"), "ht-both", "mail-forward-symbolic")}


def change(row):
    """The entry of CHANGES for a moved row."""
    (old_folder, old_name), (folder, name) = core.split_name(row.name), os.path.split(row.moved)
    return CHANGES[old_name != name, old_folder != folder]


def path_markup(path, other):
    """`path` with what differs from `other` in bold and the rest dimmed; both are (folder, name)."""
    def part(text, differs):
        text = GLib.markup_escape_text(core.shown(text))
        return f"<b>{text}</b>" if differs else f'<span alpha="60%">{text}</span>'
    (folder, name), (other_folder, other_name) = path, other
    return (part(folder + "/", folder != other_folder) if folder else "") + part(name, name != other_name)


class MovedWindow(ListWindow):
    def __init__(self, parent):
        tabs = [(ALL, None, None), *((kind, color, icon) for kind, _heading, color, icon in CHANGES.values())]
        super().__init__(parent, ALL, tabs, (680, 520), title=_("Moved files"))
        factory = Gtk.SignalListItemFactory()
        factory.connect("setup", self._setup)
        factory.connect("bind", self._bind)
        self.show_view(Gtk.ListView(model=Gtk.NoSelection(model=self.shown), factory=factory, show_separators=True))
        self.refresh()

    def in_kind(self, row):
        return row.status == "moved" and self.kind in (ALL, change(row)[0])

    def text_of(self, row):
        return core.shown(f"{row.name}\n{row.moved or ''}")

    def refresh(self):
        counts = Counter(change(row)[0] for row in self.parent_window.rows if row.status == "moved" and self.matches(row))
        for key, label in ((ALL, _("All")), ("name", _("Name")), ("folder", _("Folder")), ("both", _("Both"))):
            self.tab_labels[key].set_label(f"{label} {counts.total() if key == ALL else counts[key]}")

    def _setup(self, _factory, item):
        card = Gtk.Box(spacing=14, margin_top=12, margin_bottom=12, margin_start=14, margin_end=14)
        card.icon = badge("folder-symbolic", "ht-moved")
        card.icon.set_valign(Gtk.Align.START)
        card.what = Gtk.Label(xalign=0, hexpand=True, css_classes=["heading"])
        paths = Gtk.Grid(column_spacing=12, row_spacing=2)
        card.before, card.now = (Gtk.Label(xalign=0, hexpand=True, ellipsize=Pango.EllipsizeMode.MIDDLE) for _n in range(2))  # one line: a ListView cannot size wrapped text
        for line, (label, path) in enumerate(((_("Before"), card.before), (_("Now"), card.now))):
            paths.attach(Gtk.Label(label=label, xalign=0, yalign=0, css_classes=["dim-label"]), 0, line, 1, 1)
            paths.attach(path, 1, line, 1, 1)
        text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        text.append(card.what)
        text.append(paths)
        folder = Gtk.Button(icon_name="folder-open-symbolic", tooltip_text=_("Show in folder"), valign=Gtk.Align.CENTER, css_classes=["flat"])
        folder.connect("clicked", lambda b: show_in_folder(self.parent_window, os.path.join(self.parent_window.base, item.get_item().moved)))
        for part in (card.icon, text, folder):
            card.append(part)
        item.set_child(card)
        item.set_activatable(False)

    def _bind(self, _factory, item):
        card, row = item.get_child(), item.get_item()
        if not row.moved:  # the list was just updated: this line is about to go
            return
        _kind, heading, color, icon = change(row)
        before, now = core.split_name(row.name), os.path.split(row.moved)
        card.icon.set_from_icon_name(icon)
        card.icon.set_css_classes(["ht-badge", color])
        card.what.set_label(_(heading))
        for label, path, other in ((card.before, before, now), (card.now, now, before)):
            label.set_markup(path_markup(path, other))
            label.set_tooltip_text(core.shown(os.path.join(*path)))
