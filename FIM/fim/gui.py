"""Tkinter GUI over the FIM engine.

One notebook tab per protected file or folder (plus an "All events" tab). Every
event row shows the hash change (old hash -> new hash) so a detected change is
visible at a glance. Each path tab ends with a visible ``×`` that stops
monitoring that path and removes its baseline and logs. A display name can be
customised when a path is added. The Start/Stop button uses a coloured power
symbol (green to start, red to stop).
"""
import os
import queue
import threading
import tkinter as tk
from datetime import timezone
from tkinter import filedialog, messagebox, simpledialog, ttk

from .scanner import is_under


HASH_SHOW = 24  # characters of the hash shown in a cell; the full hash is in the tooltip
CLOSE_REGION = 30  # pixels at the right edge of a tab that act as the close "×"


def short_hash(value):
    if not value:
        return "—"
    return value if len(value) <= HASH_SHOW else value[:HASH_SHOW] + "…"


class ToolTip:
    """Tiny tooltip showing the full hash when hovering a hash cell."""

    def __init__(self, widget):
        self.widget = widget
        self.window = None
        self._last = None

    def show(self, text, x, y, key):
        if self.window or not text or key == self._last:
            return
        self._last = key
        self.window = win = tk.Toplevel(self.widget)
        win.wm_overrideredirect(True)
        win.wm_geometry("+%d+%d" % (x + 12, y + 10))
        tk.Label(win, text=text, justify="left", background="#ffffe0",
                 relief="solid", borderwidth=1, font=("TkDefaultFont", 9)).pack(ipadx=2, ipady=1)

    def hide(self):
        self.window = None
        self._last = None
        self.widget.after_idle(self._destroy)

    def _destroy(self):
        if self.window:
            self.window.destroy()
            self.window = None


class Tab:
    """One notebook tab: the events of a single protected path (or all paths)."""

    def __init__(self, app, notebook, label, root_path):
        self.app = app
        self.label = label
        self.root_path = root_path          # None for the "All events" tab
        self.event_paths = {}               # iid -> [old_path, path]
        self.event_hashes = {}              # iid -> (old_hash, new_hash)
        self._tip = ToolTip(notebook)

        frame = ttk.Frame(notebook, padding=6)
        notebook.add(frame, text=label)
        self.frame = frame

        columns = ("time", "severity", "type", "old_hash", "new_hash", "path")
        widths = {"time": 165, "severity": 70, "type": 130, "old_hash": 135,
                  "new_hash": 135, "path": 420}
        self.table = ttk.Treeview(frame, columns=columns, show="headings")
        for name in columns:
            self.table.heading(name, text=name.title().replace("_", " "))
            self.table.column(name, width=widths[name], stretch=(name == "path"))
        self.table.tag_configure("high", background="#ffd6d6")
        self.table.tag_configure("medium", background="#fff0c2")
        self.table.bind("<Motion>", self._on_motion)
        self.table.bind("<Leave>", lambda _e: self._tip.hide())
        self.table.pack(fill="both", expand=True, padx=6, pady=4)

    def _on_motion(self, event):
        row = self.table.identify_row(event.y)
        col = self.table.identify_column(event.x)
        text = None
        key = None
        if row and col in ("#4", "#5"):  # old_hash, new_hash
            key = (row, col)
            old_hash, new_hash = self.event_hashes.get(row, ("—", "—"))
            text = old_hash if col == "#4" else new_hash
            text = None if text in (None, "—") else text
        if key == self._tip._last and not text:
            self._tip.hide()
            self._tip._last = None
            return
        if key == self._tip._last:
            return
        self._tip.hide()
        self._tip._last = None
        if key and text:
            self._tip.show(text, event.x_root, event.y_root, key)

    def set_events(self, events):
        """Refresh the table from the events that belong to this tab."""
        ids = [e["_id"] for e in events]
        if ids == list(self.table.get_children()):
            return  # nothing changed
        self.table.delete(*self.table.get_children())
        self.event_paths = {}
        self.event_hashes = {}
        for e in events:
            old, new = e.get("old") or {}, e.get("new") or {}
            old_hash = old.get("sha256") if isinstance(old, dict) else None
            new_hash = new.get("sha256") if isinstance(new, dict) else None
            shown = f"{e['old_path']} -> {e['path']}" if e.get("old_path") else e["path"]
            stamp = e["time"].replace(tzinfo=e["time"].tzinfo or timezone.utc).astimezone()
            self.table.insert("", "end", iid=e["_id"], tags=(e["severity"],), values=(
                stamp.strftime("%Y-%m-%d %H:%M:%S"), e["severity"], e["type"],
                short_hash(old_hash), short_hash(new_hash), shown))
            self.event_paths[e["_id"]] = [p for p in (e.get("old_path"), e.get("path")) if p]
            self.event_hashes[e["_id"]] = (old_hash or "—", new_hash or "—")


class App:
    def __init__(self, root, cfg, db, engine, sync):
        self.root, self.cfg, self.db, self.engine, self.sync = root, cfg, db, engine, sync
        self.alerts = queue.Queue()          # engine threads never touch Tk directly
        engine.on_alert = self.alerts.put
        self.busy = False
        self.tabs = {}          # root_path -> Tab   (path tabs)
        self.all_tab = None     # Tab for "All events"
        self.name_map = {}      # root_path -> custom display name
        self._last_paths = None # protects against rebuilding tabs every second

        root.title("FIM - File Integrity Monitor")
        root.geometry("1240x640")

        bar = ttk.Frame(root, padding=6)
        bar.pack(fill="x")
        for text, command in (("Add folder", self.add_folder), ("Add file", self.add_file)):
            ttk.Button(bar, text=text, command=command).pack(side="left", padx=2)

        # Power button: green "⏻ Start" / red "⏻ Stop"
        self.power_btn = tk.Button(bar, text="⏻ Start", command=self.toggle,
                                   fg="green", activeforeground="darkgreen",
                                   relief="flat", padx=8, pady=2,
                                   font=("TkDefaultFont", 10, "bold"))
        self.power_btn.pack(side="left", padx=2)

        for text, command in (("Scan now", self.scan_now), ("Accept selected", self.accept)):
            ttk.Button(bar, text=text, command=command).pack(side="left", padx=2)

        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill="both", expand=True, padx=6, pady=4)
        # Clicking the right edge (the "×") of a path tab stops monitoring +
        # removes that path's baseline and logs.
        self.notebook.bind("<Button-1>", self._on_notebook_click)

        self.status = ttk.Label(root, padding=6, anchor="w")
        self.status.pack(fill="x")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.refresh()
        self.root.after(1000, self.refresh)

    # ---------- actions ----------
    def _background(self, work):
        """Hashing can take a while: keep the window responsive."""
        if self.busy:
            return
        self.busy = True

        def run():
            try:
                work()
            except Exception as exc:
                self.alerts.put({"error": str(exc)})
            finally:
                self.busy = False
        threading.Thread(target=run, daemon=True).start()

    def _default_name(self, path):
        name = os.path.basename(path.rstrip(os.sep))
        return name or path

    def _prompt_name(self, path):
        """Ask the user for a custom display name for a path being added."""
        default = self.name_map.get(path) or self._default_name(path)
        name = simpledialog.askstring(
            "Custom name",
            f"Enter a display name for:\n{path}",
            initialvalue=default,
            parent=self.root,
        )
        if name is None:  # cancelled
            return None
        name = name.strip()
        return name or default

    def _add(self, path):
        if not path:
            return
        name = self._prompt_name(path)
        if name is None:
            return
        self.name_map[path] = name

        def work():
            was_running = self.engine.running
            self.engine.stop()
            self.cfg.add_path(path)
            self.engine.ensure_baseline()
            if was_running:
                self.engine.start()
        self._background(work)

    def add_folder(self):
        self._add(filedialog.askdirectory())

    def add_file(self):
        self._add(filedialog.askopenfilename())

    def _close_tab(self, tab):
        """Stop monitoring the tab's path and remove its baseline + logs."""
        if tab.root_path is None:
            return  # "All events" tab cannot be closed
        path = tab.root_path
        if not messagebox.askyesno(
            "Stop monitoring",
            f"Stop monitoring and remove logs for:\n{path}\n\n"
            "Its baseline, events and alerts will be deleted.",
        ):
            return

        def work():
            was_running = self.engine.running
            self.engine.stop()
            if path in self.cfg.protected_paths:
                self.cfg.protected_paths.remove(path)
            self.cfg.save()
            self.name_map.pop(path, None)
            self.db.roots.delete_one({"_id": path})
            for record in list(self.db.baseline.find({}, {"_id": 1})):
                if is_under(record["_id"], path):
                    self.db.baseline.delete_one({"_id": record["_id"]})
            # Remove logs (events + alerts) for files under this path.
            for coll in (self.db.events, self.db.alerts):
                for doc in list(coll.find({}, {"_id": 1, "path": 1, "old_path": 1})):
                    p = doc.get("path") or doc.get("old_path") or ""
                    if is_under(p, path):
                        coll.delete_one({"_id": doc["_id"]})
            if was_running:
                self.engine.start()
        self._background(work)

    def toggle(self):
        if not self.cfg.protected_paths:
            messagebox.showinfo("FIM", "Add a file or folder first.")
            return
        self._background(self.engine.stop if self.engine.running else self.engine.start)
        self._set_power_button()

    def scan_now(self):
        def work():
            self.engine.ensure_baseline()
            self.engine.scan()
        self._background(work)

    def accept(self):
        tab = self.selected_tab()
        if tab is None:
            messagebox.showinfo("FIM", "Select a tab first.")
            return
        paths = []
        for item in tab.table.selection():
            paths += tab.event_paths.get(item, [])
        if paths and messagebox.askyesno("Accept changes",
                                         "Trust the current state of the selected files?"):
            self._background(lambda: self.engine.accept(paths))

    def _set_power_button(self):
        if self.engine.running:
            self.power_btn.config(text="⏻ Stop", fg="red",
                                  activeforeground="darkred")
        else:
            self.power_btn.config(text="⏻ Start", fg="green",
                                  activeforeground="darkgreen")

    # ---------- tabs / refresh ----------
    def selected_tab(self):
        sel = self.notebook.select()
        if not sel:
            return None
        widget = self.notebook.nametowidget(sel)
        if self.all_tab and self.all_tab.frame is widget:
            return self.all_tab
        for tab in self.tabs.values():
            if tab.frame is widget:
                return tab
        return None

    def _ensure_all_tab(self):
        if self.all_tab is None:
            self.all_tab = Tab(self, self.notebook, "All events", None)
            # keep "All events" as the first tab
            self.notebook.insert(0, self.all_tab.frame)

    def _tab_label(self, root_path):
        name = self.name_map.get(root_path) or self._default_name(root_path)
        return f"{name}  ×"

    def _rebuild_tabs(self):
        """Mirror cfg.protected_paths as path tabs (only when the set changes)."""
        wanted = set(self.cfg.protected_paths)
        if self._last_paths is not None and wanted == set(self._last_paths):
            return
        # forget path tabs so order follows the config
        for tab in list(self.tabs.values()):
            self.notebook.forget(tab.frame)
        self.tabs = {}
        for root in self.cfg.protected_paths:
            self.tabs[root] = Tab(self, self.notebook, self._tab_label(root), root)
        self._last_paths = tuple(self.cfg.protected_paths)

    def _on_notebook_click(self, event):
        """Close a path tab when its right-edge "×" region is clicked."""
        try:
            idx = self.notebook.index(f"@{event.x},{event.y}")
        except tk.TclError:
            return
        tabs = self.notebook.tabs()
        if idx < 0 or idx >= len(tabs):
            return
        tab_widget = self.notebook.nametowidget(tabs[idx])
        bbox = self.notebook.bbox(idx)
        if not bbox:
            return
        x, _y, w, _h = bbox
        if event.x <= x + w - CLOSE_REGION:
            return  # clicked the label, not the close "×"
        # Find the Tab object for this widget.
        for root, tab in self.tabs.items():
            if tab.frame is tab_widget:
                self._close_tab(tab)
                break
        return "break"

    def _refresh(self):
        new_alerts = []
        while not self.alerts.empty():
            new_alerts.append(self.alerts.get())
        errors = [a["error"] for a in new_alerts if "error" in a]
        if errors:
            messagebox.showerror("FIM", errors[0])
        elif new_alerts:
            self.root.bell()
            self.root.deiconify()
            self.root.lift()

        self._rebuild_tabs()
        self._ensure_all_tab()

        events = self.db.recent_events()
        by_root = {root: [] for root in self.tabs}
        all_events = []
        for e in events:
            all_events.append(e)
            root = self.engine._root_of(e.get("path") or e.get("old_path") or "")
            if root and root in by_root:
                by_root[root].append(e)
        self.all_tab.set_events(all_events)
        for root, tab in self.tabs.items():
            tab.set_events(by_root.get(root, []))

        self._set_power_button()
        state = "working..." if self.busy else ("MONITORING" if self.engine.running else "stopped")
        self.status.config(text=f"Protected: {len(self.cfg.protected_paths)}   |   {state}"
                              f"   |   cloud: {self.sync.status}"
                              f"   |   pending sync: {self.db.pending_count()}")

    def refresh(self):
        try:
            self._refresh()
        except Exception as exc:  # e.g. MongoDB stopped: keep the window alive and say so
            self.status.config(text=f"Error: {type(exc).__name__} - is local MongoDB running?")
        self.root.after(1000, self.refresh)

    def close(self):
        self.engine.stop()
        self.sync.stop()
        self.root.destroy()


def run(cfg, db, engine, sync):
    root = tk.Tk()
    App(root, cfg, db, engine, sync)
    sync.start()
    root.mainloop()
