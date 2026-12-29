import json
import os
import queue
import threading
import sys
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from cybershield import run_cybershield
from receiver import receive_file
from encryption.recovery_manager import (
    generate_master_recovery_key,
    validate_master_recovery_key,
    is_recovery_setup_complete,
    initialize_new_recovery_setup,
    SETUP_FOLDER,
)
from database import APP_DATA_DIR, record_operation, get_dashboard_stats, get_recent_activity

CONFIG_PATH = APP_DATA_DIR / "settings.json"


def load_settings():
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        if data.get("appearance") in ("Dark", "Light", "System"):
            return data
    except (OSError, ValueError, AttributeError):
        pass
    return {"appearance": "Dark"}


def save_settings(settings):
    temp = CONFIG_PATH.with_suffix(".tmp")
    temp.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    os.replace(temp, CONFIG_PATH)


class CyberShieldGUI:
    def __init__(self, root):
        self.root = root
        self.settings = load_settings()
        ctk.set_appearance_mode(self.settings["appearance"])
        ctk.set_default_color_theme("blue")
        root.title("CyberShield | Secure File Protection")
        root.geometry("1360x860")
        root.minsize(1120, 740)
        self.colors = {
            "sidebar": "#090F20", "surface": "#101A30", "surface2": "#131F38",
            "border": "#263653", "muted": "#8C9BB5", "text": "#EAF2FF",
            "cyan": "#2DD4A7", "blue": "#8B5CF6", "purple": "#8B5CF6",
            "green": "#21C58B", "red": "#E45D75"
        }

        self.selected_file = ""
        self.selected_package = ""
        self.results = queue.Queue()
        self.busy = False
        self.pages = {}
        self.nav = {}

        if not self.initialize_recovery_setup():
            root.destroy()
            return

        self.build_ui()
        self.show_page("Dashboard")
        self.poll_results()
        root.protocol("WM_DELETE_WINDOW", self.close_app)

    # Recovery setup: preserve the existing one-time setup behavior.
    def initialize_recovery_setup(self):
        if is_recovery_setup_complete():
            return True
        if os.path.isdir(SETUP_FOLDER):
            messagebox.showerror(
                "Recovery Setup Error",
                "The recovery setup record is missing. CyberShield will not generate another recovery key.",
                parent=self.root,
            )
            return False

        key = generate_master_recovery_key()
        if not self.show_first_time_key(key):
            return False
        try:
            initialize_new_recovery_setup(key)
        except Exception as error:
            messagebox.showerror("Setup Error", f"Could not securely store the recovery key:\n{error}")
            return False
        return True

    def show_first_time_key(self, key):
        win = ctk.CTkToplevel(self.root)
        win.title("CyberShield - First-Time Setup")
        win.geometry("640x320")
        win.transient(self.root)
        win.grab_set()
        result = {"saved": False}

        ctk.CTkLabel(win, text="Your Master Recovery Key",
                     font=ctk.CTkFont(size=22, weight="bold")).pack(pady=(22, 8))
        ctk.CTkLabel(
            win,
            text="This key is generated only once. Save it in a secure external location. You need it if you forget your encryption password.",
            wraplength=560, justify="center"
        ).pack(padx=24, pady=8)

        entry = ctk.CTkEntry(win, width=570)
        entry.pack(padx=20, pady=10)
        entry.insert(0, key)
        entry.configure(state="readonly")

        def copy():
            self.root.clipboard_clear()
            self.root.clipboard_append(key)
            self.root.update()
            messagebox.showinfo("Copied", "Recovery key copied. Save it securely.", parent=win)

        ctk.CTkButton(win, text="Copy Recovery Key", command=copy).pack(pady=4)
        checked = tk.BooleanVar(value=False)
        ctk.CTkCheckBox(win, text="I have securely saved my recovery key.", variable=checked).pack(pady=8)

        def confirm():
            if not checked.get():
                messagebox.showwarning("Confirmation Required", "Confirm that you saved your key.", parent=win)
                return
            result["saved"] = True
            win.destroy()

        ctk.CTkButton(win, text="Continue", command=confirm).pack(pady=6)
        win.protocol("WM_DELETE_WINDOW", win.destroy)
        self.root.wait_window(win)
        return result["saved"]

    # Main navigation and page containers.
    def build_ui(self):
        self.root.grid_columnconfigure(1, weight=1)
        self.root.grid_rowconfigure(0, weight=1)

        side = ctk.CTkFrame(self.root, width=220, corner_radius=0, fg_color=self.colors["sidebar"])
        side.grid(row=0, column=0, sticky="nsew")
        side.grid_propagate(False)

        ctk.CTkLabel(side, text="✦  CyberShield", font=ctk.CTkFont(size=24, weight="bold"), text_color="#F3F7FF").pack(
            anchor="w", padx=20, pady=(28, 2)
        )
        ctk.CTkLabel(side, text="YOUR PERSONAL FILE VAULT", font=ctk.CTkFont(size=10, weight="bold"),
                     text_color=("gray45", "gray65")).pack(anchor="w", padx=21, pady=(0, 25))

        for name, icon in (("Dashboard", "⌂"), ("Encrypt", "♢"), ("Decrypt & Recover", "◇"), ("Activity", "◷"), ("Settings", "⚙")):
            b = ctk.CTkButton(
                side, text=f"   {icon}     {name}", anchor="w", height=46, corner_radius=11, fg_color="transparent",
                text_color="#E7E1F5", hover_color="#2B2340",
                command=lambda n=name: self.show_page(n)
            )
            b.pack(fill="x", padx=12, pady=4)
            b.bind("<Enter>", lambda _e, btn=b, page=name: btn.configure(
                fg_color="#2B2340" if self.title.cget("text") != page else "#38265F"
            ), add="+")
            b.bind("<Leave>", lambda _e, btn=b, page=name: btn.configure(
                fg_color="#38265F" if self.title.cget("text") == page else "transparent"
            ), add="+")
            self.nav[name] = b

        side_status = ctk.CTkFrame(side, fg_color="#111D33", corner_radius=12, border_width=1, border_color="#243654")
        side_status.pack(side="bottom", fill="x", padx=12, pady=(8, 16))
        ctk.CTkLabel(side_status, text="●  PROTECTION READY", text_color="#35D69B",
                     font=ctk.CTkFont(size=10, weight="bold")).pack(anchor="w", padx=12, pady=(12, 4))
        ctk.CTkLabel(side_status, text="AES-256-GCM\nArgon2id  •  Ed25519",
                     text_color="#91A2BD", justify="left",
                     font=ctk.CTkFont(size=10)).pack(anchor="w", padx=12, pady=(0, 12))

        self.main = ctk.CTkFrame(self.root, fg_color="#080D19", corner_radius=0)
        self.main.grid(row=0, column=1, sticky="nsew", padx=0, pady=0)
        self.main.grid_columnconfigure(0, weight=1)
        self.main.grid_rowconfigure(1, weight=1)

        header = ctk.CTkFrame(self.main, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=30, pady=(24, 10))
        header.grid_columnconfigure(0, weight=1)
        self.title = ctk.CTkLabel(header, text="", font=ctk.CTkFont(size=29, weight="bold"), text_color="#EAF2FF")
        self.title.grid(row=0, column=0, sticky="w")
        self.status = ctk.CTkLabel(header, text="● Ready", text_color="#36D99B", fg_color="#12382F", corner_radius=20, padx=12, pady=5)
        self.status.grid(row=0, column=1, sticky="e")

        self.host = ctk.CTkFrame(self.main, fg_color="transparent")
        self.host.grid(row=1, column=0, sticky="nsew", padx=26, pady=(0, 24))
        self.host.grid_columnconfigure(0, weight=1)
        self.host.grid_rowconfigure(0, weight=1)

        self.build_dashboard()
        self.build_encrypt()
        self.build_decrypt()
        self.build_activity()
        self.build_settings()

    def page(self, name):
        p = ctk.CTkScrollableFrame(self.host, corner_radius=0, fg_color="transparent")
        self.pages[name] = p
        return p

    def heading(self, parent, title, subtitle):
        ctk.CTkLabel(parent, text=title, font=ctk.CTkFont(size=23, weight="bold")).pack(
            anchor="w", padx=16, pady=(16, 3)
        )
        ctk.CTkLabel(parent, text=subtitle, text_color=("gray45", "gray65")).pack(
            anchor="w", padx=16, pady=(0, 12)
        )

    def add_button_hover(self, button, normal_color, hover_color, normal_border=None, hover_border=None):
        """Apply a lightweight hover highlight to a CustomTkinter button."""
        normal_border = normal_border or normal_color
        hover_border = hover_border or hover_color

        def on_enter(_event=None):
            if str(button.cget("state")) != "disabled":
                button.configure(fg_color=hover_color, border_color=hover_border)

        def on_leave(_event=None):
            if str(button.cget("state")) != "disabled":
                button.configure(fg_color=normal_color, border_color=normal_border)

        button.bind("<Enter>", on_enter, add="+")
        button.bind("<Leave>", on_leave, add="+")

    def show_page(self, name):
        for p in self.pages.values():
            p.grid_forget()
        self.pages[name].grid(row=0, column=0, sticky="nsew")
        self.title.configure(text=name)
        for n, b in self.nav.items():
            b.configure(fg_color="#38265F" if n == name else "transparent", text_color="#FFFFFF" if n == name else "#C8C1D8")
        if name == "Dashboard":
            self.refresh_dashboard()
        if name == "Activity":
            self.refresh_activity()

    # Dashboard uses actual database counts, never sample numbers.
    def build_dashboard(self):
        p = self.page("Dashboard")
        self.heading(p, "Your files. Your keys. Your computer.", "A secure, offline-first workspace for protecting your files.")
        hero = ctk.CTkFrame(p, fg_color="#1B2638", corner_radius=16, border_width=1, border_color="#40516A")
        hero.pack(fill="x", padx=15, pady=(0, 12))
        hero_left = ctk.CTkFrame(hero, fg_color="transparent")
        hero_left.pack(side="left", fill="both", expand=True, padx=18, pady=17)
        ctk.CTkLabel(hero_left, text="YOUR DIGITAL FILE VAULT", text_color="#75E7C5",
                     font=ctk.CTkFont(size=10, weight="bold")).pack(anchor="w")
        ctk.CTkLabel(hero_left, text="Privacy starts on your device.", text_color="#F2F7FF",
                     font=ctk.CTkFont(size=20, weight="bold")).pack(anchor="w", pady=(4, 2))
        ctk.CTkLabel(hero_left, text="Encrypt locally. Keep control of your files. Restore when you need them.",
                     text_color="#B6C7DF", font=ctk.CTkFont(size=11)).pack(anchor="w")
        ctk.CTkButton(hero, text="＋  Protect a file", height=40, corner_radius=10,
                      fg_color="#8B5CF6", hover_color="#6D42D8", border_width=1, border_color="#A78BFA",
                      command=lambda: self.show_page("Encrypt")).pack(side="right", padx=18, pady=18)
        cards = ctk.CTkFrame(p, fg_color="transparent")
        cards.pack(fill="x", padx=10, pady=8)
        for col in range(3):
            cards.grid_columnconfigure(col, weight=1)
        self.stats_labels = {}
        for col, (key, caption) in enumerate((
            ("encrypted", "Files Encrypted"),
            ("decrypted", "Files Restored"),
            ("total_operations", "Total Operations"),
        )):
            card = ctk.CTkFrame(cards, corner_radius=14, fg_color=self.colors["surface"], border_width=1, border_color=self.colors["border"])
            card.grid(row=0, column=col, sticky="ew", padx=5)
            ctk.CTkLabel(card, text=caption.upper(), text_color="#91A2BD",
                         font=ctk.CTkFont(size=10, weight="bold")).pack(
                anchor="w", padx=16, pady=(15, 3)
            )
            value = ctk.CTkLabel(card, text="0", text_color="#F2F7FF",
                                 font=ctk.CTkFont(size=34, weight="bold"))
            value.pack(anchor="w", padx=14, pady=(0, 14))
            self.stats_labels[key] = value

        recovery = ctk.CTkFrame(p, corner_radius=14, fg_color=self.colors["surface2"], border_width=1, border_color=self.colors["border"])
        recovery.pack(fill="x", padx=15, pady=10)
        ctk.CTkLabel(recovery, text="Recovery Protection", font=ctk.CTkFont(size=16, weight="bold")).pack(
            anchor="w", padx=15, pady=(13, 4)
        )
        ctk.CTkLabel(
            recovery,
            text="RECOVERY IS CONFIGURED  •  Your Master Recovery Key is never shown here. Keep your saved copy somewhere safe.",
            text_color=("gray45", "gray65"), wraplength=640
        ).pack(anchor="w", padx=15, pady=(0, 13))

        actions = ctk.CTkFrame(p, fg_color="transparent")
        actions.pack(fill="x", padx=15, pady=6)
        ctk.CTkButton(actions, text="Encrypt a File", command=lambda: self.show_page("Encrypt")).pack(side="left", padx=(0, 8))
        ctk.CTkButton(actions, text="Decrypt / Recover", command=lambda: self.show_page("Decrypt & Recover")).pack(side="left")

        recent = ctk.CTkFrame(p, corner_radius=14, fg_color=self.colors["surface"], border_width=1, border_color=self.colors["border"])
        recent.pack(fill="x", padx=15, pady=10)
        ctk.CTkLabel(recent, text="Recent Activity", font=ctk.CTkFont(size=16, weight="bold")).pack(
            anchor="w", padx=15, pady=(13, 6)
        )
        self.recent_label = ctk.CTkLabel(recent, text="No operations recorded yet.", justify="left", anchor="w")
        self.recent_label.pack(fill="x", padx=15, pady=(0, 13))

    def refresh_dashboard(self):
        stats = get_dashboard_stats()
        for key, label in self.stats_labels.items():
            label.configure(text=str(stats[key]))
        rows = get_recent_activity(5)
        lines = [
            f"{'Encrypted' if r['operation'] == 'ENCRYPTION' else 'Restored'}  •  {r['filename']}  •  {r['timestamp']}"
            for r in rows
        ]
        self.recent_label.configure(text="\n".join(lines) if lines else "No operations recorded yet.")

    # Encryption form.
    def build_encrypt(self):
        p = self.page("Encrypt")
        self.heading(p, "Lock It Down", "Seal it with a password only you know.")
        layout = ctk.CTkFrame(p, fg_color="transparent")
        layout.pack(fill="x", padx=8, pady=8)
        layout.grid_columnconfigure(0, weight=3)
        layout.grid_columnconfigure(1, weight=1)
        card = ctk.CTkFrame(layout, corner_radius=14, fg_color=self.colors["surface"], border_width=1, border_color=self.colors["border"])
        card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        explainer = ctk.CTkFrame(layout, corner_radius=14, fg_color=self.colors["surface"], border_width=1, border_color=self.colors["border"])
        explainer.grid(row=0, column=1, sticky="nsew")
        ctk.CTkLabel(explainer, text="How your file is shielded", font=ctk.CTkFont(size=15, weight="bold")).pack(anchor="w", padx=16, pady=(18, 12))
        for number, title, detail in [
            ("1", "Encrypt", "Your file is locked with AES-256-GCM."),
            ("2", "Sign", "The package is signed with Ed25519."),
            ("3", "Recover", "A recovery key is added automatically.")
        ]:
            line = ctk.CTkFrame(explainer, fg_color="transparent")
            line.pack(fill="x", padx=14, pady=8)
            ctk.CTkLabel(line, text=number, width=26, height=26, corner_radius=13, fg_color="#3B2A63").pack(side="left", padx=(0, 9))
            textcol = ctk.CTkFrame(line, fg_color="transparent")
            textcol.pack(side="left", fill="x", expand=True)
            ctk.CTkLabel(textcol, text=title, font=ctk.CTkFont(weight="bold")).pack(anchor="w")
            ctk.CTkLabel(textcol, text=detail, wraplength=180, justify="left", text_color="#8C9BB5").pack(anchor="w")
        self.encrypt_file_label = ctk.CTkLabel(card, text="No file selected yet\nChoose a document, image, archive or any file from your computer.", anchor="w", justify="left", wraplength=640, text_color="#A9B8CE")
        self.encrypt_file_label.pack(fill="x", padx=16, pady=(16, 8))
        self.encrypt_browse = ctk.CTkButton(card, text="＋  Browse files", height=38, corner_radius=9, fg_color="#263448", hover_color="#39465B", command=self.choose_encrypt_file)
        self.encrypt_browse.pack(anchor="w", padx=16, pady=(0, 15))
        self.add_button_hover(self.encrypt_browse, "#263448", "#39465B")
        ctk.CTkLabel(card, text="CREATE AN ENCRYPTION PASSWORD", text_color="#C5D3E8", font=ctk.CTkFont(size=11, weight="bold")).pack(anchor="w", padx=16)
        self.encrypt_password = ctk.CTkEntry(card, show="•", height=42, corner_radius=9, placeholder_text="Use a long, unique password")
        self.encrypt_password.pack(fill="x", padx=16, pady=(5, 4))
        self.password_hint = ctk.CTkLabel(card, text="Use 12+ characters. A passphrase is easier to remember and harder to guess.",
                                          text_color="#8295B2", font=ctk.CTkFont(size=10))
        self.password_hint.pack(anchor="w", padx=16, pady=(0, 8))
        self.encrypt_password.bind("<KeyRelease>", self.update_password_feedback)
        ctk.CTkLabel(card, text="SIGNING KEY PASSPHRASE", text_color="#C5D3E8", font=ctk.CTkFont(size=11, weight="bold")).pack(anchor="w", padx=16)
        self.signing_password = ctk.CTkEntry(card, show="•", height=42, corner_radius=9, placeholder_text="Passphrase for your signing key")
        self.signing_password.pack(fill="x", padx=16, pady=(4, 12))
        ctk.CTkLabel(
            card, text="✓  Recovery protection is added automatically. You do not need to enter your recovery key here.",
            text_color=("#24865D", "#54C18A")
        ).pack(anchor="w", padx=16, pady=(0, 12))
        self.encrypt_button = ctk.CTkButton(card, text="🔒  Secure my file", height=48, corner_radius=11, font=ctk.CTkFont(size=14, weight="bold"), fg_color="#8B5CF6", hover_color="#6D42D8", border_width=1, border_color="#A78BFA", command=self.start_encryption)
        self.encrypt_button.pack(fill="x", padx=16, pady=(0, 16))
        self.add_button_hover(self.encrypt_button, "#8B5CF6", "#6D42D8", "#A78BFA", "#C4B5FD")

    @staticmethod
    def file_summary(path):
        try:
            size = os.path.getsize(path)
            if size < 1024:
                size_text = f"{size} B"
            elif size < 1024 ** 2:
                size_text = f"{size / 1024:.1f} KB"
            elif size < 1024 ** 3:
                size_text = f"{size / (1024 ** 2):.1f} MB"
            else:
                size_text = f"{size / (1024 ** 3):.2f} GB"
            return f"✓  {Path(path).name}    •    {size_text}\n{path}"
        except OSError:
            return path

    def choose_encrypt_file(self):
        path = filedialog.askopenfilename(title="Choose a file to protect")
        if path:
            self.selected_file = path
            self.encrypt_file_label.configure(text=self.file_summary(path))

    def update_password_feedback(self, _event=None):
        value = self.encrypt_password.get()
        length = len(value)
        if not value:
            message, color = "Use 12+ characters. A passphrase is easier to remember and harder to guess.", "#8295B2"
        elif length < 8:
            message, color = "Too short — use at least 12 characters.", "#F08A82"
        elif length < 12:
            message, color = "Getting there — make it longer and unique.", "#F2C46D"
        elif length >= 16:
            message, color = "Good length. Make sure this password is unique.", "#42D6A0"
        else:
            message, color = "Good start. Consider a longer, unique passphrase.", "#75E7C5"
        self.password_hint.configure(text=message, text_color=color)

    def start_encryption(self):
        path = self.selected_file
        password = self.encrypt_password.get()
        signing_password = self.signing_password.get()
        if not path or not os.path.isfile(path):
            messagebox.showwarning("Missing File", "Please select an existing file.")
            return
        if not password:
            messagebox.showwarning("Missing Password", "Enter an encryption password.")
            return
        if not signing_password:
            messagebox.showwarning("Missing Passphrase", "Enter your private-key passphrase.")
            return
        self.set_busy(True, "● Encrypting...")
        threading.Thread(target=self.encryption_worker, args=(path, password, signing_password), daemon=True).start()

    def encryption_worker(self, path, password, signing_password):
        try:
            output = run_cybershield(path, password, signing_password)
            self.results.put(("success", "ENCRYPTION", path, output))
        except Exception as error:
            self.results.put(("error", "ENCRYPTION", path, str(error)))

    # Decryption form preserves password and manual MRK paths.
    def build_decrypt(self):
        p = self.page("Decrypt & Recover")
        self.heading(p, "Decrypt & Recover", "Forgot the password? Your recovery key has your back.")
        layout = ctk.CTkFrame(p, fg_color="transparent")
        layout.pack(fill="x", padx=8, pady=8)
        layout.grid_columnconfigure(0, weight=3)
        layout.grid_columnconfigure(1, weight=1)
        card = ctk.CTkFrame(layout, corner_radius=14, fg_color=self.colors["surface"], border_width=1, border_color=self.colors["border"])
        card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        explainer = ctk.CTkFrame(layout, corner_radius=14, fg_color=self.colors["surface"], border_width=1, border_color=self.colors["border"])
        explainer.grid(row=0, column=1, sticky="nsew")
        ctk.CTkLabel(explainer, text="Back in 3 steps", font=ctk.CTkFont(size=15, weight="bold")).pack(anchor="w", padx=16, pady=(18, 12))
        for number, title, detail in [
            ("1", "Choose package", "Select a .cshield file."),
            ("2", "Verify identity", "Use your password or Master Recovery Key."),
            ("3", "Restore", "Get your original file back.")
        ]:
            line = ctk.CTkFrame(explainer, fg_color="transparent")
            line.pack(fill="x", padx=14, pady=8)
            ctk.CTkLabel(line, text=number, width=26, height=26, corner_radius=13, fg_color="#3B2A63").pack(side="left", padx=(0, 9))
            textcol = ctk.CTkFrame(line, fg_color="transparent")
            textcol.pack(side="left", fill="x", expand=True)
            ctk.CTkLabel(textcol, text=title, font=ctk.CTkFont(weight="bold")).pack(anchor="w")
            ctk.CTkLabel(textcol, text=detail, wraplength=180, justify="left", text_color="#8C9BB5").pack(anchor="w")
        self.decrypt_file_label = ctk.CTkLabel(card, text="No package selected yet\nChoose the .cshield file you want to restore.", anchor="w", justify="left", wraplength=640, text_color="#A9B8CE")
        self.decrypt_file_label.pack(fill="x", padx=16, pady=(16, 8))
        self.decrypt_browse = ctk.CTkButton(
            card, text="＋  Choose protected package", height=38, corner_radius=9, fg_color="#263448", hover_color="#39465B", command=self.choose_decrypt_file
        )
        self.decrypt_browse.pack(anchor="w", padx=16, pady=(0, 16))
        self.add_button_hover(self.decrypt_browse, "#263448", "#39465B")
        ctk.CTkLabel(card, text="CHOOSE HOW TO UNLOCK", text_color="#C5D3E8", font=ctk.CTkFont(size=11, weight="bold")).pack(anchor="w", padx=16)
        self.decrypt_method = tk.StringVar(value="password")
        self.password_radio = ctk.CTkRadioButton(
            card, text="Password  ·  I know my password", variable=self.decrypt_method,
            value="password", command=self.update_decrypt_fields
        )
        self.password_radio.pack(anchor="w", padx=18, pady=(10, 4))
        self.recovery_radio = ctk.CTkRadioButton(
            card, text="Recovery key  ·  I forgot my password", variable=self.decrypt_method,
            value="recovery", command=self.update_decrypt_fields
        )
        self.recovery_radio.pack(anchor="w", padx=18, pady=(4, 10))
        self.password_label = ctk.CTkLabel(card, text="Decryption password")
        self.decrypt_password = ctk.CTkEntry(card, show="*", height=40, corner_radius=9)
        self.recovery_label = ctk.CTkLabel(card, text="Saved Master Recovery Key")
        self.recovery_entry = ctk.CTkEntry(card, show="*", height=40, corner_radius=9)
        self.decrypt_button = ctk.CTkButton(
            card, text="🔓  Unlock and restore file", height=48, corner_radius=11, font=ctk.CTkFont(size=14, weight="bold"), fg_color="#8B5CF6", hover_color="#6D42D8", border_width=1, border_color="#A78BFA", command=self.start_decryption
        )
        self.decrypt_button.pack(fill="x", padx=16, pady=(20, 16))
        self.add_button_hover(self.decrypt_button, "#8B5CF6", "#6D42D8", "#A78BFA", "#C4B5FD")
        self.update_decrypt_fields()

    def update_decrypt_fields(self):
        for w in (self.password_label, self.decrypt_password, self.recovery_label, self.recovery_entry):
            w.pack_forget()
        if self.decrypt_method.get() == "password":
            self.password_label.pack(anchor="w", padx=16, pady=(5, 3))
            self.decrypt_password.pack(fill="x", padx=16, pady=(0, 10))
        else:
            self.recovery_label.pack(anchor="w", padx=16, pady=(5, 3))
            self.recovery_entry.pack(fill="x", padx=16, pady=(0, 10))

    def choose_decrypt_file(self):
        path = filedialog.askopenfilename(
            title="Select CyberShield package",
            filetypes=[("CyberShield files", "*.cshield")]
        )
        if path:
            self.selected_package = path
            self.decrypt_file_label.configure(text=self.file_summary(path))

    def start_decryption(self):
        path = self.selected_package
        if not path or not os.path.isfile(path):
            messagebox.showwarning("Missing Package", "Select an existing .cshield package.")
            return
        password = recovery_key = None
        if self.decrypt_method.get() == "password":
            password = self.decrypt_password.get()
            if not password:
                messagebox.showwarning("Missing Password", "Enter the original encryption password.")
                return
        else:
            try:
                recovery_key = validate_master_recovery_key(self.recovery_entry.get().strip()).hex()
            except ValueError as error:
                messagebox.showerror("Invalid Recovery Key", str(error))
                return
        self.set_busy(True, "● Verifying and restoring...")
        threading.Thread(
            target=self.decryption_worker, args=(path, password, recovery_key), daemon=True
        ).start()

    def decryption_worker(self, path, password, recovery_key):
        try:
            output = receive_file(path, password=password, recovery_key=recovery_key)
            self.results.put(("success", "DECRYPTION", path, output))
        except Exception as error:
            self.results.put(("error", "DECRYPTION", path, str(error)))

    # Activity history.
    def build_activity(self):
        p = self.page("Activity")
        self.heading(p, "Activity", "Every successful lock and unlock, kept on your device.")
        toolbar = ctk.CTkFrame(p, fg_color="transparent")
        toolbar.pack(fill="x", padx=15, pady=(0, 10))
        self.activity_search = ctk.CTkEntry(toolbar, placeholder_text="⌕  Search by file name", width=300)
        self.activity_search.pack(side="left", padx=(0, 8))
        self.activity_search.bind("<KeyRelease>", lambda _event: self.refresh_activity())
        self.activity_filter = ctk.CTkSegmentedButton(toolbar, values=["All", "Encrypted", "Restored"], command=lambda _: self.refresh_activity())
        self.activity_filter.set("All")
        self.activity_filter.pack(side="left", padx=4)
        ctk.CTkButton(toolbar, text="Refresh", width=90, command=self.refresh_activity).pack(side="right")
        self.activity_frame = ctk.CTkFrame(p, corner_radius=14, fg_color=self.colors["surface"], border_width=1, border_color=self.colors["border"])
        self.activity_frame.pack(fill="x", padx=15, pady=10)

    def refresh_activity(self):
        if not hasattr(self, "activity_frame"):
            return
        for child in self.activity_frame.winfo_children():
            child.destroy()
        rows = get_recent_activity(100)
        query = self.activity_search.get().strip().lower() if hasattr(self, "activity_search") else ""
        selected = self.activity_filter.get() if hasattr(self, "activity_filter") else "All"
        if selected == "Encrypted":
            rows = [r for r in rows if r["operation"] == "ENCRYPTION"]
        elif selected == "Restored":
            rows = [r for r in rows if r["operation"] == "DECRYPTION"]
        if query:
            rows = [r for r in rows if query in r["filename"].lower()]
        if not rows:
            ctk.CTkLabel(self.activity_frame, text="Nothing here yet\nYour successful encryptions and restorations will appear here.", text_color="#9AAAC3", justify="left").pack(
                anchor="w", padx=15, pady=16
            )
            return
        for row in rows:
            label = "ENCRYPTED" if row["operation"] == "ENCRYPTION" else "RESTORED"
            ctk.CTkLabel(
                self.activity_frame,
                text=f"{label}\n{row['filename']}\n{row['timestamp']}\nSaved to: {row['output_path']}",
                justify="left", anchor="w"
            ).pack(fill="x", padx=15, pady=10)

    # Settings.
    def build_settings(self):
        p = self.page("Settings")
        self.heading(p, "Settings", "Make CyberShield yours.")
        card = ctk.CTkFrame(p, corner_radius=14, fg_color=self.colors["surface"], border_width=1, border_color=self.colors["border"])
        card.pack(fill="x", padx=15, pady=8)
        ctk.CTkLabel(card, text="Appearance", font=ctk.CTkFont(size=16, weight="bold")).pack(
            anchor="w", padx=16, pady=(16, 6)
        )
        self.appearance = ctk.CTkOptionMenu(
            card, values=["Dark", "Light", "System"], command=self.change_appearance
        )
        self.appearance.set(self.settings["appearance"])
        self.appearance.pack(anchor="w", padx=16, pady=(0, 16))
        ctk.CTkLabel(
            card, text=f"CyberShield keeps its activity history and preferences on this computer.\n{APP_DATA_DIR}",
            justify="left", wraplength=700, text_color="#9AAAC3"
        ).pack(anchor="w", padx=16, pady=(0, 10))
        ctk.CTkButton(card, text="📁  Open data folder", width=170, height=36,
                      fg_color="#263448", hover_color="#39465B",
                      command=self.open_data_folder).pack(anchor="w", padx=16, pady=(0, 16))

        info = ctk.CTkFrame(p, corner_radius=14, fg_color=self.colors["surface"], border_width=1, border_color=self.colors["border"])
        info.pack(fill="x", padx=15, pady=8)
        ctk.CTkLabel(info, text="Security components", font=ctk.CTkFont(size=16, weight="bold")).pack(
            anchor="w", padx=16, pady=(16, 6)
        )
        ctk.CTkLabel(
            info,
            text="AES-256-GCM  •  Argon2id  •  Ed25519\nSQLite stores activity only. Your Master Recovery Key is not stored in the database or settings file.",
            justify="left", wraplength=640
        ).pack(anchor="w", padx=16, pady=(0, 16))

    def open_data_folder(self):
        import subprocess
        try:
            if os.name == "nt":
                os.startfile(str(APP_DATA_DIR))
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(APP_DATA_DIR)])
            else:
                subprocess.Popen(["xdg-open", str(APP_DATA_DIR)])
        except Exception as error:
            messagebox.showerror("Could not open folder", str(error), parent=self.root)

    def change_appearance(self, value):
        self.settings["appearance"] = value
        save_settings(self.settings)
        ctk.set_appearance_mode(value)

    # Worker completion is handled on the Tk main thread.
    def set_busy(self, busy, status_text="● Ready"):
        self.busy = busy
        self.status.configure(
            text=status_text,
            text_color="#FFD27A" if busy else "#36D99B",
            fg_color="#44351B" if busy else "#12382F"
        )
        state = "disabled" if busy else "normal"
        for name in (
            "encrypt_button", "decrypt_button", "encrypt_browse",
            "decrypt_browse", "password_radio", "recovery_radio"
        ):
            widget = getattr(self, name, None)
            if widget is not None:
                widget.configure(state=state)

    def poll_results(self):
        try:
            while True:
                status, operation, source_path, result = self.results.get_nowait()
                self.set_busy(False)
                if status == "success":
                    output = str(result)
                    try:
                        record_operation(operation, Path(source_path).name, output)
                    except Exception as db_error:
                        messagebox.showwarning(
                            "History Warning",
                            f"The file operation succeeded, but history could not be saved:\n{db_error}",
                            parent=self.root
                        )

                    if operation == "ENCRYPTION":
                        self.encrypt_password.delete(0, "end")
                        self.signing_password.delete(0, "end")
                        message = "Encryption completed successfully."
                    else:
                        self.decrypt_password.delete(0, "end")
                        self.recovery_entry.delete(0, "end")
                        message = "Decryption and restoration completed successfully."

                    self.refresh_dashboard()
                    self.refresh_activity()
                    messagebox.showinfo("CyberShield", f"{message}\n\nOutput:\n{output}", parent=self.root)
                else:
                    self.status.configure(text="● Operation failed", text_color="#D9534F")
                    messagebox.showerror("CyberShield Error", str(result), parent=self.root)
        except queue.Empty:
            pass

        if self.root.winfo_exists():
            self.root.after(200, self.poll_results)

    def close_app(self):
        if self.busy:
            messagebox.showwarning(
                "Operation in progress",
                "Wait for the current file operation to finish before closing CyberShield.",
                parent=self.root
            )
            return
        self.root.destroy()


if __name__ == "__main__":
    root = ctk.CTk()
    app = CyberShieldGUI(root)
    if root.winfo_exists():
        root.mainloop()
