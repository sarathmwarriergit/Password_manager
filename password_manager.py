import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import webbrowser
import csv
import io
import os
import base64

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


VAULT_FILE = "vault.dat"  # encrypted CSV stored here


def derive_key(master_password: str, salt: bytes) -> bytes:
    """
    Derive a Fernet key from the master password and salt using PBKDF2.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))
    return key


def encrypt_data(master_password: str, plaintext: bytes) -> bytes:
    """
    Encrypt plaintext with a key derived from master_password.
    Returns: salt + ciphertext
    """
    salt = os.urandom(16)
    key = derive_key(master_password, salt)
    f = Fernet(key)
    token = f.encrypt(plaintext)
    return salt + token


def decrypt_data(master_password: str, data: bytes) -> bytes:
    """
    Decrypt data using master_password.
    Expects data format: salt (16 bytes) + ciphertext.
    """
    if len(data) < 16:
        raise ValueError("Corrupted vault file")
    salt = data[:16]
    token = data[16:]
    key = derive_key(master_password, salt)
    f = Fernet(key)
    return f.decrypt(token)


class PasswordManagerApp:
    def __init__(self, master):
        self.master = master
        self.master.title("Portable Password Vault")
        self.master.resizable(False, False)

        self.master_password = None
        self.entries = []  # list of dicts: {"url": ..., "username": ..., "password": ...}

        self._build_ui()
        self._load_or_init_vault()

    # ---------- UI SETUP ----------

    def _build_ui(self):
        # Frame for table
        table_frame = ttk.Frame(self.master, padding=10)
        table_frame.grid(row=0, column=0, sticky="nsew")

        self.tree = ttk.Treeview(
            table_frame,
            columns=("url", "username"),
            show="headings",
            height=10,
        )
        self.tree.heading("url", text="URL")
        self.tree.heading("username", text="Username")
        self.tree.column("url", width=260)
        self.tree.column("username", width=180)

        self.tree.grid(row=0, column=0, columnspan=3, sticky="nsew")

        # Scrollbar for tree
        scrollbar = ttk.Scrollbar(
            table_frame, orient="vertical", command=self.tree.yview
        )
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.grid(row=0, column=3, sticky="ns")

        # Double-click to edit
        self.tree.bind("<Double-1>", self._on_tree_double_click)

        # Frame for inputs
        input_frame = ttk.Frame(self.master, padding=10)
        input_frame.grid(row=1, column=0, sticky="ew")

        ttk.Label(input_frame, text="URL:").grid(row=0, column=0, sticky="w")
        self.url_entry = ttk.Entry(input_frame, width=50)
        self.url_entry.grid(row=0, column=1, columnspan=3, sticky="ew", pady=2)

        ttk.Label(input_frame, text="Username:").grid(row=1, column=0, sticky="w")
        self.username_entry = ttk.Entry(input_frame, width=30)
        self.username_entry.grid(row=1, column=1, sticky="ew", pady=2)

        ttk.Label(input_frame, text="Password:").grid(row=2, column=0, sticky="w")
        self.password_entry = ttk.Entry(input_frame, width=30, show="*")
        self.password_entry.grid(row=2, column=1, sticky="ew", pady=2)

        # Buttons
        button_frame = ttk.Frame(self.master, padding=(10, 0, 10, 10))
        button_frame.grid(row=2, column=0, sticky="ew")

        add_button = ttk.Button(button_frame, text="Add Entry", command=self.add_entry)
        add_button.grid(row=0, column=0, padx=5, pady=5, sticky="ew")

        edit_button = ttk.Button(
            button_frame, text="Edit Selected", command=self.edit_selected
        )
        edit_button.grid(row=0, column=1, padx=5, pady=5, sticky="ew")

        delete_button = ttk.Button(
            button_frame, text="Delete Selected", command=self.delete_selected
        )
        delete_button.grid(row=0, column=2, padx=5, pady=5, sticky="ew")

        open_button = ttk.Button(
            button_frame, text="Open URL", command=self.open_selected_url
        )
        open_button.grid(row=0, column=3, padx=5, pady=5, sticky="ew")

        view_pwd_button = ttk.Button(
            button_frame, text="View Password", command=self.view_selected_password
        )
        view_pwd_button.grid(row=0, column=4, padx=5, pady=5, sticky="ew")

        copy_button = ttk.Button(
            button_frame, text="Copy Password", command=self.copy_selected_password
        )
        copy_button.grid(row=0, column=5, padx=5, pady=5, sticky="ew")

        # Some basic resizing behavior
        self.master.grid_columnconfigure(0, weight=1)
        input_frame.grid_columnconfigure(1, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

    # ---------- VAULT / MASTER PASSWORD ----------

    def _prompt_new_master_password(self):
        while True:
            pwd1 = simpledialog.askstring(
                "Create Master Password",
                "Set a master password:",
                show="*",
                parent=self.master,
            )
            if pwd1 is None:
                # User cancelled
                self.master.destroy()
                return None

            pwd2 = simpledialog.askstring(
                "Confirm Master Password",
                "Re-enter master password:",
                show="*",
                parent=self.master,
            )
            if pwd2 is None:
                self.master.destroy()
                return None

            if not pwd1.strip():
                messagebox.showerror(
                    "Error",
                    "Master password cannot be empty.",
                    parent=self.master,
                )
                continue

            if pwd1 != pwd2:
                messagebox.showerror(
                    "Error",
                    "Passwords do not match. Try again.",
                    parent=self.master,
                )
                continue

            return pwd1

    def _load_or_init_vault(self):
        if not os.path.exists(VAULT_FILE):
            # First time use: create master password and empty vault
            mp = self._prompt_new_master_password()
            if mp is None:
                return
            self.master_password = mp
            self.entries = []
            self._save_vault()
            self._refresh_tree()
            messagebox.showinfo(
                "Vault Created",
                "New vault created. Remember your master password!\n"
                "If you forget it, your data cannot be recovered.",
                parent=self.master,
            )
        else:
            # Existing vault: ask for master password and load
            while True:
                mp = simpledialog.askstring(
                    "Master Password",
                    "Enter your master password:",
                    show="*",
                    parent=self.master,
                )
                if mp is None:
                    self.master.destroy()
                    return

                try:
                    self.master_password = mp
                    self._load_vault()
                    self._refresh_tree()
                    break
                except InvalidToken:
                    messagebox.showerror(
                        "Error",
                        "Incorrect master password.",
                        parent=self.master,
                    )
                except Exception as e:
                    messagebox.showerror(
                        "Error",
                        f"Could not open vault: {e}",
                        parent=self.master,
                    )
                    self.master.destroy()
                    return

    def _load_vault(self):
        if not os.path.exists(VAULT_FILE):
            self.entries = []
            return

        with open(VAULT_FILE, "rb") as f:
            data = f.read()

        if not data:
            self.entries = []
            return

        plaintext = decrypt_data(self.master_password, data)
        text = plaintext.decode("utf-8")

        if not text.strip():
            self.entries = []
            return

        self.entries = []
        csv_file = io.StringIO(text)
        reader = csv.DictReader(csv_file)
        for row in reader:
            self.entries.append(
                {
                    "url": row.get("url", ""),
                    "username": row.get("username", ""),
                    "password": row.get("password", ""),
                }
            )

    def _save_vault(self):
        # Convert entries to CSV text in memory
        output = io.StringIO()
        fieldnames = ["url", "username", "password"]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for entry in self.entries:
            writer.writerow(entry)

        plaintext = output.getvalue().encode("utf-8")
        encrypted = encrypt_data(self.master_password, plaintext)

        with open(VAULT_FILE, "wb") as f:
            f.write(encrypted)

    def _refresh_tree(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        for idx, entry in enumerate(self.entries):
            self.tree.insert(
                "", "end", iid=str(idx), values=(entry["url"], entry["username"])
            )

    # ---------- HELPERS ----------

    def _get_selected_entry(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo(
                "No Selection",
                "Please select an entry first.",
                parent=self.master,
            )
            return None, None
        idx = int(selected[0])
        if 0 <= idx < len(self.entries):
            return idx, self.entries[idx]
        return None, None

    def _on_tree_double_click(self, event):
        self.edit_selected()

    # ---------- ACTIONS ----------

    def add_entry(self):
        url = self.url_entry.get().strip()
        username = self.username_entry.get().strip()
        password = self.password_entry.get().strip()

        if not url or not username or not password:
            messagebox.showwarning(
                "Missing Data",
                "Please fill URL, username, and password.",
                parent=self.master,
            )
            return

        self.entries.append(
            {"url": url, "username": username, "password": password}
        )
        self._save_vault()
        self._refresh_tree()

        # Clear inputs
        self.url_entry.delete(0, tk.END)
        self.username_entry.delete(0, tk.END)
        self.password_entry.delete(0, tk.END)

    def edit_selected(self):
        idx, entry = self._get_selected_entry()
        if entry is None:
            return

        # Small dialog to edit the entry
        edit_win = tk.Toplevel(self.master)
        edit_win.title("Edit Entry")
        edit_win.resizable(False, False)
        edit_win.transient(self.master)
        edit_win.grab_set()

        ttk.Label(edit_win, text="URL:").grid(row=0, column=0, sticky="w", padx=10, pady=5)
        url_var = tk.StringVar(value=entry["url"])
        url_entry = ttk.Entry(edit_win, textvariable=url_var, width=50)
        url_entry.grid(row=0, column=1, padx=10, pady=5)

        ttk.Label(edit_win, text="Username:").grid(row=1, column=0, sticky="w", padx=10, pady=5)
        user_var = tk.StringVar(value=entry["username"])
        user_entry = ttk.Entry(edit_win, textvariable=user_var, width=30)
        user_entry.grid(row=1, column=1, padx=10, pady=5)

        ttk.Label(edit_win, text="Password:").grid(row=2, column=0, sticky="w", padx=10, pady=5)
        pwd_var = tk.StringVar(value=entry["password"])
        pwd_entry = ttk.Entry(edit_win, textvariable=pwd_var, width=30, show="*")
        pwd_entry.grid(row=2, column=1, padx=10, pady=5)

        def save_changes():
            new_url = url_var.get().strip()
            new_user = user_var.get().strip()
            new_pwd = pwd_var.get().strip()

            if not new_url or not new_user or not new_pwd:
                messagebox.showwarning(
                    "Missing Data",
                    "URL, username, and password cannot be empty.",
                    parent=edit_win,
                )
                return

            self.entries[idx] = {
                "url": new_url,
                "username": new_user,
                "password": new_pwd,
            }
            self._save_vault()
            self._refresh_tree()
            edit_win.destroy()

        save_button = ttk.Button(edit_win, text="Save", command=save_changes)
        save_button.grid(row=3, column=0, columnspan=2, pady=10)

        edit_win.bind("<Return>", lambda e: save_changes())

    def delete_selected(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo(
                "No Selection",
                "Please select an entry to delete.",
                parent=self.master,
            )
            return

        idx = int(selected[0])

        confirm = messagebox.askyesno(
            "Confirm Delete",
            "Are you sure you want to delete the selected entry?",
            parent=self.master,
        )
        if not confirm:
            return

        if 0 <= idx < len(self.entries):
            self.entries.pop(idx)
            self._save_vault()
            self._refresh_tree()

    def open_selected_url(self):
        _, entry = self._get_selected_entry()
        if not entry:
            return
        url = entry["url"].strip()
        if not url.startswith("http://") and not url.startswith("https://"):
            url = "https://" + url
        webbrowser.open(url)

    def view_selected_password(self):
        _, entry = self._get_selected_entry()
        if not entry:
            return
        # Show the password in a popup (only possible because user is already unlocked with master password)
        pwd = entry["password"]
        messagebox.showinfo(
            "Password",
            f"Password: {pwd}",
            parent=self.master,
        )

    def copy_selected_password(self):
        _, entry = self._get_selected_entry()
        if not entry:
            return
        pwd = entry["password"]
        self.master.clipboard_clear()
        self.master.clipboard_append(pwd)
        messagebox.showinfo(
            "Password Copied",
            "Password copied to clipboard.",
            parent=self.master,
        )


def main():
    root = tk.Tk()
    app = PasswordManagerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
