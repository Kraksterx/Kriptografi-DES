"""Aplikasi GUI Tkinter untuk enkripsi dan dekripsi DES."""

import os
import sys
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from des.modes import decrypt, encrypt
from des.utils import bytes_to_hex, hex_to_bytes


class DesApp(tk.Tk):
    def __init__(self) -> None:
        """Inisialisasi komponen antarmuka enkripsi dan dekripsi DES."""
        super().__init__()
        self.title("DES - Enkripsi & Dekripsi")
        self.geometry("900x650")
        self.minsize(800, 550)

        main_frame = ttk.Frame(self)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        self._build_crypto_ui(main_frame)

    def _build_crypto_ui(self, parent: ttk.Frame) -> None:
        """Bangun kontrol konfigurasi kunci, mode, serta panel enkripsi dan dekripsi."""
        config_frame = ttk.LabelFrame(parent, text="Konfigurasi Kunci & Mode", padding=10)
        config_frame.pack(fill=tk.X, padx=10, pady=5)

        ttk.Label(config_frame, text="Kunci DES (16 Hex):").grid(row=0, column=0, sticky=tk.W, padx=5, pady=5)
        self.key_var = tk.StringVar(value="133457799BBCDFF1")
        key_entry = ttk.Entry(config_frame, textvariable=self.key_var, width=28, font=("Consolas", 10))
        key_entry.grid(row=0, column=1, sticky=tk.W, padx=5, pady=5)

        ttk.Button(config_frame, text="Kunci Acak", command=self._generate_random_key).grid(
            row=0, column=2, padx=5, pady=5
        )

        ttk.Label(config_frame, text="Mode Operasi:").grid(row=0, column=3, sticky=tk.W, padx=(20, 5), pady=5)
        self.mode_var = tk.StringVar(value="CBC")
        ttk.Radiobutton(config_frame, text="CBC", variable=self.mode_var, value="CBC").grid(
            row=0, column=4, padx=5, pady=5
        )
        ttk.Radiobutton(config_frame, text="ECB", variable=self.mode_var, value="ECB").grid(
            row=0, column=5, padx=5, pady=5
        )

        self.input_type_var = tk.StringVar(value="text")
        type_frame = ttk.Frame(config_frame)
        type_frame.grid(row=1, column=0, columnspan=6, sticky=tk.W, pady=(5, 0))
        ttk.Label(type_frame, text="Tipe Data:").pack(side=tk.LEFT, padx=5)
        ttk.Radiobutton(
            type_frame, text="Teks", variable=self.input_type_var, value="text", command=self._toggle_input_type
        ).pack(side=tk.LEFT, padx=5)
        ttk.Radiobutton(
            type_frame, text="File", variable=self.input_type_var, value="file", command=self._toggle_input_type
        ).pack(side=tk.LEFT, padx=5)

        body_frame = ttk.Frame(parent)
        body_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        self.enc_frame = ttk.LabelFrame(body_frame, text="Enkripsi", padding=10)
        self.enc_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 5))

        self.dec_frame = ttk.LabelFrame(body_frame, text="Dekripsi", padding=10)
        self.dec_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=(5, 0))

        self._setup_encryption_panel(self.enc_frame)
        self._setup_decryption_panel(self.dec_frame)

    def _setup_encryption_panel(self, parent: ttk.Frame) -> None:
        """Bangun widget input teks/file dan output ciphertext."""
        self.enc_file_frame = ttk.Frame(parent)
        self.enc_file_path_var = tk.StringVar()
        ttk.Button(self.enc_file_frame, text="Pilih File Plaintext", command=self._browse_enc_file).pack(
            anchor=tk.W, pady=2
        )
        ttk.Label(self.enc_file_frame, textvariable=self.enc_file_path_var, foreground="gray").pack(
            anchor=tk.W, pady=2
        )

        self.enc_text_label = ttk.Label(parent, text="Plaintext:")
        self.enc_text_label.pack(anchor=tk.W)
        self.enc_text_input = tk.Text(parent, height=8, font=("Consolas", 10))
        self.enc_text_input.pack(fill=tk.BOTH, expand=True, pady=4)
        self.enc_text_input.insert(tk.END, "Kami dari Kelompok 2 Algoritma DES")

        ttk.Button(parent, text="Enkripsi Sekarang ->", command=self._do_encrypt).pack(pady=6)

        ttk.Label(parent, text="Ciphertext (Hex):").pack(anchor=tk.W)
        self.enc_hex_output = tk.Text(parent, height=8, font=("Consolas", 10))
        self.enc_hex_output.pack(fill=tk.BOTH, expand=True, pady=4)

    def _setup_decryption_panel(self, parent: ttk.Frame) -> None:
        """Bangun widget input ciphertext hex/file dan output plaintext."""
        self.dec_file_frame = ttk.Frame(parent)
        self.dec_file_path_var = tk.StringVar()
        ttk.Button(self.dec_file_frame, text="Pilih File Terenkripsi", command=self._browse_dec_file).pack(
            anchor=tk.W, pady=2
        )
        ttk.Label(self.dec_file_frame, textvariable=self.dec_file_path_var, foreground="gray").pack(
            anchor=tk.W, pady=2
        )

        self.dec_text_label = ttk.Label(parent, text="Ciphertext (Hex):")
        self.dec_text_label.pack(anchor=tk.W)
        self.dec_text_input = tk.Text(parent, height=8, font=("Consolas", 10))
        self.dec_text_input.pack(fill=tk.BOTH, expand=True, pady=4)

        ttk.Button(parent, text="<- Dekripsi Sekarang", command=self._do_decrypt).pack(pady=6)

        ttk.Label(parent, text="Hasil Dekripsi (Plaintext):").pack(anchor=tk.W)
        self.dec_plain_output = tk.Text(parent, height=8, font=("Consolas", 10))
        self.dec_plain_output.pack(fill=tk.BOTH, expand=True, pady=4)

    def _toggle_input_type(self) -> None:
        """Alihkan tampilan antara mode teks dan mode berkas."""
        if self.input_type_var.get() == "file":
            self.enc_text_label.pack_forget()
            self.enc_text_input.pack_forget()
            self.enc_file_frame.pack(before=self.enc_frame.winfo_children()[3], fill=tk.X, pady=4)
            self.dec_text_label.pack_forget()
            self.dec_text_input.pack_forget()
            self.dec_file_frame.pack(before=self.dec_frame.winfo_children()[3], fill=tk.X, pady=4)
        else:
            self.enc_file_frame.pack_forget()
            self.dec_file_frame.pack_forget()
            self.enc_text_label.pack(before=self.enc_frame.winfo_children()[3], anchor=tk.W)
            self.enc_text_input.pack(before=self.enc_frame.winfo_children()[3], fill=tk.BOTH, expand=True, pady=4)
            self.dec_text_label.pack(before=self.dec_frame.winfo_children()[3], anchor=tk.W)
            self.dec_text_input.pack(before=self.dec_frame.winfo_children()[3], fill=tk.BOTH, expand=True, pady=4)

    def _generate_random_key(self) -> None:
        """Buat kunci acak delapan byte dalam format heksadesimal."""
        self.key_var.set(bytes_to_hex(os.urandom(8)))

    def _browse_enc_file(self) -> None:
        """Pilih berkas plaintext untuk dienkripsi."""
        path = filedialog.askopenfilename()
        if path:
            self.enc_file_path_var.set(path)

    def _browse_dec_file(self) -> None:
        """Pilih berkas ciphertext biner untuk didekripsi."""
        path = filedialog.askopenfilename()
        if path:
            self.dec_file_path_var.set(path)

    def _get_key(self) -> bytes | None:
        """Validasi dan ubah kunci heksadesimal menjadi bytes."""
        raw_key = self.key_var.get().strip()
        try:
            return hex_to_bytes(raw_key)
        except Exception as err:
            messagebox.showerror("Kunci Tidak Sah", f"Kunci harus berupa 16 karakter heksadesimal:\n{err}")
            return None

    def _do_encrypt(self) -> None:
        """Jalankan proses enkripsi teks atau berkas menggunakan mode terpilih."""
        key = self._get_key()
        if not key:
            return
        mode = self.mode_var.get()
        if self.input_type_var.get() == "text":
            plaintext = self.enc_text_input.get("1.0", tk.END).strip().encode("utf-8")
            if not plaintext:
                messagebox.showwarning("Peringatan", "Plaintext tidak boleh kosong.")
                return
            try:
                ciphertext = encrypt(plaintext, key, mode=mode)
                self.enc_hex_output.delete("1.0", tk.END)
                self.enc_hex_output.insert(tk.END, bytes_to_hex(ciphertext))
                self.dec_text_input.delete("1.0", tk.END)
                self.dec_text_input.insert(tk.END, bytes_to_hex(ciphertext))
            except Exception as err:
                messagebox.showerror("Gagal Enkripsi", str(err))
        else:
            file_path = self.enc_file_path_var.get()
            if not file_path or not os.path.isfile(file_path):
                messagebox.showwarning("Peringatan", "Pilih berkas plaintext yang sah.")
                return
            save_path = filedialog.asksaveasfilename(title="Simpan File Terenkripsi")
            if not save_path:
                return
            try:
                with open(file_path, "rb") as source:
                    data = source.read()
                ciphertext = encrypt(data, key, mode=mode)
                with open(save_path, "wb") as destination:
                    destination.write(ciphertext)
                self.enc_hex_output.delete("1.0", tk.END)
                self.enc_hex_output.insert(tk.END, f"File tersimpan di:\n{save_path}\nHex (preview 128 byte):\n{bytes_to_hex(ciphertext[:128])}")
                messagebox.showinfo("Sukses", "File berhasil dienkripsi!")
            except Exception as err:
                messagebox.showerror("Gagal Enkripsi File", str(err))

    def _do_decrypt(self) -> None:
        """Jalankan proses dekripsi ciphertext teks atau berkas."""
        key = self._get_key()
        if not key:
            return
        mode = self.mode_var.get()
        if self.input_type_var.get() == "text":
            raw_hex = self.dec_text_input.get("1.0", tk.END).strip().replace(" ", "").replace("\n", "")
            if not raw_hex:
                messagebox.showwarning("Peringatan", "Ciphertext hex tidak boleh kosong.")
                return
            try:
                ciphertext = hex_to_bytes(raw_hex)
                decrypted = decrypt(ciphertext, key, mode=mode)
                self.dec_plain_output.delete("1.0", tk.END)
                try:
                    self.dec_plain_output.insert(tk.END, decrypted.decode("utf-8"))
                except UnicodeDecodeError:
                    self.dec_plain_output.insert(tk.END, f"[Biner / Non-UTF8 Hex]:\n{bytes_to_hex(decrypted)}")
            except Exception as err:
                messagebox.showerror("Gagal Dekripsi", f"Gagal mendekripsi:\n{err}")
        else:
            file_path = self.dec_file_path_var.get()
            if not file_path or not os.path.isfile(file_path):
                messagebox.showwarning("Peringatan", "Pilih berkas terenkripsi yang sah.")
                return
            save_path = filedialog.asksaveasfilename(title="Simpan File Hasil Dekripsi")
            if not save_path:
                return
            try:
                with open(file_path, "rb") as source:
                    ciphertext = source.read()
                decrypted = decrypt(ciphertext, key, mode=mode)
                with open(save_path, "wb") as destination:
                    destination.write(decrypted)
                self.dec_plain_output.delete("1.0", tk.END)
                self.dec_plain_output.insert(tk.END, f"File tersimpan di:\n{save_path}")
                messagebox.showinfo("Sukses", "File berhasil didekripsi!")
            except Exception as err:
                messagebox.showerror("Gagal Dekripsi File", str(err))


def main() -> None:
    """Fungsi pembuka untuk memulai siklus event loop aplikasi Tkinter."""
    app = DesApp()
    app.mainloop()


if __name__ == "__main__":
    main()
