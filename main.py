
import tkinter as tk
from tkinter import ttk, messagebox
from scapy.all import AsyncSniffer, get_if_list
from packet_analyzer import analyze_packet
from queue import Queue, Empty
from datetime import datetime


class CyberFlux:

    def __init__(self, root):
        self.root = root
        self.root.title("TrackPack | Network Packet Analyzer")
        self.root.geometry("1100x650")
        self.root.configure(bg="#101827")

        self.sniffer = None
        self.queue = Queue()
        self.count = 0
        self.running = False

        self.create_ui()
        self.update_table()

    def create_ui(self):

        # Header
        tk.Label(
            self.root,
            text="TRACKPACK",
            font=("Segoe UI", 24, "bold"),
            fg="#38bdf8",
            bg="#101827"
        ).pack(pady=(15, 0))

        tk.Label(
            self.root,
            text="NETWORK PACKET ANALYZER",
            font=("Segoe UI", 11),
            fg="#94a3b8",
            bg="#101827"
        ).pack(pady=(0, 15))

        # Controls
        controls = tk.Frame(self.root, bg="#1e293b")
        controls.pack(fill="x", padx=15, pady=5)

        tk.Label(
            controls, text="Interface:",
            fg="white", bg="#1e293b"
        ).pack(side="left", padx=5)

        self.interface = ttk.Combobox(
            controls, values=get_if_list(),
            width=35, state="readonly"
        )
        self.interface.pack(side="left", padx=5)

        if get_if_list():
            self.interface.current(0)

        tk.Label(
            controls, text="Filter:",
            fg="white", bg="#1e293b"
        ).pack(side="left", padx=5)

        self.filter_entry = tk.Entry(
            controls, width=20,
            bg="#334155", fg="white",
            insertbackground="white"
        )
        self.filter_entry.pack(side="left", padx=5)
        self.filter_entry.insert(0, "ip")

        self.start_btn = tk.Button(
            controls, text="START CAPTURE",
            bg="#16a34a", fg="white",
            command=self.start_capture
        )
        self.start_btn.pack(side="left", padx=5)

        self.stop_btn = tk.Button(
            controls, text="STOP",
            bg="#dc2626", fg="white",
            command=self.stop_capture,
            state="disabled"
        )
        self.stop_btn.pack(side="left", padx=5)

        # Status
        self.status = tk.Label(
            self.root, text="● STOPPED | Packets: 0",
            fg="#f87171", bg="#101827",
            font=("Segoe UI", 11, "bold")
        )
        self.status.pack(pady=10)

        # Packet table
        frame = tk.Frame(self.root, bg="#101827")
        frame.pack(fill="both", expand=True, padx=15, pady=5)

        columns = (
            "No", "Time", "Source", "Destination",
            "Protocol", "Length", "Info"
        )

        self.table = ttk.Treeview(
            frame, columns=columns, show="headings"
        )

        widths = [50, 100, 180, 180, 90, 80, 250]

        for col, width in zip(columns, widths):
            self.table.heading(col, text=col)
            self.table.column(col, width=width)

        scrollbar = ttk.Scrollbar(
            frame, orient="vertical",
            command=self.table.yview
        )

        self.table.configure(yscrollcommand=scrollbar.set)
        self.table.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Details
        tk.Label(
            self.root, text="PACKET DETAILS",
            bg="#101827", fg="#38bdf8",
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w", padx=20, pady=(10, 0))

        self.details = tk.Text(
            self.root, height=5,
            bg="#1e293b", fg="white",
            insertbackground="white"
        )
        self.details.pack(fill="x", padx=15, pady=10)

        self.table.bind(
            "<<TreeviewSelect>>", self.show_details
        )

    def start_capture(self):

        if self.running:
            return

        iface = self.interface.get()

        if not iface:
            messagebox.showerror(
                "Error", "Select a network interface."
            )
            return

        try:
            filter_text = self.filter_entry.get().strip()

            self.sniffer = AsyncSniffer(
                iface=iface,
                filter=filter_text or None,
                prn=self.capture_packet,
                store=False
            )

            self.sniffer.start()
            self.running = True

            self.start_btn.config(state="disabled")
            self.stop_btn.config(state="normal")
            self.status.config(
                text=f"● CAPTURING | Packets: {self.count}",
                fg="#4ade80"
            )

        except Exception as e:
            messagebox.showerror("Capture Error", str(e))

    def capture_packet(self, packet):

        try:
            data = analyze_packet(packet)

            data["time"] = datetime.now().strftime("%H:%M:%S")
            self.queue.put(data)

        except Exception:
            pass

    def update_table(self):

        try:
            while True:
                data = self.queue.get_nowait()
                self.count += 1

                self.table.insert("", "end", values=(
                    self.count,
                    data["time"],
                    data["source"],
                    data["destination"],
                    data["protocol"],
                    data["length"],
                    data["info"]
                ))

                self.status.config(
                    text=f"● CAPTURING | Packets: {self.count}"
                    if self.running
                    else f"● STOPPED | Packets: {self.count}"
                )

        except Empty:
            pass

        self.root.after(100, self.update_table)

    def show_details(self, event):

        selected = self.table.selection()

        if not selected:
            return

        values = self.table.item(selected[0], "values")

        text = (
            f"Packet No: {values[0]}\n"
            f"Time: {values[1]}\n"
            f"Source: {values[2]}\n"
            f"Destination: {values[3]}\n"
            f"Protocol: {values[4]}\n"
            f"Length: {values[5]} bytes\n"
            f"Info: {values[6]}"
        )

        self.details.delete("1.0", "end")
        self.details.insert("1.0", text)

    def stop_capture(self):

        if self.sniffer and self.running:
            try:
                self.sniffer.stop()
            except Exception:
                pass

        self.running = False
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.status.config(
            text=f"● STOPPED | Packets: {self.count}",
            fg="#f87171"
        )


if __name__ == "__main__":
    root = tk.Tk()
    app = CyberFlux(root)
    root.mainloop()
