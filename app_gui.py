import asyncio
import csv
import json
import os
import queue
import threading
import time
import winsound
from datetime import datetime

import customtkinter as ctk
from plyer import notification  # Install via: pip install plyer

from config import CONFIG_FILE_ENC, SERVICES
from logger import close_html_log, init_html_log, log_cycle_batch_html
from network import SecureIBMiConnector, check_port_async
from security import FERNET, get_keyring_pass, is_valid_ip_or_hostname, save_keyring_pass
from ui_components import ActionToolTip

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

HOSTS = {}
LAST_KNOWN_METRICS = {}

# Concurrency throttling to avoid socket exhaustion
CONCURRENCY_LIMITER = asyncio.Semaphore(20)


class SystemMonitorApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("IBM i LPAR Secure Operations Console")
        screen_width = self.winfo_screenwidth()
        screen_height = self.winfo_screenheight()
        self.geometry(f"{screen_width}x{screen_height}+0+0")
        self.minsize(1200, 700)

        self.is_monitoring = False
        self.loop = None
        self.row_widgets = {}
        self.current_filter = "All LPARs"
        self.last_beep_time = 0

        # Backoff tracking per LPAR
        self.offline_counters = {}

        # Thread-safe communication variables
        self.ui_queue = queue.Queue()
        self.current_user = ""
        self.current_pass = ""
        self.current_protocol = "Auto (SSH -> TLS -> Telnet)"
        self.current_interval = 5

        self.setup_ui()
        init_html_log()
        self.load_config_encrypted()

        # Start background UI thread-safe synchronizers
        self._sync_ui_vars()
        self._process_ui_queue()

        self.protocol("WM_DELETE_WINDOW", self.on_closing)

    def _sync_ui_vars(self):
        """Continuously pulls UI inputs into thread-safe standard variables."""
        self.current_user = self.entry_user.get().strip()
        self.current_pass = self.entry_pass.get().strip()
        self.current_protocol = self.combo_protocol.get()
        try:
            self.current_interval = int(self.refresh_combo.get().replace("s", ""))
        except ValueError:
            self.current_interval = 5

        self.after(500, self._sync_ui_vars)

    def _process_ui_queue(self):
        """Safely executes queued UI tasks on the main Tkinter thread."""
        try:
            for _ in range(15):
                ui_task = self.ui_queue.get_nowait()
                ui_task()
        except queue.Empty:
            pass

        self.after(100, self._process_ui_queue)

    def setup_ui(self):
        header_frame = ctk.CTkFrame(self, fg_color="transparent")
        header_frame.pack(fill="x", padx=20, pady=(15, 5))

        title = ctk.CTkLabel(
            header_frame,
            text="IBM i Secure Operations Console",
            font=ctk.CTkFont(size=26, weight="bold"),
        )
        title.pack(side="left")


        self.time_label = ctk.CTkLabel(
            header_frame,
            text="Last Refresh: --:--:--",
            font=ctk.CTkFont(size=14),
            text_color="gray",
        )
        self.time_label.pack(side="right")

        top_bar = ctk.CTkFrame(self, fg_color="transparent")
        top_bar.pack(fill="x", padx=20, pady=5)

        auth_card = ctk.CTkFrame(top_bar, fg_color="#212328", corner_radius=8)
        auth_card.pack(side="left", padx=(0, 10), pady=2)

        ctk.CTkLabel(
            auth_card,
            text="CREDENTIALS & SECURITY",
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color="#888888",
        ).pack(anchor="w", padx=12, pady=(6, 2))
        auth_inputs = ctk.CTkFrame(auth_card, fg_color="transparent")
        auth_inputs.pack(padx=12, pady=(0, 8))

        ctk.CTkLabel(
            auth_inputs, text="User:", font=ctk.CTkFont(size=12, weight="bold")
        ).pack(side="left", padx=(0, 4))
        self.entry_user = ctk.CTkEntry(
            auth_inputs, width=110, placeholder_text="Username", height=28
        )
        self.entry_user.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(
            auth_inputs, text="Pass:", font=ctk.CTkFont(size=12, weight="bold")
        ).pack(side="left", padx=(0, 4))
        self.entry_pass = ctk.CTkEntry(
            auth_inputs, show="*", width=110, placeholder_text="Password", height=28
        )
        self.entry_pass.pack(side="left", padx=(0, 10))

        # btn_save_cred = ctk.CTkButton(
        #    auth_inputs,
        #    text="Save Keyring",
        #    width=90,
        #    height=28,
        #    fg_color="#3A3D40",
        #    hover_color="#505357",
        #    command=self.save_keyring,
        #)
        #btn_save_cred.pack(side="left", padx=(0, 5))

        #btn_load_cred = ctk.CTkButton(
        #    auth_inputs,
        #    text="Load Keyring",
        #    width=90,
        #    height=28,
        #    fg_color="#3A3D40",
        #    hover_color="#505357",
        #    command=self.load_keyring,
        #)
        #btn_load_cred.pack(side="left")

        lpar_card = ctk.CTkFrame(top_bar, fg_color="#212328", corner_radius=8)
        lpar_card.pack(side="left", fill="x", expand=True, pady=2)

        ctk.CTkLabel(
            lpar_card,
            text="ADD NEW LPAR",
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color="#888888",
        ).pack(anchor="w", padx=12, pady=(6, 2))
        lpar_inputs = ctk.CTkFrame(lpar_card, fg_color="transparent")
        lpar_inputs.pack(anchor="w", padx=12, pady=(0, 8))

        ctk.CTkLabel(
            lpar_inputs, text="Name:", font=ctk.CTkFont(size=12, weight="bold")
        ).pack(side="left", padx=(0, 4))
        self.entry_lpar_name = ctk.CTkEntry(
            lpar_inputs, width=100, placeholder_text="e.g. JDAP01", height=28
        )
        self.entry_lpar_name.pack(side="left", padx=(0, 10))

        ctk.CTkLabel(
            lpar_inputs, text="IP/Host:", font=ctk.CTkFont(size=12, weight="bold")
        ).pack(side="left", padx=(0, 4))
        self.entry_lpar_ip = ctk.CTkEntry(
            lpar_inputs, width=130, placeholder_text="192.168.x.x", height=28
        )
        self.entry_lpar_ip.pack(side="left", padx=(0, 10))

        btn_add = ctk.CTkButton(
            lpar_inputs,
            text="+ Add LPAR",
            width=90,
            height=28,
            command=self.add_lpar_from_ui,
            fg_color="#2563EB",
            hover_color="#1D4ED8",
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        btn_add.pack(side="left")

        kpi_frame = ctk.CTkFrame(self, fg_color="transparent")
        kpi_frame.pack(fill="x", padx=20, pady=5)
        for i in range(4):
            kpi_frame.columnconfigure(i, weight=1, pad=10)

        self.card_total = self._create_kpi_card(
            kpi_frame, 0, "Total LPARs", "0", "#2B2D30"
        )
        self.card_online = self._create_kpi_card(
            kpi_frame, 1, "LPARs Online", "0", "#1E5631"
        )
        self.card_critical = self._create_kpi_card(
            kpi_frame, 2, "Critical Alerts", "0", "#2B2D30"
        )
        self.card_svcs_down = self._create_kpi_card(
            kpi_frame, 3, "Services Down", "0", "#2B2D30"
        )

        ctrl_frame = ctk.CTkFrame(self)
        ctrl_frame.pack(fill="x", padx=20, pady=10)

        self.filter_seg = ctk.CTkSegmentedButton(
            ctrl_frame,
            values=["All LPARs", "Critical/Warning", "Offline", "Service Down"],
            command=self.filter_changed,
        )
        self.filter_seg.set("All LPARs")
        self.filter_seg.pack(side="left", padx=15, pady=10)

        ctk.CTkLabel(
            ctrl_frame, text="Protocol:", font=ctk.CTkFont(size=13, weight="bold")
        ).pack(side="left", padx=(10, 5))
        self.combo_protocol = ctk.CTkComboBox(
            ctrl_frame,
            values=[
                "Auto (SSH -> TLS -> Telnet)",
                "Force SSH (Port 22)",
                "Force Telnet TLS (Port 992)",
                "Force Telnet Cleartext (Port 23)",
            ],
            width=220,
            state="readonly",
        )
        self.combo_protocol.set("Auto (SSH -> TLS -> Telnet)")
        self.combo_protocol.pack(side="left", padx=5)

        ctk.CTkLabel(
            ctrl_frame, text="Interval:", font=ctk.CTkFont(size=13, weight="bold")
        ).pack(side="left", padx=(10, 5))
        self.refresh_combo = ctk.CTkComboBox(
            ctrl_frame,
            values=["5s", "10s", "30s", "60s"],
            width=80,
            state="readonly",
        )
        self.refresh_combo.set("5s")
        self.refresh_combo.pack(side="left", padx=5)

        self.mute_var = ctk.BooleanVar(value=False)
        self.sw_mute = ctk.CTkSwitch(
            ctrl_frame,
            text="Mute Alarm",
            variable=self.mute_var,
            font=ctk.CTkFont(size=13, weight="bold"),
        )
        self.sw_mute.pack(side="left", padx=15)

        self.btn_toggle = ctk.CTkButton(
            ctrl_frame,
            text="Start Monitor",
            command=self.toggle_monitoring,
            fg_color="#2FA572",
            hover_color="#1E6B4A",
            width=140,
            height=34,
            font=ctk.CTkFont(size=15, weight="bold"),
        )
        self.btn_toggle.pack(side="right", padx=15)

        table_header = ctk.CTkFrame(self, height=40, fg_color="#2A2D32")
        table_header.pack(fill="x", padx=(20, 36), pady=(10, 0))

        self.column_weights = [1.2, 1.4, 2.0, 2.0, 1.0, 4.0, 0.6]
        for col_idx, weight in enumerate(self.column_weights):
            table_header.columnconfigure(
                col_idx, weight=int(weight * 10), uniform="cols"
            )

        headers = [
            "LPAR",
            "IP Address / Latency",
            "CPU Usage",
            "ASP Usage",
            "Status",
            "Live Network Services",
            "Action",
        ]
        for idx, name in enumerate(headers):
            lbl = ctk.CTkLabel(
                table_header,
                text=name,
                font=ctk.CTkFont(size=14, weight="bold"),
                anchor="center",
            )
            lbl.grid(row=0, column=idx, sticky="ew", pady=8)

        self.table_body = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.table_body.pack(fill="both", expand=True, padx=20, pady=(0, 15))

    def trigger_desktop_alert(self, lpar_name, alert_type):
        """Fires a native OS desktop notification alert."""
        def send_notif():
            try:
                notification.notify(
                    title=f"IBM i Alert: {lpar_name}",
                    message=f"LPAR {lpar_name} is in {alert_type} state!",
                    app_name="IBM i Console",
                    timeout=5,
                )
            except Exception as e:
                print(f"Notification error: {e}")

        threading.Thread(target=send_notif, daemon=True).start()

    def export_csv_log(self):
        """Exports current host status snapshots to a CSV file."""
        from tkinter import filedialog

        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            title="Export LPAR Status Snapshot",
        )
        if not file_path:
            return

        try:
            with open(file_path, mode="w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(
                    ["Timestamp", "LPAR", "IP Address", "CPU %", "ASP %", "Status"]
                )
                now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                for name, widgets in self.row_widgets.items():
                    metrics = LAST_KNOWN_METRICS.get(name, {})
                    cpu = metrics.get("cpu")
                    asp = metrics.get("asp")

                    cpu_str = f"{cpu}%" if cpu is not None else "N/A"
                    asp_str = f"{asp}%" if asp is not None else "N/A"
                    status_str = widgets.get("last_status", "Idle")

                    writer.writerow(
                        [
                            now,
                            name,
                            widgets["ip"],
                            cpu_str,
                            asp_str,
                            status_str,
                        ]
                    )
        except Exception as e:
            print(f"Failed to export CSV: {e}")

    def save_keyring(self):
        save_keyring_pass(self.entry_user.get().strip(), self.entry_pass.get().strip())

    def load_keyring(self):
        pwd = get_keyring_pass(self.entry_user.get().strip())
        if pwd:
            self.entry_pass.delete(0, "end")
            self.entry_pass.insert(0, pwd)

    def load_config_encrypted(self):
        if os.path.exists(CONFIG_FILE_ENC):
            try:
                with open(CONFIG_FILE_ENC, "rb") as f:
                    enc_data = f.read()
                dec_data = FERNET.decrypt(enc_data)
                saved_hosts = json.loads(dec_data.decode("utf-8"))
                for name, ip in saved_hosts.items():
                    self.add_lpar(name, ip)
            except Exception as e:
                print(f"Error loading encrypted config: {e}")

    def save_config_encrypted(self):
        try:
            raw_data = json.dumps(HOSTS).encode("utf-8")
            enc_data = FERNET.encrypt(raw_data)
            with open(CONFIG_FILE_ENC, "wb") as f:
                f.write(enc_data)
            if os.name != "nt":
                os.chmod(CONFIG_FILE_ENC, 0o600)
        except Exception as e:
            print(f"Error saving encrypted config: {e}")

    def play_sound_async(self):
        now = time.time()
        if not self.mute_var.get() and (now - self.last_beep_time) >= 3.0:
            self.last_beep_time = now
            threading.Thread(
                target=lambda: winsound.Beep(1200, 500), daemon=True
            ).start()

    def on_closing(self):
        self.is_monitoring = False
        self.save_config_encrypted()
        close_html_log()
        self.destroy()

    def flash_invalid_ip_entry(self):
        def reset_border():
            self.entry_lpar_ip.configure(border_color=["#979DA2", "#565B5E"])

        self.entry_lpar_ip.configure(border_color="#D32F2F")
        self.after(1500, reset_border)

    def flash_auth_error(self):
        def reset_borders():
            self.entry_user.configure(border_color=["#979DA2", "#565B5E"])
            self.entry_pass.configure(border_color=["#979DA2", "#565B5E"])

        user = self.entry_user.get().strip()
        pwd = self.entry_pass.get().strip()

        if not user:
            self.entry_user.configure(border_color="#D32F2F")
        if not pwd:
            self.entry_pass.configure(border_color="#D32F2F")
        if user and pwd:
            self.entry_user.configure(border_color="#D32F2F")
            self.entry_pass.configure(border_color="#D32F2F")

        self.after(2500, reset_borders)

    def add_lpar_from_ui(self):
        name = self.entry_lpar_name.get().strip().upper()
        ip = self.entry_lpar_ip.get().strip()

        if not name or not ip:
            return
        if not is_valid_ip_or_hostname(ip):
            self.flash_invalid_ip_entry()
            return

        if self.add_lpar(name, ip):
            self.save_config_encrypted()
            self.entry_lpar_name.delete(0, "end")
            self.entry_lpar_ip.delete(0, "end")

    def add_lpar(self, name, ip):
        if name in HOSTS:
            return False

        HOSTS[name] = ip
        LAST_KNOWN_METRICS[name] = {"cpu": None, "asp": None}
        self.offline_counters[name] = 0

        row_frame = ctk.CTkFrame(self.table_body, fg_color="#1E1E1E")
        for col_idx, weight in enumerate(self.column_weights):
            row_frame.columnconfigure(
                col_idx, weight=int(weight * 10), uniform="cols"
            )

        lbl_lpar = ctk.CTkLabel(
            row_frame,
            text=name,
            font=ctk.CTkFont(size=15, weight="bold"),
            anchor="center",
        )
        lbl_lpar.grid(row=0, column=0, sticky="ew", pady=12)

        lbl_ip = ctk.CTkLabel(
            row_frame,
            text=f"{ip}\n(-- ms)",
            font=ctk.CTkFont(size=12),
            text_color="gray",
            anchor="center",
        )
        lbl_ip.grid(row=0, column=1, sticky="ew", pady=12)

        cpu_container = ctk.CTkFrame(row_frame, fg_color="transparent")
        cpu_container.grid(row=0, column=2, sticky="ew", padx=20, pady=8)
        lbl_cpu = ctk.CTkLabel(
            cpu_container,
            text="--%",
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="center",
        )
        lbl_cpu.pack(fill="x", anchor="center")
        pbar_cpu = ctk.CTkProgressBar(cpu_container, height=10)
        pbar_cpu.set(0)
        pbar_cpu.pack(fill="x", pady=(3, 0))

        asp_container = ctk.CTkFrame(row_frame, fg_color="transparent")
        asp_container.grid(row=0, column=3, sticky="ew", padx=20, pady=8)
        lbl_asp = ctk.CTkLabel(
            asp_container,
            text="--%",
            font=ctk.CTkFont(size=12, weight="bold"),
            anchor="center",
        )
        lbl_asp.pack(fill="x", anchor="center")
        pbar_asp = ctk.CTkProgressBar(asp_container, height=10)
        pbar_asp.set(0)
        pbar_asp.pack(fill="x", pady=(3, 0))

        status_container = ctk.CTkFrame(row_frame, fg_color="transparent")
        status_container.grid(row=0, column=4, sticky="ew", pady=8)
        lbl_status = ctk.CTkLabel(
            status_container,
            text="Idle",
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#3A3D40",
            corner_radius=6,
            width=90,
            height=28,
            anchor="center",
        )
        lbl_status.pack(anchor="center")

        svc_frame = ctk.CTkFrame(row_frame, fg_color="transparent")
        svc_frame.grid(row=0, column=5, sticky="ew", padx=10, pady=8)

        service_badges = {}
        for col_idx, (svc_key, svc_info) in enumerate(SERVICES.items()):
            svc_frame.columnconfigure(col_idx, weight=1, uniform="svc_cols")
            badge = ctk.CTkLabel(
                svc_frame,
                text=f"{svc_key}\n--",
                font=ctk.CTkFont(size=10, weight="bold"),
                fg_color="#2B2D30",
                text_color="#888888",
                corner_radius=6,
                height=32,
                anchor="center",
                cursor="hand2",
            )
            badge.grid(row=0, column=col_idx, padx=2, sticky="ew")
            tooltip = ActionToolTip(badge, svc_key, svc_info, self)
            service_badges[svc_key] = {"badge": badge, "tooltip": tooltip}

        btn_remove = ctk.CTkButton(
            row_frame,
            text="✕",
            width=28,
            height=28,
            corner_radius=6,
            fg_color="#3A3D40",
            hover_color="#D32F2F",
            font=ctk.CTkFont(size=14, weight="bold"),
            command=lambda n=name: self.remove_lpar(n),
        )
        btn_remove.grid(row=0, column=6, padx=5, pady=8)

        self.row_widgets[name] = {
            "ip_lbl": lbl_ip,
            "cpu_lbl": lbl_cpu,
            "cpu_bar": pbar_cpu,
            "asp_lbl": lbl_asp,
            "asp_bar": pbar_asp,
            "status": lbl_status,
            "frame": row_frame,
            "services": service_badges,
            "last_status": "Idle",
            "has_down_svc": False,
            "ip": ip,
        }

        self.card_total["val"].configure(text=str(len(HOSTS)))
        self.apply_row_filter()
        return True

    def remove_lpar(self, name):
        if name in HOSTS:
            del HOSTS[name]
        if name in LAST_KNOWN_METRICS:
            del LAST_KNOWN_METRICS[name]
        if name in self.offline_counters:
            del self.offline_counters[name]
        if name in self.row_widgets:
            self.row_widgets[name]["frame"].destroy()
            del self.row_widgets[name]

        self.card_total["val"].configure(text=str(len(HOSTS)))
        self.apply_row_filter()
        self.save_config_encrypted()

    def _create_kpi_card(self, parent, col, title, initial_val, bg_color):
        card = ctk.CTkFrame(parent, fg_color=bg_color, corner_radius=8)
        card.grid(row=0, column=col, sticky="ew", padx=5)
        lbl_title = ctk.CTkLabel(
            card, text=title, font=ctk.CTkFont(size=12), text_color="#AAAAAA"
        )
        lbl_title.pack(anchor="w", padx=15, pady=(8, 0))
        lbl_val = ctk.CTkLabel(
            card,
            text=initial_val,
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color="#FFFFFF",
        )
        lbl_val.pack(anchor="w", padx=15, pady=(0, 8))
        return {"frame": card, "val": lbl_val}

    def filter_changed(self, value):
        self.current_filter = value
        self.apply_row_filter()

    def apply_row_filter(self):
        for name in sorted(self.row_widgets.keys()):
            widgets = self.row_widgets[name]
            st = widgets["last_status"]
            has_down_svc = widgets.get("has_down_svc", False)
            widgets["frame"].pack_forget()

            if self.current_filter == "All LPARs":
                widgets["frame"].pack(fill="x", pady=4)
            elif (
                self.current_filter == "Critical/Warning"
                and st in ("Critical", "Warning")
            ):
                widgets["frame"].pack(fill="x", pady=4)
            elif (
                self.current_filter == "Offline"
                and st in ("Offline", "Idle", "AUTH ERR", "EOD")
            ):
                widgets["frame"].pack(fill="x", pady=4)
            elif self.current_filter == "Service Down" and has_down_svc:
                widgets["frame"].pack(fill="x", pady=4)

    def toggle_monitoring(self):
        if self.is_monitoring:
            self.is_monitoring = False
            self.btn_toggle.configure(
                text="Start Monitor", fg_color="#2FA572", hover_color="#1E6B4A"
            )
        else:
            user = self.entry_user.get().strip()
            pwd = self.entry_pass.get().strip()

            if not user or not pwd:
                self.flash_auth_error()
                return

            self.is_monitoring = True
            self.btn_toggle.configure(
                text="Stop Monitor", fg_color="#D32F2F", hover_color="#9A0007"
            )
            threading.Thread(target=self.start_asyncio_loop, daemon=True).start()

    def start_asyncio_loop(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(self.monitor_loop())
        finally:
            pending = asyncio.all_tasks(self.loop)
            for task in pending:
                task.cancel()
            if pending:
                self.loop.run_until_complete(
                    asyncio.gather(*pending, return_exceptions=True)
                )
            self.loop.close()

    async def fetch_host_metrics(self, name, host):
        user = self.current_user
        pwd = self.current_pass
        protocol = self.current_protocol

        # Auto-Reconnect Backoff Logic
        fail_count = self.offline_counters.get(name, 0)
        if fail_count > 0:
            skip_cycles = min(2 ** (fail_count - 1), 12)
            if (fail_count % skip_cycles) != 0:
                self.offline_counters[name] += 1
                return (
                    name,
                    "CONN ERR",
                    "CONN ERR",
                    {k: "DOWN" for k in SERVICES.keys()},
                    0,
                )

        start_time = time.time()

        if not user or not pwd:
            svc_tasks = [
                check_port_async(host, info["port"]) for info in SERVICES.values()
            ]
            results = await asyncio.gather(*svc_tasks)
            svc_results = {
                svc_key: results[idx]
                for idx, svc_key in enumerate(SERVICES.keys())
            }
            rtt_ms = int((time.time() - start_time) * 1000)
            return name, "AUTH ERR", "AUTH ERR", svc_results, rtt_ms

        connector = SecureIBMiConnector(host, user, pwd)
        metrics, err = await connector.fetch_metrics(protocol)
        rtt_ms = int((time.time() - start_time) * 1000)

        if metrics:
            cpu, asp = metrics
            LAST_KNOWN_METRICS[name]["cpu"] = cpu
            LAST_KNOWN_METRICS[name]["asp"] = asp
            self.offline_counters[name] = 0
        else:
            LAST_KNOWN_METRICS[name]["cpu"] = None
            LAST_KNOWN_METRICS[name]["asp"] = None
            cpu, asp = (
                ("AUTH ERR", "AUTH ERR")
                if err == "AUTH_ERR"
                else ("CONN ERR", "CONN ERR")
            )
            self.offline_counters[name] = self.offline_counters.get(name, 0) + 1

        svc_tasks = [
            check_port_async(host, info["port"]) for info in SERVICES.values()
        ]
        results = await asyncio.gather(*svc_tasks)
        svc_results = {
            svc_key: results[idx] for idx, svc_key in enumerate(SERVICES.keys())
        }

        return name, cpu, asp, svc_results, rtt_ms

    async def fetch_host_metrics_throttled(self, name, host):
        async with CONCURRENCY_LIMITER:
            return await self.fetch_host_metrics(name, host)

    def _get_metric_color(self, val):
        if val < 70.0:
            return "#1E5631"
        elif val < 90.0:
            return "#B8860B"
        else:
            return "#D32F2F"

    async def monitor_loop(self):
        while self.is_monitoring:
            tasks = [
                self.fetch_host_metrics_throttled(name, host)
                for name, host in list(HOSTS.items())
            ]
            current_results = await asyncio.gather(*tasks) if tasks else []

            if not self.is_monitoring:
                break

            def create_ui_update_task(results_payload):
                def update_ui():
                    trigger_sound = False
                    has_auth_err = False

                    now = datetime.now().strftime("%I:%M:%S %p")
                    full_timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    self.time_label.configure(text=f"Last Refresh: {now}")

                    online_count = critical_count = down_services_count = 0
                    cycle_logs = []

                    for name, cpu, asp, svc_results, rtt_ms in results_payload:
                        if name not in self.row_widgets:
                            continue
                        widgets = self.row_widgets[name]
                        host_down_svcs = []

                        # Update IP/Latency Label
                        widgets["ip_lbl"].configure(
                            text=f"{widgets['ip']}\n({rtt_ms} ms)"
                        )

                        for svc_key, status in svc_results.items():
                            if svc_key in widgets["services"]:
                                badge = widgets["services"][svc_key]["badge"]
                                tooltip = widgets["services"][svc_key]["tooltip"]
                                tooltip.set_status(status)

                                if status == "UP":
                                    badge.configure(
                                        text=f"{svc_key}\nUP",
                                        fg_color="#1E5631",
                                        text_color="#FFFFFF",
                                    )
                                else:
                                    down_services_count += 1
                                    host_down_svcs.append(svc_key)
                                    badge.configure(
                                        text=f"{svc_key}\nDOWN",
                                        fg_color="#D32F2F",
                                        text_color="#FFFFFF",
                                    )

                        widgets["has_down_svc"] = len(host_down_svcs) > 0
                        current_status = "Unknown"
                        all_svcs_down = all(
                            status == "DOWN" for status in svc_results.values()
                        )

                        if all_svcs_down or cpu in (
                            "CONN ERR",
                            "SYNC...",
                            "AUTH ERR",
                            "PARSE_ERR",
                        ):
                            if cpu == "AUTH ERR" or asp == "AUTH ERR":
                                widgets["cpu_lbl"].configure(
                                    text="AUTH ERR", text_color="#D32F2F"
                                )
                                widgets["asp_lbl"].configure(
                                    text="AUTH ERR", text_color="#D32F2F"
                                )
                                widgets["cpu_bar"].set(0)
                                widgets["asp_bar"].set(0)
                                widgets["status"].configure(
                                    text="Auth Error",
                                    fg_color="#D32F2F",
                                    text_color="white",
                                )
                                widgets["frame"].configure(fg_color="#1E1E1E")
                                current_status = "AUTH ERR"
                                has_auth_err = True
                            else:
                                widgets["cpu_lbl"].configure(
                                    text="CONN ERR", text_color="gray"
                                )
                                widgets["asp_lbl"].configure(
                                    text="CONN ERR", text_color="gray"
                                )
                                widgets["cpu_bar"].set(0)
                                widgets["asp_bar"].set(0)
                                widgets["status"].configure(
                                    text="Offline",
                                    fg_color="#5A1A1A",
                                    text_color="white",
                                )
                                widgets["frame"].configure(fg_color="#1E1E1E")

                                if widgets["last_status"] != "Offline":
                                    self.trigger_desktop_alert(name, "Offline")

                                current_status = "Offline"
                        else:
                            online_count += 1
                            try:
                                cpu_val = float(cpu)
                                widgets["cpu_lbl"].configure(
                                    text=f"{cpu_val:.1f}%", text_color="#FFFFFF"
                                )
                                widgets["cpu_bar"].set(min(cpu_val / 100.0, 1.0))
                                widgets["cpu_bar"].configure(
                                    progress_color=self._get_metric_color(
                                        cpu_val
                                    )
                                )
                            except ValueError:
                                pass

                            try:
                                asp_val = float(asp)
                                widgets["asp_lbl"].configure(
                                    text=f"{asp_val:.1f}%", text_color="#FFFFFF"
                                )
                                widgets["asp_bar"].set(min(asp_val / 100.0, 1.0))
                                widgets["asp_bar"].configure(
                                    progress_color=self._get_metric_color(
                                        asp_val
                                    )
                                )

                                if asp_val >= 90.0:
                                    widgets["status"].configure(
                                        text="Critical",
                                        fg_color="#D32F2F",
                                        text_color="white",
                                    )
                                    widgets["frame"].configure(fg_color="#3B1212")

                                    if widgets["last_status"] != "Critical":
                                        self.trigger_desktop_alert(name, "Critical")

                                    current_status = "Critical"
                                    critical_count += 1
                                    trigger_sound = True
                                elif asp_val >= 70.0:
                                    widgets["status"].configure(
                                        text="Warning",
                                        fg_color="#B8860B",
                                        text_color="white",
                                    )
                                    widgets["frame"].configure(fg_color="#1E1E1E")
                                    current_status = "Warning"
                                else:
                                    widgets["status"].configure(
                                        text="Normal",
                                        fg_color="#1E5631",
                                        text_color="white",
                                    )
                                    widgets["frame"].configure(fg_color="#1E1E1E")
                                    current_status = "Normal"
                            except ValueError:
                                pass

                        widgets["last_status"] = current_status

                        cycle_logs.append(
                            (
                                full_timestamp,
                                name,
                                widgets["ip"],
                                f"{cpu}%"
                                if str(cpu).replace(".", "").isdigit()
                                else cpu,
                                f"{asp}%"
                                if str(asp).replace(".", "").isdigit()
                                else asp,
                                current_status,
                                ", ".join(host_down_svcs)
                                if host_down_svcs
                                else "None",
                            )
                        )

                    log_cycle_batch_html(cycle_logs)

                    if has_auth_err:
                        self.flash_auth_error()

                    self.card_online["val"].configure(text=str(online_count))
                    self.card_critical["val"].configure(
                        text=str(critical_count)
                    )
                    self.card_critical["frame"].configure(
                        fg_color="#D32F2F" if critical_count > 0 else "#2B2D30"
                    )
                    self.card_svcs_down["val"].configure(
                        text=str(down_services_count)
                    )
                    self.card_svcs_down["frame"].configure(
                        fg_color="#B8860B" if down_services_count > 0 else "#2B2D30"
                    )
                    self.apply_row_filter()

                    if trigger_sound:
                        self.play_sound_async()

                return update_ui

            self.ui_queue.put(create_ui_update_task(current_results))

            # Poll cancellation in 0.5s chunks for responsive stop requests
            for _ in range(int(self.current_interval * 2)):
                if not self.is_monitoring:
                    break
                await asyncio.sleep(0.5)