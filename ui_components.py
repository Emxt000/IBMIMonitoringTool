import customtkinter as ctk

class ActionToolTip:
    """Pop-up modal menu with interactive details and a Copy Command button."""
    active_popover = None

    def __init__(self, widget, service_key, info, app):
        self.widget = widget
        self.service_key = service_key
        self.info = info
        self.app = app
        self.status = "UNKNOWN"
        self.tip_window = None

        self.widget.bind("<Button-1>", self.toggle_tip)
        for child in self.widget.winfo_children():
            child.bind("<Button-1>", self.toggle_tip)

    def set_status(self, status):
        self.status = status

    def toggle_tip(self, event=None):
        if self.tip_window:
            self.hide_tip()
        else:
            self.show_tip()

    def show_tip(self, event=None):
        if ActionToolTip.active_popover:
            ActionToolTip.active_popover.hide_tip()

        self.widget.update_idletasks()
        x = self.widget.winfo_rootx() + 5
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 5

        self.tip_window = tw = ctk.CTkToplevel(self.widget)
        tw.wm_overrideredirect(True)
        tw.geometry(f"+{x}+{y}")
        tw.attributes("-topmost", True)
        tw.configure(fg_color="#2B2D30")

        frame = ctk.CTkFrame(tw, fg_color="#2B2D30", border_width=1, border_color="#555555", corner_radius=8)
        frame.pack(padx=2, pady=2, fill="both", expand=True)

        title = ctk.CTkLabel(
            frame,
            text=f"{self.info['name']} (Port {self.info['port']})",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#FFFFFF"
        )
        title.pack(anchor="w", padx=10, pady=(8, 2))

        status_color = "#2FA572" if self.status == "UP" else "#D32F2F"
        status_lbl = ctk.CTkLabel(
            frame,
            text=f"Status: {self.status}",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=status_color
        )
        status_lbl.pack(anchor="w", padx=10, pady=(0, 4))

        cmd_lbl = ctk.CTkLabel(
            frame,
            text=f"Cmd: {self.info['cmd']}",
            font=ctk.CTkFont(size=10),
            text_color="#AAAAAA"
        )
        cmd_lbl.pack(anchor="w", padx=10, pady=(0, 6))

        btn_copy = ctk.CTkButton(
            frame,
            text="Copy Start Command",
            height=24,
            font=ctk.CTkFont(size=10, weight="bold"),
            fg_color="#3A3D40",
            hover_color="#505357",
            command=self.copy_cmd
        )
        btn_copy.pack(fill="x", padx=10, pady=(0, 8))

        ActionToolTip.active_popover = self
        root = self.widget.winfo_toplevel()
        root.bind_all("<Button-1>", self._handle_global_click, add="+")

    def copy_cmd(self):
        self.app.clipboard_clear()
        self.app.clipboard_append(self.info["cmd"])
        self.hide_tip()

    def _handle_global_click(self, event):
        if self.tip_window and event.widget != self.widget and event.widget not in self.widget.winfo_children():
            self.hide_tip()

    def hide_tip(self, event=None):
        if self.tip_window:
            try:
                root = self.widget.winfo_toplevel()
                root.unbind_all("<Button-1>")
            except Exception:
                pass

            try:
                self.tip_window.destroy()
            except Exception:
                pass

            self.tip_window = None
            if ActionToolTip.active_popover == self:
                ActionToolTip.active_popover = None