from __future__ import annotations

import ctypes
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, font as tkfont, messagebox, ttk

from . import __version__, drover, winproxy
from .config import Settings, SettingsStore
from .journal import ConnectionJournal, FailureJournal, ping_band
from .rules import (
    RuleBook,
    display_site,
    normalize_sites,
    open_url_for,
    pac_url,
    parse_site_list,
)
from .service import ProxyService
from .socks import ProbeResult, probe_tor
from .torctl import find_antitor, is_port_open, launch_antitor, wait_for_port

APP_TITLE = "TorSite"

BG = "#f5f2f7"
PURPLE = "#5b2d6e"
PURPLE_DARK = "#432250"
GREEN = "#1f7a4d"
RED = "#b3261e"
ORANGE = "#a85f00"
MUTED = "#6f6878"
CARD = "#ffffff"

APP_STATUS_LABELS = {
    "installed": "Хук установлен",
    "not_installed": "Без хука",
    "overwritten": "version.dll заменён",
    "incomplete": "Неполная установка",
    "missing": "Файл не найден",
}


def enable_dpi_awareness() -> None:
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


_MUTEX_HANDLE: int | None = None


def acquire_single_instance() -> bool:
    global _MUTEX_HANDLE
    if sys.platform != "win32":
        return True
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        _MUTEX_HANDLE = kernel32.CreateMutexW(None, False, "Local\\TorSite-1.0")
        if _MUTEX_HANDLE and ctypes.get_last_error() == 183:
            ctypes.windll.user32.MessageBoxW(
                0, "TorSite уже запущен.", APP_TITLE, 0x40
            )
            return False
    except Exception:
        pass
    return True


def _plural_sites(count: int) -> str:
    if count % 10 == 1 and count % 100 != 11:
        return f"{count} сайт"
    if count % 10 in (2, 3, 4) and count % 100 not in (12, 13, 14):
        return f"{count} сайта"
    return f"{count} сайтов"


class TorSiteApp:
    def __init__(
        self,
        root: tk.Tk,
        store: SettingsStore,
        settings: Settings,
        smoke_test: bool = False,
    ) -> None:
        self.root = root
        self.store = store
        self.settings = settings
        self._smoke_test = smoke_test
        self.rules = RuleBook(settings.sites)
        self.events: queue.Queue[tuple] = queue.Queue()
        self.journal = ConnectionJournal()
        self.failures = FailureJournal()
        self.service = ProxyService(
            self.rules,
            self._log_from_network,
            self._connection_from_network,
            self._failure_from_network,
        )
        self._windows_available = sys.platform == "win32"
        self._applied = False
        self._probe_busy = False
        self._antitor_busy = False
        self._closing = False
        self._notice_job: str | None = None
        self._journal_job: str | None = None
        self._errors_job: str | None = None
        self._outgoing_iids: dict[str, tuple[str, str]] = {}
        self._app_iids: dict[str, str] = {}
        self._last_pac_port = settings.pac_port
        self._last_proxy_port = settings.proxy_port

        self._init_fonts()
        self._build_header()
        self._build_toolbar()
        self._build_status_row()
        self._build_footer()
        self._build_main()

        self._refresh_sites()
        self._refresh_journal()
        self._refresh_errors()
        self._refresh_apps()
        self._update_running_ui()
        self._update_status()
        if not smoke_test:
            self._check_stale_pac()
            self._update_status()

        self.root.title(f"{APP_TITLE} {__version__} — доступ к сайтам через Tor")
        self.root.configure(bg=BG)
        self.root.minsize(940, 600)
        self.root.geometry("1000x690")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(120, self._poll_events)
        self.root.after(3000, self._tick)

        self._log("info", f"TorSite {__version__} запущен.")
        self._log("info", "Порядок: AntiTor.exe → сайты → «Запустить защиту».")
        if not self.settings.sites:
            self._log("notice", "Список пуст — добавьте хотя бы один сайт, например youtube.com.")
        self.root.after(200, self.site_entry.focus_set)

    # ------------------------------------------------------------------ UI
    def _init_fonts(self) -> None:
        families = set(tkfont.families(self.root))
        self.family = "Segoe UI" if "Segoe UI" in families else "TkDefaultFont"
        for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
            try:
                tkfont.nametofont(name).configure(family=self.family, size=10)
            except tk.TclError:
                pass
        style = ttk.Style(self.root)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        style.configure("Hint.TLabel", foreground=MUTED)
        style.configure("Treeview", rowheight=25, font=(self.family, 10))
        style.configure("Treeview.Heading", font=(self.family, 9, "bold"))
        style.configure("TLabelframe.Label", font=(self.family, 10, "bold"))
        style.configure("Small.TLabel", font=(self.family, 9))

    def _build_header(self) -> None:
        header = tk.Frame(self.root, bg=PURPLE, height=68)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)
        left = tk.Frame(header, bg=PURPLE)
        left.pack(side="left", padx=16, pady=9)
        tk.Label(
            left, text=APP_TITLE, bg=PURPLE, fg="white",
            font=(self.family, 18, "bold"), anchor="w",
        ).pack(anchor="w")
        tk.Label(
            left,
            text="Сайты из списка — через Tor. Остальное — напрямую.",
            bg=PURPLE, fg="#e8daf0", font=(self.family, 9), anchor="w",
        ).pack(anchor="w")
        self.header_count = tk.Label(
            header, text="", bg=PURPLE, fg="#f1e7f6",
            font=(self.family, 11, "bold"), anchor="e",
        )
        self.header_count.pack(side="right", padx=18)

    def _build_toolbar(self) -> None:
        bar = ttk.Frame(self.root, padding=(12, 10, 12, 3))
        bar.pack(fill="x", side="top")

        self.start_btn = tk.Button(
            bar, text="▶  Запустить защиту", command=self._toggle_protection,
            bg=PURPLE, fg="white", activebackground=PURPLE_DARK, activeforeground="white",
            relief="flat", bd=0, padx=14, pady=5, font=(self.family, 10, "bold"),
            cursor="hand2",
        )
        self.start_btn.pack(side="left")
        self.stop_btn = ttk.Button(bar, text="■  Остановить", command=self._stop_protection)
        self.stop_btn.pack(side="left", padx=(6, 0))

        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=10)

        self.win_btn = ttk.Button(bar, text="PAC в Windows", command=self._toggle_windows)
        self.win_btn.pack(side="left")
        self.copy_pac_btn = ttk.Button(bar, text="PAC-ссылка", command=self._copy_pac)
        self.copy_pac_btn.pack(side="left", padx=(6, 0))

        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=10)

        self.probe_btn = ttk.Button(bar, text="Проверить Tor", command=self._probe_tor)
        self.probe_btn.pack(side="left")
        self.antitor_btn = ttk.Button(bar, text="Запустить AntiTor", command=self._launch_antitor)
        self.antitor_btn.pack(side="left", padx=(6, 0))

        self.settings_btn = ttk.Button(bar, text="Настройки", command=self._open_settings)
        self.settings_btn.pack(side="right")

        self.notice_label = tk.Label(
            self.root, text="", bg=BG, fg=PURPLE, anchor="w",
            font=(self.family, 9), padx=14,
        )
        self.notice_label.pack(fill="x", side="top", pady=(0, 2))

    def _build_status_row(self) -> None:
        row = tk.Frame(self.root, bg=BG)
        row.pack(fill="x", side="top", padx=12, pady=(0, 6))
        self.status_tor = tk.Label(
            row, text="", bg=BG, fg=MUTED, font=(self.family, 9), anchor="w"
        )
        self.status_tor.pack(side="left", padx=(2, 20))
        self.status_proxy = tk.Label(
            row, text="", bg=BG, fg=MUTED, font=(self.family, 9), anchor="w"
        )
        self.status_proxy.pack(side="left", padx=(0, 20))
        self.status_windows = tk.Label(
            row, text="", bg=BG, fg=MUTED, font=(self.family, 9), anchor="w"
        )
        self.status_windows.pack(side="left")

    def _build_footer(self) -> None:
        self.footer = tk.Label(
            self.root, text="", bg="#e9e2ef", fg="#4a4451",
            font=(self.family, 8), anchor="w", padx=12, pady=4,
        )
        self.footer.pack(fill="x", side="bottom")

    def _build_main(self) -> None:
        main = ttk.Panedwindow(self.root, orient="horizontal")
        main.pack(fill="both", expand=True, padx=12, pady=(0, 8))

        left = ttk.LabelFrame(main, text=" Сайты через Tor ", padding=10)
        right = ttk.LabelFrame(main, text=" Журналы и приложения ", padding=6)
        main.add(left, weight=3)
        main.add(right, weight=2)

        # --- site entry row
        entry_row = ttk.Frame(left)
        entry_row.pack(fill="x")
        self.site_var = tk.StringVar()
        self.site_entry = ttk.Entry(entry_row, textvariable=self.site_var, font=(self.family, 10))
        self.site_entry.pack(side="left", fill="x", expand=True)
        self.site_entry.bind("<Return>", lambda _event: self._add_from_entry())
        ttk.Button(entry_row, text="Добавить", command=self._add_from_entry).pack(
            side="left", padx=(6, 0)
        )

        source_row = ttk.Frame(left)
        source_row.pack(fill="x", pady=(5, 0))
        ttk.Button(source_row, text="Вставить список…", command=self._add_from_text).pack(
            side="left"
        )
        ttk.Button(source_row, text="Импорт из файла…", command=self._import_file).pack(
            side="left", padx=(6, 0)
        )

        self.site_hint = ttk.Label(
            left,
            text="example.com — сайт и поддомены;  *.example.com — только поддомены.\n"
                 "Ссылки можно вставлять целиком.",
            style="Hint.TLabel", wraplength=350,
        )
        self.site_hint.pack(fill="x", pady=(6, 6))

        # --- tree
        tree_frame = ttk.Frame(left)
        tree_frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(
            tree_frame, columns=("site",), show="headings", selectmode="extended"
        )
        self.tree.heading("site", text="Домен / сайт", anchor="w")
        self.tree.column("site", anchor="w", width=360, stretch=True)
        scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<Delete>", lambda _event: self._remove_selected())
        self.tree.bind("<Double-1>", lambda _event: self._open_selected())
        self.tree.bind("<Return>", lambda _event: self._open_selected())

        # --- list buttons
        buttons = ttk.Frame(left)
        buttons.pack(fill="x", pady=(8, 0))
        ttk.Button(buttons, text="Удалить", command=self._remove_selected).pack(side="left")
        ttk.Button(buttons, text="Очистить", command=self._clear_sites).pack(
            side="left", padx=(6, 0)
        )
        ttk.Button(buttons, text="Экспорт…", command=self._export_file).pack(
            side="left", padx=(6, 0)
        )
        self.sites_count_label = ttk.Label(buttons, text="", style="Small.TLabel")
        self.sites_count_label.pack(side="right")

        # --- journals notebook
        self.tabs = ttk.Notebook(right)
        self.tabs.pack(fill="both", expand=True)
        events_tab = ttk.Frame(self.tabs, padding=6)
        outgoing_tab = ttk.Frame(self.tabs, padding=6)
        errors_tab = ttk.Frame(self.tabs, padding=6)
        apps_tab = ttk.Frame(self.tabs, padding=6)
        self.apps_tab = apps_tab
        self.tabs.add(events_tab, text=" События ")
        self.tabs.add(outgoing_tab, text=" Исходящие ")
        self.tabs.add(errors_tab, text=" Ошибки ")
        self.tabs.add(apps_tab, text=" Приложения ")

        # events
        ttk.Label(
            events_tab,
            text="TOR — через Tor,  DIRECT — напрямую",
            style="Hint.TLabel",
        ).pack(anchor="w", pady=(0, 4))

        log_frame = ttk.Frame(events_tab)
        log_frame.pack(fill="both", expand=True)
        self.log_text = tk.Text(
            log_frame, wrap="none", state="disabled", height=10,
            bg="#211d26", fg="#e9e4ee", insertbackground="white",
            relief="flat", bd=0, padx=8, pady=8, font=("Consolas", 9),
        )
        log_y = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_text.yview)
        log_x = ttk.Scrollbar(log_frame, orient="horizontal", command=self.log_text.xview)
        self.log_text.configure(yscrollcommand=log_y.set, xscrollcommand=log_x.set)
        self.log_text.grid(row=0, column=0, sticky="nsew")
        log_y.grid(row=0, column=1, sticky="ns")
        log_x.grid(row=1, column=0, sticky="ew")
        log_frame.rowconfigure(0, weight=1)
        log_frame.columnconfigure(0, weight=1)

        self.log_text.tag_configure("time", foreground="#8b8395")
        self.log_text.tag_configure("plain", foreground="#e9e4ee")
        self.log_text.tag_configure("info", foreground="#8fc7ff")
        self.log_text.tag_configure("tor", foreground="#c9a7ff")
        self.log_text.tag_configure("direct", foreground="#8fd18f")
        self.log_text.tag_configure("error", foreground="#ff8a80")
        self.log_text.tag_configure("notice", foreground="#ffd27f")

        log_buttons = ttk.Frame(events_tab)
        log_buttons.pack(fill="x", pady=(8, 0))
        ttk.Button(log_buttons, text="Очистить журнал", command=self._clear_log).pack(side="left")
        ttk.Button(log_buttons, text="Открыть PAC", command=self._open_pac).pack(
            side="left", padx=(6, 0)
        )

        # outgoing connections
        ttk.Label(
            outgoing_tab,
            text="Домены, к которым обращаются браузер и программы через TorSite. "
                 "Двойной клик по строке добавляет домен в список.",
            style="Hint.TLabel", wraplength=460,
        ).pack(fill="x", pady=(0, 4))

        filter_row = ttk.Frame(outgoing_tab)
        filter_row.pack(fill="x")
        ttk.Label(filter_row, text="Фильтр:").pack(side="left")
        self.journal_filter_var = tk.StringVar()
        self.journal_filter_var.trace_add("write", lambda *_args: self._refresh_journal())
        self.journal_filter_entry = ttk.Entry(
            filter_row, textvariable=self.journal_filter_var
        )
        self.journal_filter_entry.pack(side="left", fill="x", expand=True, padx=(4, 4))
        ttk.Button(
            filter_row, text="×", width=3, command=self._clear_journal_filter
        ).pack(side="left")

        outgoing_frame = ttk.Frame(outgoing_tab)
        outgoing_frame.pack(fill="both", expand=True, pady=(6, 0))
        self.outgoing_tree = ttk.Treeview(
            outgoing_frame,
            columns=("host", "route", "ping", "count", "last"),
            show="headings",
            selectmode="extended",
        )
        self.outgoing_tree.heading("host", text="Домен", anchor="w")
        self.outgoing_tree.heading("route", text="Маршрут", anchor="center")
        self.outgoing_tree.heading("ping", text="Пинг", anchor="center")
        self.outgoing_tree.heading("count", text="Подключений", anchor="e")
        self.outgoing_tree.heading("last", text="Последнее", anchor="center")
        self.outgoing_tree.column("host", anchor="w", width=140, stretch=True)
        self.outgoing_tree.column("route", anchor="center", width=65, stretch=False)
        self.outgoing_tree.column("ping", anchor="center", width=65, stretch=False)
        self.outgoing_tree.column("count", anchor="e", width=95, stretch=False)
        self.outgoing_tree.column("last", anchor="center", width=70, stretch=False)
        outgoing_scroll = ttk.Scrollbar(
            outgoing_frame, orient="vertical", command=self.outgoing_tree.yview
        )
        self.outgoing_tree.configure(yscrollcommand=outgoing_scroll.set)
        self.outgoing_tree.pack(side="left", fill="both", expand=True)
        outgoing_scroll.pack(side="right", fill="y")
        self.outgoing_tree.tag_configure("tor", foreground=PURPLE)
        self.outgoing_tree.tag_configure("direct", foreground=GREEN)
        self.outgoing_tree.tag_configure(
            "ping_warn", background="#fff1b8", foreground="#6b4e00"
        )
        self.outgoing_tree.tag_configure(
            "ping_bad", background="#ffd6d6", foreground="#8b1a1a"
        )
        self.outgoing_tree.bind("<Double-1>", self._on_outgoing_double_click)
        self.outgoing_tree.bind("<Return>", lambda _event: self._add_outgoing_to_sites())

        ttk.Label(
            outgoing_tab,
            text="Пинг — время TCP-подключения. ≥300 мс — жёлтым, ≥1000 мс — красным.",
            style="Hint.TLabel", wraplength=460,
        ).pack(fill="x", pady=(4, 0))

        outgoing_buttons = ttk.Frame(outgoing_tab)
        outgoing_buttons.pack(fill="x", pady=(6, 0))
        ttk.Button(
            outgoing_buttons, text="Добавить в список", command=self._add_outgoing_to_sites
        ).pack(side="left")
        ttk.Button(
            outgoing_buttons, text="Копировать", command=self._copy_outgoing
        ).pack(side="left", padx=(6, 0))
        ttk.Button(
            outgoing_buttons, text="Очистить", command=self._clear_journal
        ).pack(side="left", padx=(6, 0))
        self.journal_count_label = ttk.Label(
            outgoing_buttons, text="", style="Small.TLabel"
        )
        self.journal_count_label.pack(side="right")

        # errors
        self._build_errors_tab(errors_tab)
        # applications
        self._build_apps_tab(apps_tab)
        self.tabs.bind("<<NotebookTabChanged>>", self._on_tab_changed)

    def _build_errors_tab(self, parent: ttk.Frame) -> None:
        ttk.Label(
            parent,
            text="Домены, к которым не удалось подключиться: таймауты, DNS, отказ. "
                 "Кнопка справа добавляет домен в список.",
            style="Hint.TLabel", wraplength=460,
        ).pack(fill="x", pady=(0, 4))

        filter_row = ttk.Frame(parent)
        filter_row.pack(fill="x")
        ttk.Label(filter_row, text="Фильтр:").pack(side="left")
        self.error_filter_var = tk.StringVar()
        self.error_filter_var.trace_add("write", lambda *_args: self._refresh_errors())
        ttk.Entry(filter_row, textvariable=self.error_filter_var).pack(
            side="left", fill="x", expand=True, padx=(4, 4)
        )
        ttk.Button(
            filter_row, text="×", width=3, command=self._clear_error_filter
        ).pack(side="left")

        outer = ttk.Frame(parent)
        outer.pack(fill="both", expand=True, pady=(6, 0))
        panel_bg = ttk.Style(self.root).lookup("TFrame", "background") or BG
        self.errors_canvas = tk.Canvas(
            outer, highlightthickness=0, bg=panel_bg
        )
        errors_scroll = ttk.Scrollbar(
            outer, orient="vertical", command=self.errors_canvas.yview
        )
        self.errors_canvas.configure(yscrollcommand=errors_scroll.set)
        self.errors_canvas.pack(side="left", fill="both", expand=True)
        errors_scroll.pack(side="right", fill="y")
        self.errors_inner = ttk.Frame(self.errors_canvas)
        self._errors_window = self.errors_canvas.create_window(
            (0, 0), window=self.errors_inner, anchor="nw"
        )
        self.errors_inner.bind("<Configure>", self._on_errors_inner_configure)
        self.errors_canvas.bind("<Configure>", self._on_errors_canvas_configure)
        self.errors_canvas.bind("<MouseWheel>", self._on_errors_wheel)
        self.errors_inner.bind("<MouseWheel>", self._on_errors_wheel)

        errors_buttons = ttk.Frame(parent)
        errors_buttons.pack(fill="x", pady=(6, 0))
        ttk.Button(
            errors_buttons, text="Очистить", command=self._clear_errors
        ).pack(side="left")
        self.errors_count_label = ttk.Label(
            errors_buttons, text="", style="Small.TLabel"
        )
        self.errors_count_label.pack(side="right")

    def _on_errors_inner_configure(self, _event: tk.Event) -> None:
        self.errors_canvas.configure(scrollregion=self.errors_canvas.bbox("all"))

    def _on_errors_canvas_configure(self, event: tk.Event) -> None:
        self.errors_canvas.itemconfigure(self._errors_window, width=event.width)

    def _on_errors_wheel(self, event: tk.Event) -> str:
        step = -1 if event.delta > 0 else 1
        self.errors_canvas.yview_scroll(step, "units")
        return "break"

    # ------------------------------------------------------------- apps tab
    def _build_apps_tab(self, parent: ttk.Frame) -> None:
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(2, weight=1)

        ttk.Label(
            parent,
            text="Drover-хук для приложений, которые загружают version.dll "
                 "(Discord/Electron, x64). Весь TCP приложения пойдёт через Tor. "
                 "После установки перезапустите приложение.",
            style="Hint.TLabel", wraplength=460,
        ).grid(row=0, column=0, sticky="ew", pady=(0, 4))

        self.drover_status_label = ttk.Label(
            parent, text="", style="Hint.TLabel", wraplength=460
        )
        self.drover_status_label.grid(row=1, column=0, sticky="ew", pady=(0, 4))

        tree_frame = ttk.Frame(parent)
        tree_frame.grid(row=2, column=0, sticky="nsew")
        self.apps_tree = ttk.Treeview(
            tree_frame,
            columns=("app", "status"),
            show="headings",
            selectmode="browse",
        )
        self.apps_tree.heading("app", text="Приложение", anchor="w")
        self.apps_tree.heading("status", text="Статус", anchor="w")
        self.apps_tree.column("app", anchor="w", width=220, stretch=True)
        self.apps_tree.column("status", anchor="w", width=120, stretch=False)
        scroll = ttk.Scrollbar(
            tree_frame, orient="vertical", command=self.apps_tree.yview
        )
        self.apps_tree.configure(yscrollcommand=scroll.set)
        self.apps_tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.apps_tree.tag_configure("installed", foreground=GREEN)
        self.apps_tree.tag_configure("not_installed", foreground=MUTED)
        self.apps_tree.tag_configure("overwritten", foreground=ORANGE)
        self.apps_tree.tag_configure("incomplete", foreground=ORANGE)
        self.apps_tree.tag_configure("missing", foreground=RED)
        self.apps_tree.bind("<<TreeviewSelect>>", lambda _event: self._on_app_selected())

        self.app_path_label = ttk.Label(
            parent, text="", style="Hint.TLabel", wraplength=460
        )
        self.app_path_label.grid(row=3, column=0, sticky="ew", pady=(4, 0))

        first_buttons = ttk.Frame(parent)
        first_buttons.grid(row=4, column=0, sticky="ew", pady=(6, 0))
        ttk.Button(
            first_buttons, text="Добавить .exe…", command=self._add_app
        ).pack(side="left")
        ttk.Button(
            first_buttons, text="Убрать", command=self._remove_app
        ).pack(side="left", padx=(6, 0))
        self.apps_count_label = ttk.Label(
            first_buttons, text="", style="Small.TLabel"
        )
        self.apps_count_label.pack(side="right")

        second_buttons = ttk.Frame(parent)
        second_buttons.grid(row=5, column=0, sticky="ew", pady=(6, 0))
        ttk.Button(
            second_buttons, text="Установить хук", command=self._install_app_hook
        ).pack(side="left")
        ttk.Button(
            second_buttons, text="Удалить хук", command=self._uninstall_app_hook
        ).pack(side="left", padx=(6, 0))
        ttk.Button(
            second_buttons, text="Запустить", command=self._launch_app
        ).pack(side="left", padx=(6, 0))

    def _on_tab_changed(self, _event: tk.Event | None = None) -> None:
        if not hasattr(self, "apps_tab"):
            return
        try:
            if self.tabs.select() == str(self.apps_tab):
                self._refresh_apps()
        except tk.TclError:
            pass

    def _refresh_apps(self) -> None:
        if not hasattr(self, "apps_tree"):
            return
        selected = self._selected_app()
        for item in self.apps_tree.get_children():
            self.apps_tree.delete(item)
        self._app_iids.clear()
        installed = 0
        for index, path in enumerate(self.settings.apps):
            status = drover.hook_status(path)
            if status == "installed":
                installed += 1
            iid = f"app{index}"
            self._app_iids[iid] = path
            name = Path(path).name or path
            self.apps_tree.insert(
                "",
                "end",
                iid=iid,
                values=(name, APP_STATUS_LABELS.get(status, status)),
                tags=(status,),
            )
        if selected:
            self._select_app(selected)
        elif self.settings.apps:
            self.apps_tree.selection_set("app0")

        if hasattr(self, "apps_count_label"):
            self.apps_count_label.configure(
                text=f"Приложений: {len(self.settings.apps)}  •  с хуком: {installed}"
            )
        if hasattr(self, "drover_status_label"):
            payload = drover.find_drover_dir(self.settings)
            if payload is not None:
                self.drover_status_label.configure(
                    text=f"Drover: {payload}", foreground=MUTED
                )
            else:
                self.drover_status_label.configure(
                    text="Drover не найден — укажите папку discord-drover в «Настройках».",
                    foreground=RED,
                )
        self._on_app_selected()

    def _selected_app(self) -> str | None:
        if not hasattr(self, "apps_tree"):
            return None
        selection = self.apps_tree.selection()
        if not selection:
            return None
        return self._app_iids.get(selection[0])

    def _select_app(self, path: str) -> None:
        wanted = path.lower()
        for iid, existing in self._app_iids.items():
            if existing.lower() == wanted:
                self.apps_tree.selection_set(iid)
                self.apps_tree.see(iid)
                return

    def _on_app_selected(self) -> None:
        if not hasattr(self, "app_path_label"):
            return
        path = self._selected_app()
        if not path:
            self.app_path_label.configure(
                text="Выберите .exe. Хук ставится в папку приложения.", foreground=MUTED
            )
            return
        status = APP_STATUS_LABELS.get(drover.hook_status(path), "")
        self.app_path_label.configure(text=f"{path}  •  {status}", foreground=MUTED)

    def _add_app(self) -> None:
        path = filedialog.askopenfilename(
            parent=self.root,
            title="Добавить приложение",
            filetypes=[("Программы", "*.exe"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        try:
            resolved = str(Path(path).resolve())
        except OSError:
            resolved = str(Path(path).absolute())
        existing = {existing.lower() for existing in self.settings.apps}
        if resolved.lower() in existing:
            self._notice("Это приложение уже есть в списке.", "muted", 5000)
            return
        self.settings.apps.append(resolved)
        self._save_settings()
        self._refresh_apps()
        self._select_app(resolved)
        self._log("info", f"Добавлено приложение: {resolved}")
        self._notice("Приложение добавлено. Нажмите «Установить хук».", "success")

    def _remove_app(self) -> None:
        path = self._selected_app()
        if not path:
            self._notice("Выберите приложение в списке.", "muted", 5000)
            return
        status = drover.hook_status(path)
        if status in {"installed", "overwritten", "incomplete"}:
            if not messagebox.askyesno(
                APP_TITLE,
                "У приложения установлен Drover-хук. Удалить хук и убрать приложение "
                "из списка?\n\nЕсли приложение сейчас запущено, закройте его перед удалением.",
                parent=self.root,
            ):
                return
            result = drover.uninstall_hook(path)
            if not result.ok:
                messagebox.showerror(APP_TITLE, result.message, parent=self.root)
                return
            self._log("info", result.message)
        self.settings.apps = [
            existing
            for existing in self.settings.apps
            if existing.lower() != path.lower()
        ]
        self._save_settings()
        self._refresh_apps()
        self._log("info", f"Приложение убрано из списка: {path}")

    def _install_app_hook(self) -> None:
        path = self._selected_app()
        if not path:
            self._notice("Выберите приложение в списке.", "muted", 5000)
            return
        result = drover.install_hook(path, self.settings)
        if result.ok:
            self._log("info", result.message)
            self._notice("Drover-хук установлен. Перезапустите приложение.", "success", 10000)
            messagebox.showinfo("Drover-хук", result.message, parent=self.root)
        else:
            self._log("error", result.message)
            self._notice("Не удалось установить хук.", "error", 8000)
            messagebox.showerror("Drover-хук", result.message, parent=self.root)
        self._refresh_apps()

    def _uninstall_app_hook(self) -> None:
        path = self._selected_app()
        if not path:
            self._notice("Выберите приложение в списке.", "muted", 5000)
            return
        result = drover.uninstall_hook(path)
        if result.ok:
            self._log("info", result.message)
            self._notice("Drover-хук удалён.", "success")
            messagebox.showinfo("Drover-хук", result.message, parent=self.root)
        else:
            self._log("error", result.message)
            messagebox.showerror("Drover-хук", result.message, parent=self.root)
        self._refresh_apps()

    def _launch_app(self) -> None:
        path = self._selected_app()
        if not path:
            self._notice("Выберите приложение в списке.", "muted", 5000)
            return
        if not Path(path).is_file():
            self._notice("Файл приложения не найден.", "error", 6000)
            return
        if drover.hook_status(path) != "installed":
            self._notice(
                "Хук не установлен — приложение пойдёт напрямую. "
                "Установите хук и перезапустите его.",
                "error", 9000,
            )
        try:
            subprocess.Popen([path], cwd=str(Path(path).parent))
        except OSError as exc:
            self._log("error", f"Не удалось запустить {path}: {exc}")
            messagebox.showerror(APP_TITLE, f"Не удалось запустить приложение:\n{exc}", parent=self.root)
            return
        self._log("info", f"Запущено приложение: {path}")

    # ------------------------------------------------------------- logging
    def _log_from_network(self, kind: str, message: str) -> None:
        self.events.put(("log", kind, message))

    def _connection_from_network(self, host: str, port: int, route: str, latency_ms: float) -> None:
        self.events.put(("connection", host, port, route, latency_ms))

    def _failure_from_network(
        self, host: str, port: int, route: str, reason: str, elapsed_ms: float
    ) -> None:
        self.events.put(("failure", host, port, route, reason, elapsed_ms))

    def _log(self, kind: str, message: str) -> None:
        self._append_log(kind, message)

    def _append_log(self, kind: str, message: str) -> None:
        prefixes = {
            "tor": "TOR    ",
            "direct": "DIRECT ",
            "error": "ОШИБКА ",
            "notice": "!      ",
            "info": "",
        }
        tags = {"tor": "tor", "direct": "direct", "error": "error", "notice": "notice", "info": "info"}
        prefix = prefixes.get(kind, "")
        tag = tags.get(kind, "plain")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", time.strftime("%H:%M:%S  "), "time")
        self.log_text.insert("end", f"{prefix}{message}\n", tag)
        try:
            total = int(self.log_text.index("end-1c").split(".", 1)[0])
            if total > 2500:
                self.log_text.delete("1.0", "500.0")
        except (ValueError, tk.TclError):
            pass
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    # ---------------------------------------------------------- outgoing tab
    def _schedule_journal_refresh(self) -> None:
        if self._closing or self._journal_job is not None:
            return
        self._journal_job = self.root.after(250, self._refresh_journal)

    def _refresh_journal(self) -> None:
        self._journal_job = None
        if not hasattr(self, "outgoing_tree"):
            return
        selected = set(self.outgoing_tree.selection())
        for item in self.outgoing_tree.get_children():
            self.outgoing_tree.delete(item)
        self._outgoing_iids.clear()

        filter_text = self.journal_filter_var.get() if hasattr(self, "journal_filter_var") else ""
        records = self.journal.snapshot(filter_text)
        for record in records:
            iid = f"{record.host}|{record.route}"
            self._outgoing_iids[iid] = (record.host, record.route)
            ping_text = (
                f"{record.latency_ms:.0f}" if record.latency_ms > 0 else "—"
            )
            band = ping_band(record.latency_ms)
            if band == "bad":
                tags = ("ping_bad",)
            elif band == "warn":
                tags = ("ping_warn",)
            else:
                tags = (record.route,)
            self.outgoing_tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    record.host,
                    "Tor" if record.route == "tor" else "напрямую",
                    ping_text,
                    record.count,
                    self._format_journal_time(record.last_seen),
                ),
                tags=tags,
            )
        if selected:
            keep = [iid for iid in selected if iid in self._outgoing_iids]
            if keep:
                self.outgoing_tree.selection_set(keep)

        if hasattr(self, "journal_count_label"):
            total = self.journal.total_connections
            if filter_text.strip():
                label = (
                    f"Показано: {len(records)} из {len(self.journal)}"
                    f"  •  подключений: {total}"
                )
            else:
                label = f"Доменов: {len(self.journal)}  •  подключений: {total}"
            self.journal_count_label.configure(text=label)

    @staticmethod
    def _format_journal_time(timestamp: float) -> str:
        moment = time.localtime(timestamp)
        now = time.localtime()
        if (moment.tm_year, moment.tm_yday) == (now.tm_year, now.tm_yday):
            return time.strftime("%H:%M:%S", moment)
        return time.strftime("%d.%m %H:%M", moment)

    def _selected_outgoing_records(self) -> list[tuple[str, str]]:
        if not hasattr(self, "outgoing_tree"):
            return []
        return [
            self._outgoing_iids[iid]
            for iid in self.outgoing_tree.selection()
            if iid in self._outgoing_iids
        ]

    def _add_outgoing_to_sites(self) -> None:
        records = self._selected_outgoing_records()
        if not records:
            self._notice("Выберите домен в таблице «Исходящие».", "muted", 5000)
            return
        hosts = sorted({host for host, _route in records})
        before = len(self.settings.sites)
        self._add_sites("\n".join(hosts))
        added = len(self.settings.sites) - before
        if added:
            self._log(
                "info",
                f"Из журнала исходящих добавлено доменов: {added}."
                " Новые подключения к ним пойдут через Tor.",
            )

    def _copy_outgoing(self) -> None:
        records = self._selected_outgoing_records()
        if not records:
            self._notice("Выберите домены для копирования.", "muted", 5000)
            return
        hosts = sorted({host for host, _route in records})
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append("\n".join(hosts))
        except tk.TclError:
            pass
        self._notice(f"Скопировано доменов: {len(hosts)}.", "success", 5000)

    def _clear_journal(self) -> None:
        if len(self.journal) == 0:
            return
        self.journal.clear()
        if self._journal_job is not None:
            try:
                self.root.after_cancel(self._journal_job)
            except tk.TclError:
                pass
            self._journal_job = None
        self._refresh_journal()
        self._log("info", "Журнал исходящих соединений очищен.")

    def _clear_journal_filter(self) -> None:
        if hasattr(self, "journal_filter_var"):
            self.journal_filter_var.set("")

    def _on_outgoing_double_click(self, event: tk.Event) -> None:
        if self.outgoing_tree.identify_region(event.x, event.y) == "cell":
            self._add_outgoing_to_sites()

    # ------------------------------------------------------------- errors tab
    def _schedule_errors_refresh(self) -> None:
        if self._closing or self._errors_job is not None:
            return
        self._errors_job = self.root.after(300, self._refresh_errors)

    def _refresh_errors(self) -> None:
        self._errors_job = None
        if not hasattr(self, "errors_inner"):
            return
        try:
            scroll_position = self.errors_canvas.yview()
        except tk.TclError:
            scroll_position = (0.0, 1.0)

        for child in self.errors_inner.winfo_children():
            child.destroy()

        filter_text = (
            self.error_filter_var.get() if hasattr(self, "error_filter_var") else ""
        )
        records = self.failures.snapshot(filter_text)
        if not records:
            ttk.Label(
                self.errors_inner,
                text="Пока ошибок нет.",
                foreground=MUTED,
            ).pack(anchor="w", pady=10)
        for record in records:
            self._build_error_row(record)

        if hasattr(self, "errors_count_label"):
            total = self.failures.total_attempts
            if filter_text.strip():
                label = (
                    f"Показано: {len(records)} из {len(self.failures)}"
                    f"  •  попыток: {total}"
                )
            else:
                label = f"Ошибок: {len(self.failures)}  •  попыток: {total}"
            self.errors_count_label.configure(text=label)

        self.errors_inner.update_idletasks()
        self.errors_canvas.configure(scrollregion=self.errors_canvas.bbox("all"))
        try:
            self.errors_canvas.yview_moveto(scroll_position[0])
        except tk.TclError:
            pass

    def _build_error_row(self, record) -> None:
        row = ttk.Frame(self.errors_inner)
        row.pack(fill="x", pady=(0, 2))

        text_frame = ttk.Frame(row)
        text_frame.pack(side="left", fill="x", expand=True)
        host_text = (
            f"{record.host}:{record.port}" if record.port else record.host
        )
        title = ttk.Label(
            text_frame, text=host_text, font=(self.family, 9, "bold")
        )
        title.pack(anchor="w")

        band = ping_band(record.elapsed_ms)
        color = ORANGE if band == "warn" else RED
        wait_text = (
            f"{record.elapsed_ms:.0f} мс" if record.elapsed_ms > 0 else "—"
        )
        parts = [
            "Tor" if record.route == "tor" else "напрямую",
            record.reason,
            wait_text,
        ]
        if record.count > 1:
            parts.append(f"×{record.count}")
        parts.append(self._format_journal_time(record.last_seen))
        details = ttk.Label(
            text_frame,
            text=" · ".join(parts),
            foreground=color,
            wraplength=400,
            justify="left",
        )
        details.pack(anchor="w")

        if self.rules.match(record.host):
            button = ttk.Button(row, text="В списке", state="disabled", width=11)
        else:
            button = ttk.Button(
                row,
                text="В список",
                width=11,
                command=lambda host=record.host: self._add_error_host(host),
            )
        button.pack(side="right", padx=(6, 0))

        for widget in (row, text_frame, title, details, button):
            widget.bind("<MouseWheel>", self._on_errors_wheel)
        ttk.Separator(self.errors_inner).pack(fill="x", pady=(0, 3))

    def _add_error_host(self, host: str) -> None:
        self._add_sites(host)
        self._refresh_errors()

    def _clear_errors(self) -> None:
        if len(self.failures) == 0:
            return
        self.failures.clear()
        if self._errors_job is not None:
            try:
                self.root.after_cancel(self._errors_job)
            except tk.TclError:
                pass
            self._errors_job = None
        self._refresh_errors()
        self._log("info", "Журнал ошибок очищен.")

    def _clear_error_filter(self) -> None:
        if hasattr(self, "error_filter_var"):
            self.error_filter_var.set("")

    def _poll_events(self) -> None:
        if self._closing:
            return
        for _ in range(300):
            try:
                event = self.events.get_nowait()
            except queue.Empty:
                break
            kind = event[0]
            if kind == "log":
                self._append_log(event[1], event[2])
            elif kind == "connection":
                self.journal.record(event[1], event[2], event[3], event[4])
                self._schedule_journal_refresh()
            elif kind == "failure":
                self.failures.record(
                    event[1], event[2], event[3], event[4], event[5]
                )
                self._schedule_errors_refresh()
            elif kind == "probe":
                self._handle_probe_result(event[1])
            elif kind == "antitor":
                self._handle_antitor_result(bool(event[1]), str(event[2]))
        self.root.after(120, self._poll_events)

    def _notice(self, text: str, kind: str = "info", timeout: int = 7000) -> None:
        colors = {"info": PURPLE, "success": GREEN, "error": RED, "muted": MUTED}
        try:
            self.notice_label.configure(text=text, fg=colors.get(kind, PURPLE))
        except tk.TclError:
            return
        if self._notice_job is not None:
            try:
                self.root.after_cancel(self._notice_job)
            except tk.TclError:
                pass
            self._notice_job = None
        if timeout > 0:
            shown = text

            def clear() -> None:
                if self.notice_label.cget("text") == shown:
                    self.notice_label.configure(text="")

            self._notice_job = self.root.after(timeout, clear)

    # --------------------------------------------------------------- sites
    def _active_proxy_port(self) -> int:
        return self.service.proxy_port if self.service.running else self.settings.proxy_port

    def _active_pac_port(self) -> int:
        return self.service.pac_port if self.service.running else self.settings.pac_port

    def _refresh_sites(self) -> None:
        selected = set(self.tree.selection()) if hasattr(self, "tree") else set()
        for item in self.tree.get_children():
            self.tree.delete(item)
        for site in self.settings.sites:
            self.tree.insert("", "end", iid=site, values=(display_site(site),))
        if selected:
            keep = [site for site in self.settings.sites if site in selected]
            if keep:
                self.tree.selection_set(keep)
        count = len(self.settings.sites)
        self.header_count.configure(text=_plural_sites(count))
        self.sites_count_label.configure(text=_plural_sites(count))
        self._update_status()

    def _apply_site_change(self) -> None:
        self.settings.validate()
        self.rules.set_sites(self.settings.sites)
        self._save_settings()
        self._refresh_sites()
        if hasattr(self, "errors_inner"):
            self._refresh_errors()

    def _add_from_entry(self) -> None:
        text = self.site_var.get().strip()
        if not text:
            self._notice("Введите домен или ссылку.", "error", 4000)
            return
        before = len(self.settings.sites)
        self._add_sites(text)
        if len(self.settings.sites) > before:
            self.site_var.set("")
        self.site_entry.focus_set()

    def _add_sites(self, text: str) -> None:
        valid, rejected = parse_site_list(text)
        existing = set(self.settings.sites)
        added: list[str] = []
        duplicates = 0
        for site in valid:
            if site in existing:
                duplicates += 1
            else:
                existing.add(site)
                self.settings.sites.append(site)
                added.append(site)

        if added:
            self._apply_site_change()
            self._log("info", f"Добавлено сайтов: {len(added)} — {', '.join(display_site(s) for s in added[:5])}"
                              + ("…" if len(added) > 5 else ""))
            self._notice(f"Добавлено: {len(added)}. Всего сайтов: {len(self.settings.sites)}.",
                         "success")
        elif valid:
            self._notice("Эти сайты уже есть в списке.", "muted", 5000)
        if rejected:
            self._log("notice", "Пропущено (не похоже на домен): " + ", ".join(rejected[:10])
                      + ("…" if len(rejected) > 10 else ""))
            if not added and not valid:
                self._notice("Не удалось распознать домен: " + rejected[0], "error", 6000)
        elif not added and duplicates:
            self._notice("Такие сайты уже есть в списке.", "muted", 5000)

    def _add_from_text(self) -> None:
        dialog = tk.Toplevel(self.root)
        dialog.title("Добавить список сайтов")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.geometry("560x400")
        frame = ttk.Frame(dialog, padding=12)
        frame.pack(fill="both", expand=True)
        ttk.Label(
            frame,
            text="Вставьте домены или ссылки — по одному в строке, либо через запятую.",
        ).pack(anchor="w")
        text = tk.Text(frame, wrap="word", height=14, font=(self.family, 10))
        text.pack(fill="both", expand=True, pady=(6, 8))
        text.focus_set()

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x")

        def add() -> None:
            content = text.get("1.0", "end")
            if not content.strip():
                return
            self._add_sites(content)
            dialog.destroy()

        ttk.Button(buttons, text="Добавить", command=add).pack(side="right")
        ttk.Button(buttons, text="Отмена", command=dialog.destroy).pack(side="right", padx=(0, 6))

    def _remove_selected(self) -> None:
        selected = list(self.tree.selection())
        if not selected:
            self._notice("Выберите сайты в списке.", "muted", 4000)
            return
        remove = set(selected)
        self.settings.sites = [site for site in self.settings.sites if site not in remove]
        self._apply_site_change()
        self._log("info", f"Удалено сайтов: {len(selected)}")

    def _clear_sites(self) -> None:
        if not self.settings.sites:
            return
        if not messagebox.askyesno(
            APP_TITLE, f"Удалить все сайты из списка ({len(self.settings.sites)})?", parent=self.root
        ):
            return
        count = len(self.settings.sites)
        self.settings.sites = []
        self._apply_site_change()
        self._log("info", f"Список очищен (удалено {count}).")

    def _import_file(self) -> None:
        path = filedialog.askopenfilename(
            parent=self.root,
            title="Импорт списка сайтов",
            filetypes=[("Текст", "*.txt *.list"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        try:
            data = Path(path).read_bytes()
        except OSError as exc:
            messagebox.showerror(APP_TITLE, f"Не удалось прочитать файл:\n{exc}", parent=self.root)
            return
        for encoding in ("utf-8-sig", "utf-8", "cp1251"):
            try:
                text = data.decode(encoding)
                break
            except UnicodeDecodeError:
                continue
        else:
            messagebox.showerror(APP_TITLE, "Не удалось определить кодировку файла.", parent=self.root)
            return
        self._add_sites(text)
        self._log("info", f"Импорт из файла: {path}")

    def _export_file(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Экспорт списка сайтов",
            initialfile="TorSite-sites.txt",
            defaultextension=".txt",
            filetypes=[("Текст", "*.txt"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        try:
            Path(path).write_text("\n".join(self.settings.sites) + "\n", encoding="utf-8")
        except OSError as exc:
            messagebox.showerror(APP_TITLE, f"Не удалось записать файл:\n{exc}", parent=self.root)
            return
        self._notice(f"Список сохранён: {path}", "success")
        self._log("info", f"Экспорт в файл: {path}")

    def _open_selected(self) -> None:
        selected = list(self.tree.selection())
        if not selected:
            self._notice("Выберите сайт в списке (двойной клик — открыть).", "muted", 5000)
            return
        if not self.service.running:
            if not messagebox.askyesno(
                APP_TITLE,
                "Защита ещё не запущена. Запустить её и открыть сайт?",
                parent=self.root,
            ):
                return
            if not self._start_protection():
                return
        if self._windows_available and not self._applied:
            try:
                self._apply_windows()
            except winproxy.WindowsProxyError as exc:
                self._log("error", f"PAC в Windows не включён: {exc}")
                messagebox.showwarning(APP_TITLE, f"Не удалось включить PAC в Windows:\n{exc}",
                                       parent=self.root)
                return
        for site in selected[:5]:
            url = open_url_for(site)
            try:
                opened = webbrowser.open(url, new=2)
            except Exception as exc:
                self._log("error", f"Не удалось открыть {url}: {exc}")
                continue
            self._log("info", f"Открываю {url}" if opened else f"Браузер не ответил: {url}")

    # -------------------------------------------------------------- service
    def _toggle_protection(self) -> None:
        if self.service.running:
            self._stop_protection()
        else:
            self._start_protection()

    def _start_protection(self) -> bool:
        if self.service.running:
            return True
        if not self.settings.sites:
            messagebox.showwarning(
                APP_TITLE,
                "Сначала добавьте хотя бы один сайт в список.",
                parent=self.root,
            )
            return False

        self._notice("Запускаю локальный прокси…", "info", 0)
        self.start_btn.configure(state="disabled")
        self.root.update_idletasks()
        try:
            self.service.start(self.settings)
        except Exception as exc:
            self._log("error", f"Не удалось запустить прокси: {exc}")
            messagebox.showerror(APP_TITLE, f"Не удалось запустить прокси.\n\n{exc}", parent=self.root)
            self._update_running_ui()
            self._update_status()
            return False

        self._last_proxy_port = self.service.proxy_port
        self._last_pac_port = self.service.pac_port
        self._log(
            "info",
            f"Защита включена: {len(self.settings.sites)} сайтов через Tor, остальное — напрямую.",
        )

        if self.settings.auto_start_antitor and not is_port_open(
            self.settings.tor_host, self.settings.tor_port, timeout=0.4
        ):
            self._launch_antitor(auto=True)

        if self.settings.apply_system_proxy and self._windows_available:
            try:
                self._apply_windows()
            except winproxy.WindowsProxyError as exc:
                self._log("error", f"PAC в Windows не включён: {exc}")
                messagebox.showwarning(
                    APP_TITLE,
                    f"Прокси запущен, но PAC в Windows не включён:\n{exc}",
                    parent=self.root,
                )

        self._update_running_ui()
        self._update_status()
        if is_port_open(self.settings.tor_host, self.settings.tor_port, timeout=0.4):
            self._notice("Защита включена. Сайты из списка идут через Tor.", "success")
        else:
            self._notice(
                "Прокси запущен, но Tor не отвечает. Запустите AntiTor.exe.",
                "error", 10000,
            )
        return True

    def _stop_protection(self) -> None:
        if self._applied:
            self._restore_windows(quiet=True)
        if self.service.running:
            self.service.stop()
            self._log("info", "Защита остановлена.")
        self._update_running_ui()
        self._update_status()

    def _apply_windows(self) -> None:
        if not self._windows_available:
            raise winproxy.WindowsProxyError("управление прокси доступно только в Windows")
        if not self.service.running:
            raise winproxy.WindowsProxyError("сначала запустите защиту")
        url = pac_url(
            self.settings.proxy_host,
            self._active_pac_port(),
            cache_buster=int(time.time()),
        )
        winproxy.apply_pac(url, self.store.backup_path, self.store.applied_path)
        self._applied = True
        self._log("info", f"PAC Windows включён: {url}")
        self._notice("Windows теперь использует PAC TorSite.", "success")
        self._update_running_ui()
        self._update_status()

    def _restore_windows(self, quiet: bool = False) -> None:
        if not self._windows_available:
            return
        try:
            winproxy.restore(
                self.store.backup_path,
                self.store.applied_path,
                expected_pac_url=pac_url(self.settings.proxy_host, self._last_pac_port),
            )
            self._applied = False
            self._log("info", "PAC Windows выключен, прежние настройки восстановлены.")
            if not quiet:
                self._notice("Настройки прокси Windows восстановлены.", "success")
        except winproxy.WindowsProxyError as exc:
            try:
                self._applied = winproxy.is_applied(
                    self.store.backup_path, self.store.applied_path
                )
            except Exception:
                self._applied = False
            self._log("notice", f"Windows: {exc}")
            if not quiet:
                messagebox.showwarning(APP_TITLE, str(exc), parent=self.root)
        self._update_running_ui()
        self._update_status()

    def _toggle_windows(self) -> None:
        if not self._windows_available:
            self._notice("Управление системным прокси доступно только в Windows.", "error")
            return
        if self._applied:
            self._restore_windows()
            return
        if not self.service.running:
            self._notice("Сначала запустите защиту.", "muted", 5000)
            return
        try:
            self._apply_windows()
        except winproxy.WindowsProxyError as exc:
            self._log("error", f"PAC в Windows не включён: {exc}")
            messagebox.showerror(APP_TITLE, f"Не удалось включить PAC:\n{exc}", parent=self.root)

    def _copy_pac(self) -> None:
        url = pac_url(self.settings.proxy_host, self._active_pac_port())
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(url)
        except tk.TclError:
            pass
        self._notice(f"PAC-ссылка скопирована: {url}", "success", 8000)
        self._log("info", f"PAC-ссылка: {url}")

    def _open_pac(self) -> None:
        url = pac_url(self.settings.proxy_host, self._active_pac_port())
        if not self.service.running:
            self._notice("PAC-сервер сейчас выключен.", "muted", 5000)
            return
        try:
            webbrowser.open(url, new=2)
        except Exception as exc:
            self._log("error", f"Не удалось открыть PAC: {exc}")

    # --------------------------------------------------------------- AntiTor
    def _probe_tor(self) -> None:
        if self._probe_busy:
            return
        self._probe_busy = True
        self.probe_btn.configure(state="disabled", text="Проверка…")
        self._notice("Проверяю SOCKS и выход Tor…", "info", 0)
        host, port = self.settings.tor_host, self.settings.tor_port

        def work() -> None:
            result = probe_tor(host, port)
            self.events.put(("probe", result))

        threading.Thread(target=work, name="TorSite-probe", daemon=True).start()

    def _handle_probe_result(self, result: ProbeResult) -> None:
        self._probe_busy = False
        self.probe_btn.configure(state="normal", text="Проверить Tor")
        if result.ok:
            self._log("info", f"Проверка Tor: {result.message} ({result.elapsed:.1f} с).")
            self._notice(f"Tor работает ({result.elapsed:.1f} с).", "success", 8000)
        else:
            self._log("error", f"Проверка Tor: {result.message}.")
            self._notice(result.message, "error", 10000)
        self._update_status()

    def _launch_antitor(self, auto: bool = False) -> None:
        if self._antitor_busy:
            return
        if is_port_open(self.settings.tor_host, self.settings.tor_port, timeout=0.4):
            self._log("info", "Tor уже слушает — AntiTor запускать не нужно.")
            self._notice("Tor уже работает.", "success", 5000)
            return

        path = find_antitor(self.settings.antitor_path)
        if not path:
            message = "AntiTor.exe не найден. Укажите путь к нему в «Настройках»."
            self._log("notice", message)
            if not auto:
                messagebox.showinfo(APP_TITLE, message, parent=self.root)
            else:
                self._notice(message, "error", 10000)
            return

        if not self.settings.antitor_path:
            self.settings.antitor_path = path
            self._save_settings()

        self._antitor_busy = True
        self.antitor_btn.configure(state="disabled", text="Запуск…")
        self._log("info", f"Запускаю AntiTor.exe: {path}")
        self._notice("AntiTor запускается; жду порт Tor…", "info", 0)
        host, port = self.settings.tor_host, self.settings.tor_port

        def work() -> None:
            try:
                launch_antitor(path)
                ok = wait_for_port(host, port, timeout=45.0)
                self.events.put(("antitor", ok, path))
            except Exception as exc:
                self.events.put(("antitor", False, str(exc)))

        threading.Thread(target=work, name="TorSite-antitor", daemon=True).start()

    def _handle_antitor_result(self, ok: bool, detail: str) -> None:
        self._antitor_busy = False
        self.antitor_btn.configure(state="normal", text="Запустить AntiTor")
        if ok:
            self._log("info", "AntiTor запущен, Tor слушает SOCKS-порт.")
            self._notice("AntiTor/Tor готов к работе.", "success", 8000)
        else:
            self._log("error", f"AntiTor не вышел на связь: {detail}")
            self._notice("AntiTor не запустился или Tor ещё не готов. Проверьте окно AntiTor.",
                         "error", 10000)
        self._update_status()

    # --------------------------------------------------------------- status
    def _tick(self) -> None:
        if self._closing:
            return
        self._update_status()
        self.root.after(3000, self._tick)

    def _update_status(self) -> None:
        tor_online = is_port_open(self.settings.tor_host, self.settings.tor_port, timeout=0.35)
        if tor_online:
            self._set_status(
                self.status_tor, f"● Tor: {self.settings.tor_host}:{self.settings.tor_port}", GREEN
            )
        else:
            self._set_status(
                self.status_tor, f"○ Tor не запущен ({self.settings.tor_host}:{self.settings.tor_port})", RED
            )

        if self.service.running:
            self._set_status(
                self.status_proxy,
                f"● HTTP-прокси: {self.settings.proxy_host}:{self.service.proxy_port}",
                GREEN,
            )
        else:
            self._set_status(self.status_proxy, "○ HTTP-прокси выключен", MUTED)

        if not self._windows_available:
            self._set_status(self.status_windows, "— Windows: недоступно", MUTED)
            applied = False
        else:
            try:
                applied = winproxy.is_applied(
                    self.store.backup_path, self.store.applied_path
                )
            except Exception:
                applied = self._applied
            self._applied = applied
            if applied:
                self._set_status(self.status_windows, "● Windows: PAC включён", GREEN)
            elif self.service.running:
                self._set_status(self.status_windows, "○ Windows: PAC выключен", ORANGE)
            else:
                self._set_status(self.status_windows, "○ Windows: PAC выключен", MUTED)

        self._update_running_ui(applied)

        proxy_text = (
            f"{self.settings.proxy_host}:{self.service.proxy_port}"
            if self.service.running
            else "—"
        )
        pac_text = (
            pac_url(self.settings.proxy_host, self.service.pac_port)
            if self.service.running
            else "—"
        )
        self.footer.configure(
            text=(
                f"TorSite {__version__}   •   Сайтов: {len(self.settings.sites)}   •   "
                f"Tor: {self.settings.tor_host}:{self.settings.tor_port}   •   "
                f"HTTP: {proxy_text}   •   PAC: {pac_text}"
            )
        )

    def _set_status(self, label: tk.Label, text: str, color: str) -> None:
        label.configure(text=text, fg=color)

    def _update_running_ui(self, applied: bool | None = None) -> None:
        if applied is None:
            applied = self._applied
        self._applied = applied
        running = self.service.running
        self.start_btn.configure(state="disabled" if running or self._closing else "normal")
        self.stop_btn.configure(state="normal" if running else "disabled")
        self.win_btn.configure(
            state="normal" if (running or applied) and self._windows_available else "disabled",
            text="Выключить в Windows" if applied else "Включить в Windows",
        )
        self.copy_pac_btn.configure(state="normal")
        self.probe_btn.configure(state="disabled" if self._probe_busy else "normal")
        self.antitor_btn.configure(state="disabled" if self._antitor_busy else "normal")
        self.settings_btn.configure(state="disabled" if self._closing else "normal")

    # -------------------------------------------------------------- settings
    def _open_settings(self) -> None:
        dialog = tk.Toplevel(self.root)
        dialog.title("Настройки TorSite")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)
        frame = ttk.Frame(dialog, padding=14)
        frame.pack(fill="both", expand=True)

        antitor_var = tk.StringVar(value=self.settings.antitor_path)
        drover_dir_var = tk.StringVar(value=self.settings.drover_dir)
        tor_host_var = tk.StringVar(value=self.settings.tor_host)
        tor_port_var = tk.StringVar(value=str(self.settings.tor_port))
        proxy_port_var = tk.StringVar(value=str(self.settings.proxy_port))
        pac_port_var = tk.StringVar(value=str(self.settings.pac_port))
        auto_antitor_var = tk.BooleanVar(value=self.settings.auto_start_antitor)
        auto_windows_var = tk.BooleanVar(value=self.settings.apply_system_proxy)

        row = 0
        ttk.Label(frame, text="AntiTor.exe:", font=(self.family, 9, "bold")).grid(
            row=row, column=0, sticky="w", pady=(0, 2)
        )
        ttk.Entry(frame, textvariable=antitor_var, width=52).grid(
            row=row, column=1, sticky="we", padx=(8, 4), pady=(0, 2)
        )
        browse = ttk.Button(frame, text="Обзор…")
        browse.grid(row=row, column=2, sticky="we", pady=(0, 2))
        find = ttk.Button(frame, text="Найти")
        find.grid(row=row, column=3, sticky="we", padx=(4, 0), pady=(0, 2))
        row += 1

        ttk.Label(
            frame,
            text="Обычно AntiTor.exe лежит рядом с папкой tor и самим TorSite.",
            style="Hint.TLabel",
        ).grid(row=row, column=1, columnspan=3, sticky="w", padx=(8, 0), pady=(0, 10))
        row += 1

        ttk.Label(frame, text="Drover (version.dll):", font=(self.family, 9, "bold")).grid(
            row=row, column=0, sticky="w", pady=(0, 2)
        )
        ttk.Entry(frame, textvariable=drover_dir_var, width=52).grid(
            row=row, column=1, sticky="we", padx=(8, 4), pady=(0, 2)
        )
        browse_drover = ttk.Button(frame, text="Обзор…")
        browse_drover.grid(row=row, column=2, sticky="we", pady=(0, 2))
        find_drover = ttk.Button(frame, text="Найти")
        find_drover.grid(row=row, column=3, sticky="we", padx=(4, 0), pady=(0, 2))
        row += 1

        ttk.Label(
            frame,
            text="Папка discord-drover с version.dll; обычно E:\\tordisc\\discord-drover.",
            style="Hint.TLabel",
        ).grid(row=row, column=1, columnspan=3, sticky="w", padx=(8, 0), pady=(0, 10))
        row += 1

        ttk.Separator(frame).grid(row=row, column=0, columnspan=4, sticky="we", pady=(0, 10))
        row += 1

        ttk.Label(frame, text="Tor SOCKS:", font=(self.family, 9, "bold")).grid(
            row=row, column=0, sticky="w", pady=3
        )
        ttk.Entry(frame, textvariable=tor_host_var, width=18).grid(
            row=row, column=1, sticky="w", padx=(8, 4), pady=3
        )
        ttk.Label(frame, text="порт").grid(row=row, column=2, sticky="e", pady=3)
        ttk.Spinbox(frame, from_=1, to=65535, textvariable=tor_port_var, width=8).grid(
            row=row, column=3, sticky="w", padx=(4, 0), pady=3
        )
        row += 1

        ttk.Label(frame, text="HTTP-прокси:", font=(self.family, 9, "bold")).grid(
            row=row, column=0, sticky="w", pady=3
        )
        ttk.Label(frame, text=self.settings.proxy_host).grid(
            row=row, column=1, sticky="w", padx=(8, 4), pady=3
        )
        ttk.Label(frame, text="порт").grid(row=row, column=2, sticky="e", pady=3)
        ttk.Spinbox(frame, from_=1024, to=65535, textvariable=proxy_port_var, width=8).grid(
            row=row, column=3, sticky="w", padx=(4, 0), pady=3
        )
        row += 1

        ttk.Label(frame, text="PAC-сервер:", font=(self.family, 9, "bold")).grid(
            row=row, column=0, sticky="w", pady=3
        )
        ttk.Label(frame, text=self.settings.proxy_host).grid(
            row=row, column=1, sticky="w", padx=(8, 4), pady=3
        )
        ttk.Label(frame, text="порт").grid(row=row, column=2, sticky="e", pady=3)
        ttk.Spinbox(frame, from_=1024, to=65535, textvariable=pac_port_var, width=8).grid(
            row=row, column=3, sticky="w", padx=(4, 0), pady=3
        )
        row += 1

        ttk.Label(
            frame,
            text="AntiTor открывает SOCKS5 на 127.0.0.1:9050 (стандарт Tor).",
            style="Hint.TLabel",
        ).grid(row=row, column=0, columnspan=4, sticky="w", pady=(2, 10))
        row += 1

        ttk.Separator(frame).grid(row=row, column=0, columnspan=4, sticky="we", pady=(0, 8))
        row += 1

        ttk.Checkbutton(
            frame,
            text="Запускать AntiTor вместе с защитой, если Tor не отвечает",
            variable=auto_antitor_var,
        ).grid(row=row, column=0, columnspan=4, sticky="w", pady=2)
        row += 1
        ttk.Checkbutton(
            frame,
            text="Автоматически включать PAC в Windows при запуске защиты",
            variable=auto_windows_var,
        ).grid(row=row, column=0, columnspan=4, sticky="w", pady=2)
        row += 1

        buttons = ttk.Frame(frame)
        buttons.grid(row=row, column=0, columnspan=4, sticky="e", pady=(14, 0))

        def browse_file() -> None:
            path = filedialog.askopenfilename(
                parent=dialog,
                title="Выберите AntiTor.exe",
                filetypes=[("AntiTor", "AntiTor.exe"), ("Программы", "*.exe"), ("Все файлы", "*.*")],
            )
            if path:
                antitor_var.set(path)

        def find_file() -> None:
            found = find_antitor(antitor_var.get().strip())
            if found:
                antitor_var.set(found)
                self._notice(f"Найден AntiTor: {found}", "success", 6000)
            else:
                messagebox.showinfo(
                    APP_TITLE,
                    "AntiTor.exe не найден рядом с приложением. Укажите путь вручную.",
                    parent=dialog,
                )

        def browse_drover_dir() -> None:
            path = filedialog.askdirectory(
                parent=dialog,
                title="Выберите папку discord-drover",
            )
            if path:
                drover_dir_var.set(path)

        def find_drover_dir_setting() -> None:
            probe = Settings(
                antitor_path=antitor_var.get().strip(),
                drover_dir=drover_dir_var.get().strip(),
            )
            found = drover.find_drover_dir(probe)
            if found:
                drover_dir_var.set(str(found))
                self._notice(f"Найдена папка Drover: {found}", "success", 6000)
            else:
                messagebox.showinfo(
                    APP_TITLE,
                    "Не найдена папка discord-drover с version.dll и drover-packet.bin.",
                    parent=dialog,
                )

        def save() -> None:
            try:
                tor_port = int(tor_port_var.get())
                proxy_port = int(proxy_port_var.get())
                pac_port = int(pac_port_var.get())
            except ValueError:
                messagebox.showerror(APP_TITLE, "Порты должны быть числами.", parent=dialog)
                return
            if not 1 <= tor_port <= 65535 or not 1024 <= proxy_port <= 65535 or not 1024 <= pac_port <= 65535:
                messagebox.showerror(APP_TITLE, "Проверьте диапазоны портов.", parent=dialog)
                return
            if proxy_port == pac_port:
                messagebox.showerror(
                    APP_TITLE, "Порты HTTP-прокси и PAC-сервера должны различаться.", parent=dialog
                )
                return

            new_settings = Settings(
                sites=list(self.settings.sites),
                proxy_host=self.settings.proxy_host,
                proxy_port=proxy_port,
                pac_port=pac_port,
                tor_host=tor_host_var.get().strip() or "127.0.0.1",
                tor_port=tor_port,
                antitor_path=antitor_var.get().strip(),
                auto_start_antitor=bool(auto_antitor_var.get()),
                apply_system_proxy=bool(auto_windows_var.get()),
                apps=list(self.settings.apps),
                drover_dir=drover_dir_var.get().strip(),
            )
            new_settings.validate()
            ports_changed = (
                new_settings.proxy_port != self.settings.proxy_port
                or new_settings.pac_port != self.settings.pac_port
                or new_settings.tor_host != self.settings.tor_host
                or new_settings.tor_port != self.settings.tor_port
            )
            dialog.destroy()

            was_running = self.service.running
            if was_running and ports_changed:
                self._stop_protection()
            old_apply = self.settings.apply_system_proxy
            self.settings = new_settings
            self.settings.path = self.store.path
            self.rules.set_sites(self.settings.sites)
            self._save_settings()
            self._refresh_sites()
            if hasattr(self, "apps_tree"):
                self._refresh_apps()
            self._update_status()
            self._log("info", "Настройки сохранены.")

            if was_running and ports_changed:
                self._start_protection()
            elif was_running:
                if old_apply and not self.settings.apply_system_proxy and self._applied:
                    self._restore_windows()
                elif not old_apply and self.settings.apply_system_proxy and not self._applied:
                    try:
                        self._apply_windows()
                    except winproxy.WindowsProxyError as exc:
                        self._log("error", f"PAC в Windows не включён: {exc}")

        browse.configure(command=browse_file)
        find.configure(command=find_file)
        browse_drover.configure(command=browse_drover_dir)
        find_drover.configure(command=find_drover_dir_setting)
        ttk.Button(buttons, text="Сохранить", command=save).pack(side="right")
        ttk.Button(buttons, text="Отмена", command=dialog.destroy).pack(side="right", padx=(0, 6))
        dialog.bind("<Return>", lambda _event: save())

        dialog.update_idletasks()
        x = self.root.winfo_rootx() + max(0, (self.root.winfo_width() - dialog.winfo_width()) // 2)
        y = self.root.winfo_rooty() + max(0, (self.root.winfo_height() - dialog.winfo_height()) // 3)
        dialog.geometry(f"+{x}+{y}")
        dialog.wait_window()

    # --------------------------------------------------------------- misc
    def _save_settings(self) -> None:
        try:
            self.store.save(self.settings)
        except OSError as exc:
            self._log("error", f"Не удалось сохранить настройки: {exc}")
            messagebox.showerror(APP_TITLE, f"Не удалось сохранить настройки:\n{exc}", parent=self.root)

    def _check_stale_pac(self) -> None:
        if not self._windows_available:
            self._set_status(self.status_windows, "— Windows: недоступно", MUTED)
            return
        try:
            if not self.store.applied_path.exists():
                self._applied = False
                return
            if winproxy.is_applied(self.store.backup_path, self.store.applied_path):
                try:
                    winproxy.restore(
                        self.store.backup_path,
                        self.store.applied_path,
                        expected_pac_url=pac_url(self.settings.proxy_host, self.settings.pac_port),
                    )
                    self._applied = False
                    self._log("info", "Восстановлены настройки Windows, оставшиеся от прошлого запуска.")
                except winproxy.WindowsProxyError as exc:
                    self._applied = winproxy.is_applied(
                        self.store.backup_path, self.store.applied_path
                    )
                    self._log("notice", f"Windows PAC от прошлого запуска: {exc}")
                    self._notice("Проверьте прокси Windows — остался старый PAC.", "error", 12000)
            else:
                winproxy.cleanup_files(self.store.backup_path, self.store.applied_path)
                self._applied = False
        except Exception as exc:
            self._log("notice", f"Проверка прокси Windows: {exc}")

    def _on_close(self) -> None:
        if self._closing:
            return
        self._closing = True
        self.start_btn.configure(state="disabled")
        try:
            if self._applied:
                self._restore_windows(quiet=True)
            if self.service.running:
                self.service.stop()
        except Exception as exc:
            self._log("error", f"Ошибка при завершении: {exc}")
        finally:
            try:
                self.root.destroy()
            except tk.TclError:
                pass


def _resource_path(name: str) -> Path:
    if getattr(sys, "frozen", False):
        base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    else:
        base = Path(__file__).resolve().parent.parent
    return base / name


def main() -> int:
    enable_dpi_awareness()
    if not acquire_single_instance():
        return 0
    smoke_test = "--smoke-test" in sys.argv
    store = SettingsStore()
    settings = store.load()
    root = tk.Tk()
    icon = _resource_path("TorSite.ico")
    if icon.is_file():
        try:
            root.iconbitmap(default=str(icon))
        except tk.TclError:
            pass
    if smoke_test:
        root.withdraw()
    TorSiteApp(root, store, settings, smoke_test=smoke_test)
    if smoke_test:
        root.after(1500, root.destroy)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
