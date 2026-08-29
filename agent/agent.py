"""
fingerAttend — universal fingerprint attendance agent for Rajiv Syndicate.

Runs on a Windows PC with a fingerprint scanner attached. Built to work with
ANY scanner vendor, not just one — see the "Fingerprint scanner driver
interface" section below for how that abstraction works and how to add a new
vendor. An operator enrolls each employee's fingerprint once; after that,
employees walk up and scan to check in/out — the app matches the scan
against the cached template list and records the punch in EMS via the same
AttendanceSession mechanism the manual "Mark Attendance" page uses (see
EMS_F_1's app/routes/fingerprint_api.py:punch).

Registration/approval flow mirrors winMon exactly (see winMon/agent/agent.py):
  1. First run: operator picks an office + a name, the agent registers with a
     self-generated agent_id.
  2. The admin approves the device in EMS ("Fingerprint Attendance" page).
  3. Once approved, the agent polls until it receives a Bearer token, then
     everything (enroll, template sync, punch) authenticates with that token.

⚠️ HARDWARE STATUS: we currently own one Mantra MFS110 scanner, but its real
SDK isn't wired up yet — we don't have SDK access (Mantra's developer portal
requires a Sales/Partner Code we don't have as a retail/Amazon buyer; a
support ticket is open with Mantra to resolve this). See MantraDevice below
for exactly what needs to change once the SDK is available. Until any real
driver initializes successfully, the app auto-falls-back to SimulatedDevice
(TEST MODE): instead of a real scan, the operator picks a name from a
dropdown and clicks "Simulate Scan" — this exercises the entire rest of the
app (registration, enrollment, template caching, matching, EMS punch
recording, GUI) so it's ready to go the moment real hardware capture is
dropped in, for this or any other vendor's scanner.

Dependencies (see requirements.txt): requests. tkinter ships with Python on
Windows. Package to a single .exe with PyInstaller (see build.bat).
"""
import os
import sys
import json
import time
import uuid
import base64
import socket
import getpass
import hashlib
import threading
import tkinter as tk
from tkinter import ttk, messagebox

import requests

APP_VERSION = '0.1'
DEFAULT_SERVER = 'https://ems.rajivsyndicate.com'

# Config lives in %APPDATA%\fingerAttend so it's writable even when the .exe
# is in Program Files. Holds server url, agent_id (persistent), token.
_CFG_DIR = os.path.join(os.environ.get('APPDATA', os.path.expanduser('~')), 'fingerAttend')
CONFIG_PATH = os.path.join(_CFG_DIR, 'config.json')


def load_cfg():
    try:
        with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {}


def save_cfg(cfg):
    """Write config atomically so a crash mid-write can't corrupt/erase it."""
    os.makedirs(_CFG_DIR, exist_ok=True)
    tmp = CONFIG_PATH + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(cfg, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, CONFIG_PATH)


def agent_id(cfg):
    """Persistent unique id for this PC — generated once, saved, reused forever."""
    if not cfg.get('agent_id'):
        cfg['agent_id'] = str(uuid.uuid4())
        save_cfg(cfg)
    return cfg['agent_id']


# ── Fingerprint scanner driver interface ───────────────────────────────────
# This app is designed to work with ANY fingerprint scanner, not just the
# Mantra MFS110 — the rest of the app (EMS sync, enrollment UI, attendance
# loop) only ever talks to `self.device` through this interface, never to a
# specific vendor's SDK directly. Adding support for a new scanner is:
#   1. Write one class below implementing BaseFingerprintDevice's 4 methods.
#   2. Add one line to DEVICE_DRIVERS.
#   3. Nothing else in the app changes.
#
# IMPORTANT LIMITATION (a biometrics fact, not a software one): a template
# captured by one vendor's SDK generally can NOT be matched by a different
# vendor's SDK — the minutiae extraction/matching algorithms differ, even
# when both nominally claim ISO 19794-2 support. This abstraction makes the
# SOFTWARE vendor-agnostic; it doesn't make templates cross-vendor
# compatible. Each enrolled template records which vendor captured it
# (FingerprintTemplate.vendor on the server), and the agent only attempts to
# match a live scan against templates from its OWN active vendor — see
# `App._matching_pool()`. An employee enrolled on a Mantra scanner won't be
# recognized by, say, a SecuGen scanner elsewhere; they'd need to also enroll
# on that vendor (the server already supports one employee having several
# templates, so this isn't blocked — just worth knowing before assuming
# "enroll once, works everywhere").
from abc import ABC, abstractmethod


class BaseFingerprintDevice(ABC):
    """Every scanner driver implements this. See module note above."""
    vendor_name = 'base'          # override per driver — stored against each enrolled template
    display_name = 'Base device'  # override per driver — shown in the GUI

    @abstractmethod
    def init(self):
        """Try to initialize this specific vendor's hardware/SDK. Return True
        only if it genuinely succeeded (SDK loaded AND a scanner responded) —
        detect_device() below relies on an honest False to fall through to
        the next driver / simulated mode, so don't return True optimistically."""
        raise NotImplementedError

    @abstractmethod
    def uninit(self):
        raise NotImplementedError

    @abstractmethod
    def capture(self, timeout_ms=10000, simulate_employee_id=None):
        """Blocking capture from the physical scanner. Returns
        (template_b64, quality) or (None, None) on timeout/cancel.
        `simulate_employee_id` is meaningless for real hardware drivers (a
        real scanner has no idea in advance who's about to place a finger on
        it) — it exists only so SimulatedDevice can stand in for a real scan
        during testing; real drivers should ignore it."""
        raise NotImplementedError

    @abstractmethod
    def match(self, template_a_b64, template_b_b64):
        """True if the two templates belong to the same finger. Only ever
        called with two templates from THIS driver's own vendor (the caller
        pre-filters by vendor — see App._matching_pool())."""
        raise NotImplementedError


class MantraDevice(BaseFingerprintDevice):
    """
    Driver for the Mantra MFS110 (and MFS100, which Mantra says shares the
    same SDK).

    ⚠️ NOT YET IMPLEMENTED — real SDK integration is blocked on SDK access
    (Mantra's own developer portal, servico.mantratecapp.com, requires a
    Sales/Partner Code we don't have as a retail/Amazon buyer). init()
    honestly returns False until this is filled in, so detect_device()
    automatically falls back to SimulatedDevice — the app stays fully usable
    in the meantime, it just won't find a real Mantra unit.

    IMPORTANT DISTINCTION (found 2026-08-29): Mantra ships TWO different
    things under the MFS100/MFS110 name, on different download paths:
      1. "RD Service" — the Aadhaar-compliant wrapper. Freely downloadable,
         NO partner code (e.g. rdservice.in/downloads/mantra-drivers,
         Mantra's own driver installer). Talks over local HTTPS and returns
         an ENCRYPTED UIDAI PID block — deliberately NOT a raw template, so
         this alone can NEVER be used for our own storage/matching. This is
         the same RD Service already ruled out earlier in this project.
      2. The raw capture/match SDK (Init/AutoCapture/GetISOTemplate/
         MatchISO — what we actually need) — normally distributed only
         through the gated Servico portal.
      TODO next time someone has hands-on Windows access to the scanner PC:
      install the FREE driver/RD-Service package (link above — legitimate,
      no partner code, and needed for Windows to recognize the device
      either way), then check what got installed under
      `C:\\Program Files\\Mantra\\...` / `C:\\Windows\\System32\\` for a raw SDK
      DLL (something like MFS100.dll / Mantra.MFS100.dll — name unconfirmed).
      RD Service has to call those same low-level capture methods
      internally before it encrypts the result into a PID block, so the
      underlying DLL *may* be present and callable directly even without
      going through Servico — genuinely unconfirmed, but worth 10 minutes
      to check before waiting further on Mantra support.

    Confirmed call shape (found via Mantra's own published SDK method docs,
    2026-08-29 — more trustworthy than the old third-party-sample-code
    guess, but still not verified against the actual DLL in hand):
        self._dev = MFS100(); self._dev.Init()
        fp = FingerData()
        ret = self._dev.AutoCapture(fp, timeout_ms, False)  # blocking capture
        template_bytes = fp.GetISOTemplate()                  # method call, not a property
        quality = fp.Quality  (or fp.Nfiq)
        self._dev.UnInit()
      - Matching: self._dev.MatchISO(template_a_bytes, template_b_bytes) ->
        int score, RANGE 0 to 100000 (not the old guessed ~1400 scale).
        Documented recommended match threshold: score >= 14000. Still
        confirm against the real SDK once in hand — this is from Mantra's
        published method reference, not from running the actual DLL.
      - It's a .NET assembly (Windows DotNet RD SDK), not a plain C DLL —
        plan to load it via `pythonnet` (`pip install pythonnet`, then
        `import clr; clr.AddReference(r'C:\\path\\to\\Mantra...dll')`), not
        raw `ctypes`. Confirm once the DLL is in hand — open it in
        ILSpy/dotPeek: if it's IL, pythonnet is right; if it's a plain PE
        with C exports, ctypes works instead.
      - Templates should be base64-encoded here before returning from
        capture() — that's already how the EMS API expects them
        (FingerprintTemplate.template_data is a base64 string), matching
        SimulatedDevice's convention, so no other code needs to change.
    """
    vendor_name = 'mantra_mfs100'
    display_name = 'Mantra MFS110/MFS100'

    def __init__(self):
        self._dev = None

    def init(self):
        # TODO(real SDK): try to load the SDK assembly + MFS100().Init();
        # return True only if that actually succeeded. Returning False (not
        # raising) is the correct "not available" signal for detect_device().
        return False

    def uninit(self):
        if self._dev:
            pass  # TODO(real SDK): self._dev.UnInit()

    def capture(self, timeout_ms=10000, simulate_employee_id=None):
        raise NotImplementedError(
            'Mantra SDK not wired up yet — see MantraDevice\'s docstring. '
            'init() should have returned False and detect_device() should '
            'have fallen back to SimulatedDevice before capture() is ever called.')

    def match(self, template_a_b64, template_b_b64):
        raise NotImplementedError('Mantra SDK not wired up yet — see MantraDevice\'s docstring.')


class SimulatedDevice(BaseFingerprintDevice):
    """Vendor-agnostic stand-in used whenever no real scanner driver
    initializes successfully (no SDK installed, nothing plugged in, or —
    right now — every real driver is still unimplemented). Lets the whole
    app (registration, enrollment, attendance, EMS sync) be built, run, and
    demoed end-to-end without any physical hardware: capture() is driven by
    a GUI picker instead of a real scan (see `simulate_employee_id`), and
    produces a deterministic fake template per employee so the same person
    'matches' consistently across enroll → attendance."""
    vendor_name = 'simulated'
    display_name = 'Simulated (test mode — no scanner connected)'

    def init(self):
        return True   # always available — the guaranteed fallback

    def uninit(self):
        pass

    def capture(self, timeout_ms=10000, simulate_employee_id=None):
        if not simulate_employee_id:
            return None, None
        raw = f'TESTMODE-FAKE-TEMPLATE::{simulate_employee_id}'.encode('utf-8')
        return base64.b64encode(hashlib.sha256(raw).digest() + raw).decode('ascii'), 100

    def match(self, template_a_b64, template_b_b64):
        return template_a_b64 == template_b_b64


# Registry of real drivers to try, in order, before falling back to
# SimulatedDevice. Adding vendor #2, #3, … is exactly one line here.
DEVICE_DRIVERS = {
    'mantra_mfs100': MantraDevice,
}


def detect_device(preferred_vendor=None):
    """Auto-detect whichever scanner is actually available. Tries
    `preferred_vendor` first if given (from config), then every other
    registered real driver, then falls back to SimulatedDevice — this is
    what makes the app 'universal': it works with whatever's plugged in, and
    still works (in test mode) with nothing plugged in at all."""
    order = list(DEVICE_DRIVERS)
    if preferred_vendor in DEVICE_DRIVERS:
        order.remove(preferred_vendor)
        order.insert(0, preferred_vendor)
    for vendor in order:
        dev = DEVICE_DRIVERS[vendor]()
        try:
            if dev.init():
                return dev
        except Exception:
            pass
    sim = SimulatedDevice()
    sim.init()
    return sim


# ── EMS API client ──────────────────────────────────────────────────────────
class EMSClient:
    def __init__(self, server, token=None):
        self.server = server.rstrip('/')
        self.token = token

    def _headers(self):
        h = {}
        if self.token:
            h['Authorization'] = f'Bearer {self.token}'
        return h

    def register(self, aid, office, name):
        r = requests.post(self.server + '/api/fingerprint/register', json={
            'agent_id': aid, 'office': office, 'name': name,
            'hostname': socket.gethostname(), 'app_version': APP_VERSION,
        }, timeout=15)
        r.raise_for_status()
        return r.json()

    def session_state(self, aid):
        r = requests.get(self.server + '/api/fingerprint/session',
                         params={'agent_id': aid}, timeout=15)
        r.raise_for_status()
        return r.json()

    def get_employees(self):
        r = requests.get(self.server + '/api/fingerprint/employees',
                         headers=self._headers(), timeout=15)
        r.raise_for_status()
        return r.json().get('employees', [])

    def get_templates(self):
        r = requests.get(self.server + '/api/fingerprint/templates',
                         headers=self._headers(), timeout=15)
        r.raise_for_status()
        return r.json().get('templates', [])

    def enroll(self, employee_id, template_b64, vendor, finger_label='', quality=None):
        """Submits a "Connect Fingerprint" request. Not immediately usable —
        the server creates it with status='pending'; a boss/manager must
        approve it in EMS → Fingerprint before /templates will ever hand it
        back to any device for matching."""
        r = requests.post(self.server + '/api/fingerprint/enroll', json={
            'employee_id': employee_id, 'template': template_b64, 'vendor': vendor,
            'finger_label': finger_label, 'quality': quality,
        }, headers=self._headers(), timeout=15)
        return r.status_code, (r.json() if r.content else {})

    def my_requests(self):
        """Requests submitted from this PC + their approve/reject status."""
        r = requests.get(self.server + '/api/fingerprint/my-requests',
                         headers=self._headers(), timeout=15)
        r.raise_for_status()
        return r.json().get('requests', [])

    def preview(self, employee_id):
        """Read-only — what would happen if this employee punched right now.
        Used to populate the confirm screen before actually calling punch()."""
        r = requests.get(self.server + f'/api/fingerprint/preview/{employee_id}',
                         headers=self._headers(), timeout=15)
        return r.status_code, (r.json() if r.content else {})

    def punch(self, employee_id):
        r = requests.post(self.server + '/api/fingerprint/punch',
                          json={'employee_id': employee_id},
                          headers=self._headers(), timeout=15)
        return r.status_code, (r.json() if r.content else {})

    def report_error(self, message):
        try:
            requests.post(self.server + '/api/fingerprint/error',
                          json={'error': message[:400]},
                          headers=self._headers(), timeout=10)
        except Exception:
            pass


# ── GUI ──────────────────────────────────────────────────────────────────
class App:
    POLL_INTERVAL_MS = 8000
    CACHE_REFRESH_MS = 5 * 60 * 1000  # re-fetch template list every 5 min

    def __init__(self, root):
        self.root = root
        self.root.title('fingerAttend — Rajiv Syndicate')
        self.root.geometry('520x420')
        self.cfg = load_cfg()
        self.cfg.setdefault('server', DEFAULT_SERVER)
        self.aid = agent_id(self.cfg)
        self.client = EMSClient(self.cfg['server'], self.cfg.get('token'))
        # Auto-detects whichever scanner is actually plugged in (see
        # detect_device's docstring); falls back to SimulatedDevice if none
        # is available, so the app is never dead-in-the-water.
        self.device = detect_device(self.cfg.get('device_vendor'))

        self.templates = []   # cached [{employee_id, name?, template, finger_label}]
        self.employees = []   # cached [{employee_id, name}]
        self._name_by_id = {}

        self.container = tk.Frame(root)
        self.container.pack(fill='both', expand=True)
        self._route()

    def _clear(self):
        for w in self.container.winfo_children():
            w.destroy()

    def _route(self):
        self._clear()
        if not self.cfg.get('office') or not self.cfg.get('name'):
            self._show_setup()
        elif self.cfg.get('token') and self.cfg.get('status') == 'active':
            self._show_main()
        else:
            self._show_pending()

    # -- first-run setup --------------------------------------------------
    def _show_setup(self):
        f = self.container
        tk.Label(f, text='Set up this scanner', font=('Segoe UI', 16, 'bold')).pack(pady=(30, 4))
        tk.Label(f, text=f'Device ID: {self.aid}', fg='#888').pack(pady=(0, 20))

        tk.Label(f, text='Office / location').pack(anchor='w', padx=40)
        office_var = tk.StringVar(value=self.cfg.get('office', ''))
        tk.Entry(f, textvariable=office_var, width=40).pack(padx=40, pady=(0, 12))

        tk.Label(f, text='Name for this PC (e.g. "Reception scanner")').pack(anchor='w', padx=40)
        name_var = tk.StringVar(value=self.cfg.get('name', ''))
        tk.Entry(f, textvariable=name_var, width=40).pack(padx=40, pady=(0, 20))

        status_lbl = tk.Label(f, text='', fg='#c0392b')

        def do_register():
            office, name = office_var.get().strip(), name_var.get().strip()
            if not office or not name:
                status_lbl.config(text='Both fields are required.')
                status_lbl.pack()
                return
            try:
                resp = self.client.register(self.aid, office, name)
            except Exception as e:
                status_lbl.config(text=f'Could not reach server: {e}')
                status_lbl.pack()
                return
            self.cfg['office'] = office
            self.cfg['name'] = name
            self.cfg['status'] = resp.get('status', 'pending')
            save_cfg(self.cfg)
            self._route()

        tk.Button(f, text='Register this scanner', command=do_register,
                 bg='#2563eb', fg='white', padx=16, pady=8).pack()
        status_lbl.pack()

    # -- waiting for admin approval ----------------------------------------
    def _show_pending(self):
        f = self.container
        tk.Label(f, text='Waiting for approval…', font=('Segoe UI', 16, 'bold')).pack(pady=(60, 10))
        tk.Label(f, text=f'An admin needs to approve this scanner\n'
                         f'("{self.cfg.get("name")}" at {self.cfg.get("office")}) in EMS\n'
                         f'before it can be used.', justify='center').pack(pady=10)
        tk.Label(f, text=f'Device ID: {self.aid}', fg='#888').pack(pady=20)
        self._poll_approval()

    def _poll_approval(self):
        def check():
            try:
                resp = self.client.session_state(self.aid)
            except Exception:
                resp = {}
            if resp.get('status') == 'active' and resp.get('token'):
                self.cfg['token'] = resp['token']
                self.cfg['status'] = 'active'
                save_cfg(self.cfg)
                self.client.token = resp['token']
                self.root.after(0, self._route)
                return
            self.root.after(self.POLL_INTERVAL_MS, self._poll_approval)
        threading.Thread(target=check, daemon=True).start()

    # -- main app: attendance + enroll tabs ---------------------------------
    def _show_main(self):
        f = self.container
        if self.device.vendor_name == 'simulated':
            banner_text = ('⚠ TEST MODE — no real scanner detected. Scans below are simulated. '
                           'See fingerAttend/README.md for how to add a real scanner driver.')
            banner_bg, banner_fg = '#fef3c7', '#92400e'
        else:
            banner_text = f'✓ Using: {self.device.display_name}'
            banner_bg, banner_fg = '#dcfce7', '#166534'
        banner = tk.Label(f, text=banner_text, bg=banner_bg, fg=banner_fg,
                          wraplength=500, justify='center', pady=6)
        banner.pack(fill='x')

        nb = ttk.Notebook(f)
        nb.pack(fill='both', expand=True, padx=10, pady=10)
        att_tab = tk.Frame(nb)
        connect_tab = tk.Frame(nb)
        nb.add(att_tab, text='Attendance')
        nb.add(connect_tab, text='Connect Fingerprint')

        self._build_attendance_tab(att_tab)
        self._build_connect_tab(connect_tab)

        self._refresh_templates()
        self._refresh_employees()
        self._refresh_my_requests()
        self.root.after(self.CACHE_REFRESH_MS, self._auto_refresh_loop)

    def _auto_refresh_loop(self):
        self._refresh_templates()
        self._refresh_my_requests()
        self.root.after(self.CACHE_REFRESH_MS, self._auto_refresh_loop)

    def _refresh_templates(self):
        def go():
            try:
                self.templates = self.client.get_templates()
            except Exception as e:
                self.client.report_error(f'template sync failed: {e}')
                return
            self.root.after(0, self._on_templates_loaded)
        threading.Thread(target=go, daemon=True).start()

    def _matching_pool(self):
        """Templates this device's active driver could plausibly recognize —
        see the vendor-compatibility note on BaseFingerprintDevice. A
        template enrolled on a different vendor's scanner is filtered out
        rather than passed to match(), since comparing across vendors isn't
        meaningful (and some real SDKs might error rather than just return
        false on foreign template bytes)."""
        return [t for t in self.templates if t.get('vendor') == self.device.vendor_name]

    def _on_templates_loaded(self):
        # self.att_combo only exists while the attendance tab is showing its
        # IDLE state (_att_show_idle rebuilds it fresh every time it's shown,
        # from the *current* self.templates) — it's destroyed during the
        # CONFIRM/DONE states, and periodic auto-refresh can land at any
        # point in that cycle, so this has to tolerate the widget not
        # existing right now rather than erroring out mid-attendance-flow.
        try:
            pool = self._matching_pool()
            ids = sorted({t['employee_id'] for t in pool})
            labels = [f'{self._name_by_id.get(i, i)} ({i})' for i in ids]
            self.att_combo['values'] = labels
            self.att_id_by_label = dict(zip(labels, ids))
        except (tk.TclError, AttributeError):
            pass

    def _refresh_employees(self):
        def go():
            try:
                self.employees = self.client.get_employees()
            except Exception as e:
                self.client.report_error(f'employee sync failed: {e}')
                return
            self._name_by_id = {e['employee_id']: e['name'] for e in self.employees}
            self.root.after(0, self._on_employees_loaded)
        threading.Thread(target=go, daemon=True).start()

    def _on_employees_loaded(self):
        self._connect_labels = [f'{e["name"]} ({e["employee_id"]})' for e in self.employees]
        self.connect_id_by_label = {
            f'{e["name"]} ({e["employee_id"]})': e['employee_id'] for e in self.employees
        }
        try:
            self.connect_combo['values'] = self._connect_labels
        except (tk.TclError, AttributeError):
            pass
        self._on_templates_loaded()   # refresh attendance combo's name lookups too

    def _refresh_my_requests(self):
        def go():
            try:
                reqs = self.client.my_requests()
            except Exception:
                return
            self.root.after(0, lambda: self._on_my_requests_loaded(reqs))
        threading.Thread(target=go, daemon=True).start()

    def _on_my_requests_loaded(self, reqs):
        try:
            for w in self.connect_requests_frame.winfo_children():
                w.destroy()
            if not reqs:
                tk.Label(self.connect_requests_frame, text='No requests submitted from this PC yet.',
                         fg='#888').pack(anchor='w')
                return
            status_style = {
                'pending': ('Waiting for admin approval', '#92400e'),
                'approved': ('Approved — enabled for attendance', '#166534'),
                'rejected': ('Rejected', '#c0392b'),
            }
            for req in reqs[:8]:
                text, color = status_style.get(req['status'], (req['status'], '#555'))
                label = f'{req["name"]} ({req["employee_id"]})'
                if req.get('finger_label'):
                    label += f' — {req["finger_label"]}'
                row = tk.Frame(self.connect_requests_frame)
                row.pack(fill='x', anchor='w', pady=1)
                tk.Label(row, text=label, anchor='w').pack(side='left')
                tk.Label(row, text=text, fg=color, font=('Segoe UI', 9, 'bold')).pack(side='right')
        except (tk.TclError, AttributeError):
            pass

    def _build_attendance_tab(self, tab):
        """Three-state flow: IDLE (waiting for a touch) → CONFIRM (scan
        identified someone — show code/name/action/time, wait for the
        operator to confirm or cancel) → DONE (brief result, auto-resets to
        IDLE). Nothing is written to EMS until the operator taps Confirm —
        the scan only *previews* what would happen (see EMSClient.preview)."""
        self.att_simulated = self.device.vendor_name == 'simulated'
        self.att_state_frame = tk.Frame(tab)
        self.att_state_frame.pack(fill='both', expand=True)
        self._att_show_idle()

    def _att_clear(self):
        for w in self.att_state_frame.winfo_children():
            w.destroy()

    def _att_show_idle(self, message=None, message_fg='#c0392b'):
        self._att_clear()
        f = self.att_state_frame
        tk.Label(f, text='Place your finger on the scanner', font=('Segoe UI', 13, 'bold')).pack(pady=(16, 4))
        tk.Label(f, text='(TEST MODE: pick who is "touching" it instead)' if self.att_simulated
                 else f'Using {self.device.display_name}', fg='#888').pack()

        self.att_combo = ttk.Combobox(f, width=40, state='readonly')
        if self.att_simulated:
            self.att_combo.pack(pady=12)
        self.att_id_by_label = dict(zip(
            [f'{self._name_by_id.get(i, i)} ({i})' for i in sorted({t['employee_id'] for t in self._matching_pool()})],
            sorted({t['employee_id'] for t in self._matching_pool()})
        ))
        self.att_combo['values'] = list(self.att_id_by_label)

        if message:
            tk.Label(f, text=message, font=('Segoe UI', 11), fg=message_fg, wraplength=440).pack(pady=10)

        def do_scan():
            hint_label = self.att_combo.get() if self.att_simulated else None
            hint_id = self.att_id_by_label.get(hint_label) if self.att_simulated else None
            if self.att_simulated and not hint_id:
                self._att_show_idle('Pick someone from the list first.')
                return
            scan_template, _quality = self.device.capture(simulate_employee_id=hint_id)
            if not scan_template:
                self._att_show_idle('No scan received (timed out or cancelled).')
                return
            # 1:N search — find WHICH enrolled template (if any) this scan matches,
            # same code path for simulated and real hardware alike (in simulated
            # mode the dropdown pick just determines what fake_capture produces;
            # the identity is still resolved here, by matching, not assumed).
            match = next((t for t in self._matching_pool()
                         if self.device.match(scan_template, t['template'])), None)
            if not match:
                self._att_show_idle('Fingerprint not recognized — not enrolled on this scanner?')
                return
            employee_id = match['employee_id']
            status, resp = self.client.preview(employee_id)
            if status != 200 or not resp.get('ok'):
                self._att_show_idle(resp.get('error', 'Could not reach server.'))
                return
            self._att_show_confirm(resp)

        tk.Button(f, text='Simulate Touch' if self.att_simulated else 'Scan Fingerprint', command=do_scan,
                 bg='#2563eb', fg='white', padx=16, pady=8).pack(pady=6)
        tk.Button(f, text='↻ Refresh enrolled list', command=self._refresh_templates,
                 fg='#555').pack()

    def _att_show_confirm(self, preview):
        """preview = {'employee_id','name','action','time'} from EMSClient.preview()."""
        self._att_clear()
        f = self.att_state_frame
        action_word = 'Check In' if preview['action'] == 'check_in' else 'Check Out'
        tk.Label(f, text='Fingerprint recognized', font=('Segoe UI', 13, 'bold'), fg='#166534').pack(pady=(20, 10))

        card = tk.Frame(f, bg='#f3f4f6', padx=24, pady=18)
        card.pack(padx=40, fill='x')
        tk.Label(card, text=preview['name'], font=('Segoe UI', 16, 'bold'), bg='#f3f4f6').pack(anchor='w')
        tk.Label(card, text=f'Employee code: {preview["employee_id"]}', bg='#f3f4f6', fg='#555').pack(anchor='w', pady=(2, 8))
        tk.Label(card, text=f'{action_word} at {preview["time"]}', font=('Segoe UI', 13, 'bold'),
                bg='#f3f4f6', fg='#1d4ed8').pack(anchor='w')

        btns = tk.Frame(f)
        btns.pack(pady=20)

        def do_confirm():
            status, resp = self.client.punch(preview['employee_id'])
            if status == 200 and resp.get('ok'):
                action = 'Checked in' if resp['action'] == 'check_in' else 'Checked out'
                self._att_show_done(f'✓ {action}: {preview["name"]} at {resp["time"]}', '#15803d')
            else:
                self._att_show_done(f'✗ {resp.get("error", "punch failed")}', '#c0392b')

        def do_cancel():
            self._att_show_idle()

        tk.Button(btns, text='Confirm Attendance', command=do_confirm,
                 bg='#15803d', fg='white', padx=20, pady=10, font=('Segoe UI', 11, 'bold')).pack(side='left', padx=6)
        tk.Button(btns, text='Cancel', command=do_cancel, padx=16, pady=10).pack(side='left', padx=6)

    def _att_show_done(self, message, color):
        self._att_clear()
        f = self.att_state_frame
        tk.Label(f, text=message, font=('Segoe UI', 13, 'bold'), fg=color, wraplength=440,
                justify='center').pack(pady=60)
        # Kiosk-style auto-reset — next person can walk up without anyone touching the mouse.
        self.root.after(2500, self._att_show_idle)

    def _build_connect_tab(self, tab):
        """Self-service enrollment: an employee searches for THEIR OWN code,
        captures a fingerprint, and taps Register — this submits a request,
        it does NOT go live immediately. A boss/manager must approve it in
        EMS → Fingerprint before it's usable at the Attendance tab (the
        server's /templates only ever hands out status='approved' rows)."""
        simulated = self.device.vendor_name == 'simulated'
        self._connect_labels = []
        self.connect_id_by_label = {}

        tk.Label(tab, text='Connect your fingerprint', font=('Segoe UI', 13, 'bold')).pack(pady=(16, 4))
        tk.Label(tab, text='(TEST MODE: capture is simulated)' if simulated
                 else f'Using {self.device.display_name}', fg='#888').pack()
        tk.Label(tab, text="Search for your employee code, capture, then tap Register.\n"
                          "An admin has to approve it before it works for check-in/out.",
                 fg='#555', justify='center').pack(pady=(4, 0))

        tk.Label(tab, text='Search your name or employee code').pack(anchor='w', padx=40, pady=(14, 0))
        self.connect_combo = ttk.Combobox(tab, width=40)  # typeable, not readonly — this is a search box
        self.connect_combo.pack(padx=40)

        def on_key(_evt=None):
            typed = self.connect_combo.get().strip().lower()
            if not typed:
                filtered = self._connect_labels
            else:
                filtered = [lbl for lbl in self._connect_labels if typed in lbl.lower()]
            self.connect_combo['values'] = filtered

        self.connect_combo.bind('<KeyRelease>', on_key)

        tk.Label(tab, text='Finger (optional, e.g. "right thumb")').pack(anchor='w', padx=40, pady=(10, 0))
        finger_var = tk.StringVar()
        tk.Entry(tab, textvariable=finger_var, width=40).pack(padx=40)

        self.connect_result = tk.Label(tab, text='', font=('Segoe UI', 11), wraplength=440, justify='center')
        self.connect_result.pack(pady=14)

        def do_register():
            label = self.connect_combo.get().strip()
            employee_id = self.connect_id_by_label.get(label)
            if not employee_id:
                self.connect_result.config(
                    text='Pick your name/code from the search results first.', fg='#c0392b')
                return
            template_b64, quality = self.device.capture(simulate_employee_id=employee_id)
            if not template_b64:
                self.connect_result.config(text='No capture received (timed out or cancelled).', fg='#c0392b')
                return
            status, resp = self.client.enroll(employee_id, template_b64, self.device.vendor_name,
                                              finger_var.get().strip(), quality)
            if status == 200 and resp.get('ok'):
                self.connect_result.config(
                    text=f'✓ Request submitted for {label} — waiting for admin approval.', fg='#92400e')
                self.connect_combo.set('')
                finger_var.set('')
                self._refresh_my_requests()
            else:
                self.connect_result.config(text=f'✗ {resp.get("error", "request failed")}', fg='#c0392b')

        tk.Button(tab, text='Simulate Capture & Register' if simulated else 'Capture & Register',
                 command=do_register, bg='#2563eb', fg='white', padx=16, pady=8).pack(pady=6)

        tk.Label(tab, text='Your requests from this PC', font=('Segoe UI', 10, 'bold')).pack(
            anchor='w', padx=40, pady=(14, 2))
        self.connect_requests_frame = tk.Frame(tab)
        self.connect_requests_frame.pack(fill='x', padx=40)


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == '__main__':
    main()
