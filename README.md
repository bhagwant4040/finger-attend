# fingerAttend — Universal Fingerprint Attendance

A Windows app that lets employees check in/out with a fingerprint scanner
instead of (or alongside) manual attendance marking. Built to work with
**any scanner vendor**, not tied to one brand — see "Universal scanner
support" below. Same approve-first device model as winMon/locEMS.

## ⚠️ Current status: TEST MODE (no real hardware wired up yet)

We own one Mantra MFS110, but its SDK isn't wired up yet — the device was
bought via Amazon (retail), and Mantra's developer portal requires a
"Sales/Partner Code" that a retail buyer doesn't have. A support ticket is
open with Mantra (`servico@mantratec.com`) to resolve this.

**Everything else is built and fully working** — registration, admin
approval, employee enrollment, template caching, 1:N matching, attendance
punching (via the same `AttendanceSession` mechanism the manual "Mark
Attendance" page uses) — verified end-to-end (twice, independently) against
a real running EMS backend. The only unfinished piece is `MantraDevice`'s
actual hardware calls in `agent/agent.py`; until any real driver
initializes successfully, the app automatically runs in TEST MODE
(`SimulatedDevice`): instead of a real scan, the operator picks a name from
a dropdown ("Simulate Scan" / "Simulate Capture & Enroll").

## Universal scanner support

The app never talks to a specific vendor's SDK directly — everything goes
through a `BaseFingerprintDevice` interface (`agent/agent.py`):

```python
class BaseFingerprintDevice(ABC):
    def init(self): ...      # try to bring up this vendor's hardware/SDK
    def uninit(self): ...
    def capture(self, timeout_ms=10000, simulate_employee_id=None): ...  # -> (template_b64, quality)
    def match(self, template_a_b64, template_b_b64): ...                 # -> bool
```

**To add support for a new scanner brand**: write one class implementing
those 4 methods, add one line to `DEVICE_DRIVERS`, done — nothing else in
the app changes. At startup, `detect_device()` tries every registered
driver in order and uses whichever one actually initializes (a real scanner
plugged in with its SDK installed); if none do, it falls back to
`SimulatedDevice` automatically, so the app is never dead-in-the-water.

**Important limitation — this is biometrics, not software**: a fingerprint
template captured by one vendor's SDK generally can NOT be matched by a
different vendor's SDK, even when both claim "ISO 19794-2" — the minutiae
extraction/matching algorithms differ. This abstraction makes the *software*
vendor-agnostic; it doesn't make *templates* cross-vendor compatible. Every
enrolled template records which vendor captured it
(`FingerprintTemplate.vendor` in EMS), and the agent only attempts to match
a live scan against templates from its own active vendor
(`App._matching_pool()`). If you deploy scanners from two different vendors,
an employee enrolled on one won't be recognized by the other — they'd need
to enroll on each vendor separately (an employee having multiple templates
is already fully supported, just worth knowing before assuming "enroll once,
works everywhere").

## Parts
- **Agent** (`agent/agent.py`) — runs on the scanner PC. Packaged to `fingerAttend.exe`.
- **Backend + dashboard** — inside EMS (`ems.rajivsyndicate.com`):
  - Device API: `/api/fingerprint/register`, `/session`, `/employees`, `/templates`, `/enroll`, `/my-requests`, `/preview/<id>`, `/punch`, `/error`
  - Admin: **EMS → Fingerprint** (approve scanners, approve/reject/edit/delete individual fingerprint requests, see who's enrolled and which vendor each template came from)

## Fingerprint registration requires admin approval

Enrolling is now a two-step, self-service request/approval flow (not
instant):
1. On the scanner PC, an employee opens the **Connect Fingerprint** tab,
   searches for their own name/employee code, captures a scan, and taps
   **Register**. This submits a *request* — `FingerprintTemplate.status`
   starts at `'pending'`.
2. A boss/manager reviews it in **EMS → Fingerprint** ("Pending fingerprint
   requests") and clicks **Approve** or **Reject**.
3. Only once approved does `/api/fingerprint/templates` (what every scanner
   PC caches locally to match scans against) ever include it — a pending or
   rejected fingerprint is invisible to the Attendance tab's matching pool,
   so it can't be used to check in/out until an admin says so.

Admins can also **edit** a template's finger label or reassign it to a
different employee code (fixes a mis-registration without redoing the
capture), and **delete** any template regardless of status — all from
**EMS → Fingerprint → [employee]**.

## Getting fingerAttend.exe

**Easiest**: download the latest build from GitHub Releases — no Windows PC
needed to build it, GitHub's own Windows runners do it automatically on
every push (`.github/workflows/build-fingerAttend.yml`):
https://github.com/bhagwant4040/finger-attend/releases/latest

**Or build it yourself** (on Windows):
```
cd agent
build.bat
```
Produces `agent\dist\fingerAttend.exe`.

## Install on the scanner PC
1. Copy `fingerAttend.exe` to the PC.
2. Run it → enter **Office** and a **name for this PC** (e.g. "Reception scanner").
3. In **EMS → Fingerprint**, the device shows as **Pending** → click **Approve**.
4. Back on the PC: each employee uses the **Connect Fingerprint** tab to
   submit their own fingerprint request (search their code → capture →
   Register) — an admin then approves it in EMS before it's usable.
5. The **Attendance** tab is what employees use to check in/out, once their
   fingerprint is approved.

(Right now both tabs run in TEST MODE — a yellow banner says so, and buttons
say "Simulate…" instead of the real action, since no scanner driver
currently initializes successfully. Once real hardware is wired up for any
vendor, this switches over automatically with no config changes needed.)

## How attendance punches work
Touch the sensor → the app identifies you and shows a **confirmation
screen** (your name, employee code, and whether it's about to check you in
or out, with the time) → tap **Confirm Attendance** to actually record it,
or **Cancel** to back out. Nothing is written to EMS until you confirm — the
scan only previews what would happen.

One scan toggles state — if you have no open session today it checks you in,
otherwise it checks you out — same as the manual attendance page, so you can
freely mix manual and fingerprint punches in one day and the daily total
still adds up correctly (`AttendanceSession.source` records which method was
used per punch).

## Notes
- Config is stored per-PC at `%APPDATA%\fingerAttend\config.json` (server, agent id, token).
- If the admin **Revokes** the scanner in EMS, it stops working immediately.
- Matching happens **on the device**, not on the server — the server only
  stores/distributes templates (tagged by vendor) for the device(s) to cache
  and compare against locally, since scanner SDKs are Windows-only.
- To wire up the Mantra driver once SDK access comes through: see the big
  docstring on `MantraDevice` in `agent.py` for the exact TODOs (pythonnet
  vs ctypes, expected `Init()`/`AutoCapture()`/`ISOTemplate()`/`MatchISO()`
  call shape). `MantraDevice.init()` currently honestly returns `False`;
  once it does real work and returns `True` on success, `detect_device()`
  picks it up automatically — no other code needs to change.
