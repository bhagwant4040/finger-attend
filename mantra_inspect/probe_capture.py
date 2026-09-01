"""
mantra_inspect probe_capture — round 3, NOT part of the fingerAttend app.

Round 2 (PE export dump) found real exported function names in two DLLs:
  - iengine_ansi_iso.dll: this is the licensed, PUBLICLY DOCUMENTED
    Innovatrics ANSI/ISO SDK, embedded inside Mantra's RD Service. Its
    exact call signatures (IEngine_Init, ISO_CreateTemplate, ISO_VerifyMatch,
    etc.) were confirmed against Innovatrics' own published API via an
    open-source Java/JNA connector (github.com/lunter/ansi_iso_sdk_java_connector)
    — HIGH confidence, not a guess.
  - MFS110_Core.dll: Mantra's own proprietary hardware-communication layer
    (MIDFinger_L1_InitDevice, MIDFinger_L1_AutoCapture, etc.) — NO public
    documentation exists anywhere findable. This script's job is to safely
    PROBE the most plausible call signatures for just these Mantra-specific
    functions and report exactly what happens, so real signal (not another
    guess) drives the next step.

⚠️ MUST run as a 32-bit process — both DLLs are IMAGE_FILE_MACHINE_I386
(32-bit). A 64-bit Python process cannot load them at all (confirmed via
round 2's PE header dump). The build workflow sets architecture: x86 for
this reason — if you build this yourself, use a 32-bit Python.

Each step is attempted with its own try/except and clearly labeled
CONFIRMED (from Innovatrics docs) vs GUESS (Mantra-proprietary, unverified)
so the output tells you exactly which part broke. Run it, then send back
the full mantra_probe_output.txt / console output either way — even
failures are useful signal here.
"""
import sys
import os
import ctypes
import traceback

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), 'mantra_probe_output.txt')

CORE_DLL_PATH = r'C:\Program Files\Mantra\RDService\L1Device\MFS110_Core.dll'
IENGINE_DLL_PATH = r'C:\Program Files\Mantra\RDService\L1Device\iengine_ansi_iso.dll'

_LOG = []


def log(msg):
    _LOG.append(msg)
    print(msg)


def step(label, confidence, fn):
    """Run one probe step, log the outcome, keep going regardless of
    success/failure so later steps still get a chance to run."""
    log('\n--- [%s] %s ---' % (confidence, label))
    try:
        result = fn()
        log('  OK -> %r' % (result,))
        return result
    except OSError as e:
        # Most common outcome for a wrong ctypes signature that the DLL's
        # calling convention itself rejects cleanly (e.g. stdcall arg-count
        # mismatch) rather than corrupting memory.
        log('  FAILED (OSError, often means wrong calling convention/arg count): %r' % (e,))
        return None
    except Exception:
        log('  FAILED (unexpected):\n%s' % traceback.format_exc())
        return None


def main():
    if ctypes.sizeof(ctypes.c_void_p) != 4:
        log('!! This process is 64-bit (pointer size = %d bytes). The Mantra DLLs are'
            ' 32-bit and CANNOT load in a 64-bit process — this run will fail at the'
            ' very first LoadLibrary step no matter what. The build must target x86.'
            % ctypes.sizeof(ctypes.c_void_p))

    log('=== Loading DLLs ===')
    if not os.path.exists(CORE_DLL_PATH):
        log('!! NOT FOUND: %s' % CORE_DLL_PATH)
        core = None
    else:
        try:
            core = ctypes.WinDLL(CORE_DLL_PATH)
            log('Loaded MFS110_Core.dll OK')
        except Exception as e:
            log('!! FAILED to load MFS110_Core.dll: %r' % (e,))
            core = None

    if not os.path.exists(IENGINE_DLL_PATH):
        log('!! NOT FOUND: %s' % IENGINE_DLL_PATH)
        iengine = None
    else:
        try:
            iengine = ctypes.WinDLL(IENGINE_DLL_PATH)
            log('Loaded iengine_ansi_iso.dll OK')
        except Exception as e:
            log('!! FAILED to load iengine_ansi_iso.dll: %r' % (e,))
            iengine = None

    # ── CONFIRMED: Innovatrics ANSI/ISO engine (per public SDK docs) ──────
    if iengine is not None:
        iengine.IEngine_Init.restype = ctypes.c_int
        iengine.IEngine_Init.argtypes = []
        ret = step('IEngine_Init() — no license set, testing if one is baked in',
                   'CONFIRMED-signature', lambda: iengine.IEngine_Init())
        engine_ready = (ret == 0)
        log('  => Engine %s (0 = success in this SDK\'s convention; anything else'
            ' likely means a license IS required and none is available to us)'
            % ('READY' if engine_ready else 'NOT ready'))

        if engine_ready:
            iengine.IEngine_Terminate.restype = ctypes.c_int
            iengine.IEngine_Terminate.argtypes = []
            step('IEngine_Terminate()', 'CONFIRMED-signature', lambda: iengine.IEngine_Terminate())

    # ── GUESS: Mantra's own hardware layer — no public docs exist ─────────
    if core is not None:
        # Attempt 1: no-argument init (some SDKs auto-pick the first
        # connected device with no explicit index/handle needed).
        try:
            core.MIDFinger_L1_InitDevice.restype = ctypes.c_int
            core.MIDFinger_L1_InitDevice.argtypes = []
            ret_noarg = step('MIDFinger_L1_InitDevice() — zero-arg guess',
                             'GUESS', lambda: core.MIDFinger_L1_InitDevice())
        except Exception:
            ret_noarg = None

        # Attempt 2: single int argument (device index 0 — common pattern
        # when a system may have multiple scanners attached).
        try:
            core.MIDFinger_L1_InitDevice.restype = ctypes.c_int
            core.MIDFinger_L1_InitDevice.argtypes = [ctypes.c_int]
            ret_intarg = step('MIDFinger_L1_InitDevice(0) — device-index guess',
                              'GUESS', lambda: core.MIDFinger_L1_InitDevice(0))
        except Exception:
            ret_intarg = None

        device_ready = (ret_noarg == 0) or (ret_intarg == 0)

        if device_ready:
            try:
                core.MIDFinger_L1_IsDeviceConnected.restype = ctypes.c_int
                core.MIDFinger_L1_IsDeviceConnected.argtypes = []
                step('MIDFinger_L1_IsDeviceConnected()', 'GUESS',
                    lambda: core.MIDFinger_L1_IsDeviceConnected())
            except Exception:
                pass

            # AutoCapture is the highest-value, highest-risk unknown: guessing
            # a large output buffer + width/height out-params + timeout, the
            # most common shape for this class of capture function. If this
            # crashes or errors, that's still useful — it rules this shape out.
            try:
                BUF_SIZE = 512 * 1024  # generous — real fingerprint images are usually <100KB raw
                img_buf = ctypes.create_string_buffer(BUF_SIZE)
                width = ctypes.c_int(0)
                height = ctypes.c_int(0)
                core.MIDFinger_L1_AutoCapture.restype = ctypes.c_int
                core.MIDFinger_L1_AutoCapture.argtypes = [
                    ctypes.c_char_p, ctypes.c_int,
                    ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int),
                    ctypes.c_int,
                ]

                def try_capture():
                    return core.MIDFinger_L1_AutoCapture(
                        img_buf, BUF_SIZE, ctypes.byref(width), ctypes.byref(height), 10000)

                ret_cap = step('MIDFinger_L1_AutoCapture(buffer, bufsize, &width, &height, timeout_ms=10000)'
                              ' — PLACE YOUR FINGER ON THE SCANNER NOW IF THIS STEP RUNS',
                              'GUESS (high risk)', try_capture)
                if ret_cap == 0:
                    log('  width=%d height=%d — first 32 bytes: %s'
                        % (width.value, height.value, img_buf.raw[:32].hex()))
            except Exception:
                log('  AutoCapture guess raised before even calling: %s' % traceback.format_exc())

            try:
                core.MIDFinger_L1_UninitDevice.restype = ctypes.c_int
                core.MIDFinger_L1_UninitDevice.argtypes = []
                step('MIDFinger_L1_UninitDevice()', 'GUESS', lambda: core.MIDFinger_L1_UninitDevice())
            except Exception:
                pass


if __name__ == '__main__':
    try:
        main()
    except Exception:
        log('FATAL ERROR:\n' + traceback.format_exc())
    with open(OUTPUT_FILE, 'w', encoding='utf-8') as f:
        f.write('\n'.join(_LOG))
    print('\n\nFull output also saved to: %s' % OUTPUT_FILE)
    input('\nPress Enter to close this window...')
