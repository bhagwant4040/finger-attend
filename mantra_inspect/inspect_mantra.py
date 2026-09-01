"""
mantra_inspect — one-time diagnostic tool, NOT part of the fingerAttend app.

Round 1 (pythonnet reflection) confirmed the Mantra RD Service's core DLLs
(MFS110_Core.dll, iengine_ansi_iso.dll, PlatformCore.dll, mSecureTrans.dll)
are NOT .NET assemblies — they're plain native (unmanaged) PE DLLs, which is
why pythonnet's Assembly.LoadFrom() failed with BadImageFormatException.

Round 2 (this version): parse each DLL's PE export table directly (via
`pefile`) to get its REAL exported function names — no vendor docs needed,
this is just reading the file's own header, works on any native DLL.
Purpose: find a raw capture/template/match function to call via ctypes,
without needing Mantra's gated Servico SDK.

Run this on the Windows PC that has the Mantra RD Service installed
(Program Files\\Mantra\\RDService\\L1Device\\...). Double-click the exe, or
run from a command prompt to see output live. Writes the same output to
mantra_inspect_output.txt next to the exe either way.

Default paths match what was found installed on 2026-08-29 — pass your own
paths as command-line arguments if yours differ:
    mantra_inspect.exe "C:\\some\\path\\one.dll" "C:\\some\\path\\two.dll"
"""
import sys
import os
import traceback

OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), 'mantra_inspect_output.txt')

DEFAULT_DLLS = [
    r'C:\Program Files\Mantra\RDService\L1Device\MFS110_Core.dll',
    r'C:\Program Files\Mantra\RDService\L1Device\iengine_ansi_iso.dll',
    r'C:\Program Files\Mantra\RDService\L1Device\PlatformCore.dll',
    r'C:\Program Files\Mantra\RDService\L1Device\mSecureTrans.dll',
    r'C:\Program Files\Mantra\RDService\L1Device\NativeFwDeploy.dll',
    r'C:\Program Files\Mantra\RDService\L1Device\mantra.mfs110.FwDeploy.dll',
]


def dump_pe_exports(path, out):
    """Read the DLL's own PE export table — the authoritative list of every
    function it makes callable by name from outside, straight from the file
    header. No SDK/vendor cooperation needed for this part."""
    import pefile

    out.write('\n' + '=' * 78 + '\n')
    out.write('FILE: %s\n' % path)
    out.write('=' * 78 + '\n')
    if not os.path.exists(path):
        out.write('  !! FILE NOT FOUND\n')
        return

    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
    except Exception as e:
        out.write('  !! FAILED TO PARSE AS PE: %r\n' % (e,))
        return

    try:
        machine = pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))
    except Exception:
        machine = '(unknown)'
    is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    out.write('  Machine: %s   IsDLL: %s\n' % (machine, is_dll))
    out.write('  (Machine=IMAGE_FILE_MACHINE_I386 means 32-bit — any code that loads\n')
    out.write('   this DLL, including the real fingerAttend.exe build, MUST run as a\n')
    out.write('   32-bit process; a 64-bit process cannot load a 32-bit DLL at all.)\n')

    if not hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
        out.write('  (no export table found — this DLL exposes nothing callable by name)\n')
        return

    exports = pe.DIRECTORY_ENTRY_EXPORT.symbols
    out.write('  %d exported symbol(s):\n' % len(exports))
    for exp in exports:
        name = exp.name.decode('utf-8', 'replace') if exp.name else '(ordinal only, no name)'
        out.write('    ordinal=%-5s rva=0x%08x  %s\n' % (exp.ordinal, exp.address or 0, name))


def main():
    paths = sys.argv[1:] if len(sys.argv) > 1 else DEFAULT_DLLS
    with open(OUTPUT_FILE, 'w', encoding='utf-8') as out:
        out.write('Mantra DLL inspector — round 2 (PE export table dump)\n')
        for p in paths:
            try:
                dump_pe_exports(p, out)
            except Exception:
                out.write('\n!! unexpected error inspecting %s:\n%s\n' % (p, traceback.format_exc()))

    print('Done. Full results written to:')
    print(OUTPUT_FILE)
    print()
    with open(OUTPUT_FILE, encoding='utf-8') as f:
        print(f.read())
    input('\nPress Enter to close this window...')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('FATAL ERROR:')
        traceback.print_exc()
        input('\nPress Enter to close...')
