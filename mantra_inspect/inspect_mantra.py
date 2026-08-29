"""
mantra_inspect — one-time diagnostic tool, NOT part of the fingerAttend app.

Loads the Mantra MFS110 RD Service's internal .NET DLLs via pythonnet and
dumps every public type/constructor/method/property it finds. Purpose: find
out whether the RD Service install already carries a raw capture/template/
match API we can call directly (bypassing the Aadhaar-only encrypted-output
path), without needing Mantra's gated Servico SDK download.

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
]

_SEARCH_DIRS = set()


def _register_resolver():
    """Managed dependencies (Newtonsoft.Json.dll, BouncyCastle.Crypto.dll,
    System.Data.SQLite.dll, etc.) all sit next to the DLLs we're loading —
    .NET won't automatically probe that folder for LoadFrom() calls, so we
    hook AssemblyResolve to look there ourselves."""
    import System
    from System.Reflection import Assembly

    def resolver(sender, args):
        name = args.Name.split(',')[0] + '.dll'
        for d in _SEARCH_DIRS:
            candidate = os.path.join(d, name)
            if os.path.exists(candidate):
                try:
                    return Assembly.LoadFrom(candidate)
                except Exception:
                    pass
        return None

    System.AppDomain.CurrentDomain.AssemblyResolve += resolver


def dump_assembly(path, out):
    from System.Reflection import Assembly

    out.write('\n' + '=' * 78 + '\n')
    out.write('FILE: %s\n' % path)
    out.write('=' * 78 + '\n')
    if not os.path.exists(path):
        out.write('  !! FILE NOT FOUND\n')
        return

    _SEARCH_DIRS.add(os.path.dirname(path))

    try:
        asm = Assembly.LoadFrom(path)
    except Exception as e:
        out.write('  !! FAILED TO LOAD: %r\n' % (e,))
        return

    try:
        types = list(asm.GetTypes())
    except Exception as e:
        out.write('  !! GetTypes() raised (showing what could be loaded): %r\n' % (e,))
        types = [t for t in getattr(e, 'Types', []) if t is not None]

    if not types:
        out.write('  (no types found)\n')

    for t in types:
        if not t.IsPublic:
            continue
        out.write('\nTYPE: %s\n' % t.FullName)
        try:
            for ctor in t.GetConstructors():
                params = ', '.join('%s %s' % (p.ParameterType.Name, p.Name) for p in ctor.GetParameters())
                out.write('  ctor(%s)\n' % params)
        except Exception:
            pass
        try:
            for m in t.GetMethods():
                if not m.IsPublic or m.DeclaringType != t:
                    continue
                params = ', '.join('%s %s' % (p.ParameterType.Name, p.Name) for p in m.GetParameters())
                out.write('  method %s %s(%s)\n' % (m.ReturnType.Name, m.Name, params))
        except Exception as e:
            out.write('  !! error listing methods: %r\n' % (e,))
        try:
            for p in t.GetProperties():
                if p.DeclaringType != t:
                    continue
                out.write('  property %s %s\n' % (p.PropertyType.Name, p.Name))
        except Exception:
            pass


def main():
    import clr  # noqa: F401  (import triggers pythonnet's .NET runtime bootstrap)
    _register_resolver()

    paths = sys.argv[1:] if len(sys.argv) > 1 else DEFAULT_DLLS
    with open(OUTPUT_FILE, 'w', encoding='utf-8') as out:
        out.write('Mantra DLL inspector\n')
        for p in paths:
            try:
                dump_assembly(p, out)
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
