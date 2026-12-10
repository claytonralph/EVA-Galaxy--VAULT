#!/bin/sh
# Private local-lab runtime. No fallback to a system Python installation.
set -eu
cd "$(dirname "$0")"
base=$(pwd -P)
runtime="$base/runtime"
if [ ! -x "$runtime/bin/python3.13" ] || [ ! -d "$runtime/lib/python3.13" ]; then
    echo 'Bundled local laboratory runtime missing. No system Python fallback.' >&2
    exit 1
fi
unset PYTHONHOME PYTHONPATH PYTHONSTARTUP TCLLIBPATH TK_LIBRARY TCL_LIBRARY LD_PRELOAD LD_LIBRARY_PATH
export TCL_LIBRARY="$runtime/share/tcltk/tcl8.6" TK_LIBRARY="$runtime/share/tcltk/tk8.6" LD_LIBRARY_PATH="$runtime/lib"
# -I ignores Python environment variables and user packages; -S skips site; -B avoids writing bytecode into the bundle.
case "${1:-}" in
  '') exec "$runtime/bin/python3.13" -I -S -B "$base/desktop.py";;
  --test) shift; exec "$runtime/bin/python3.13" -I -S -B -c 'import pathlib,runpy,sys; p=pathlib.Path.cwd();sys.path.insert(0,str(p));runpy.run_path(str(p/"test_desktop.py"),run_name="__main__")' "$@";;
  --qualify)
    shift
    [ "$#" -le 1 ] || { echo 'Usage: START-VAULT-LOCAL-RUNTIME.sh --qualify [evidence-directory]' >&2; exit 2; }
    out="${1:-$(dirname "$base")/TITANIUM-LINUX-$(date -u +%Y%m%dT%H%M%SZ)-$$}"
    exec "$runtime/bin/python3.13" -I -S -B "$base/native_qualification.py" --expect-os Linux --bundled-linux --zip-evidence --output "$out";;
  --probe) exec "$runtime/bin/python3.13" -I -S -B -c 'import pathlib,sys,tkinter,json; r=pathlib.Path.cwd()/"runtime"; root=tkinter.Tk(); root.update(); paths=[pathlib.Path(sys.executable),pathlib.Path(tkinter.__file__),pathlib.Path(root.tk.eval("info library")),pathlib.Path(root.tk.eval("set tk_library"))]; assert all(p.resolve().is_relative_to(r) for p in paths), paths; assert all(pathlib.Path(p).resolve().is_relative_to(r) for p in sys.path), sys.path; maps=pathlib.Path("/proc/self/maps").read_text().splitlines(); libs=sorted({line.split()[-1] for line in maps if "/libtk8.6.so" in line or "/libtcl8.6.so" in line}); assert len(libs)==2 and all(pathlib.Path(p).resolve().is_relative_to(r) for p in libs),libs; print(json.dumps({"python":sys.version,"private_paths":[str(p) for p in paths],"sys_path":sys.path,"loaded_tcl_tk":libs,"tk":root.tk.call("info","patchlevel")}));root.destroy()';;
  *) echo 'Usage: START-VAULT-LOCAL-RUNTIME.sh [--test|--probe|--qualify [evidence-directory]]' >&2; exit 2;;
esac
