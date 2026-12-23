"""Where the project's other folders are: beside the Workbench, one folder above that, or on the Desktop.

The Workbench can sit in a folder of its own while the port, the shared folder or Ghidra stay on the
Desktop, so no script may assume that everything is in one place.
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent


def places():
    home = Path.home()
    found = []
    for p in (HERE.parent, HERE.parent.parent, home / "Desktop", home / "OneDrive" / "Desktop"):
        if p not in found:
            found.append(p)
    return found


def home_of(name, first=()):
    """The folder that holds NAME (FIRST is looked in before the usual places); beside the Workbench when nothing has it."""
    return next((p for p in (*first, *places()) if (p / name).exists()), HERE.parent)


def is_port(p):
    """The port's folder, whatever it is called; a leftover folder with only some of its parts is not one."""
    return (p / "config/us/levels.tsv").is_file() and (p / "tools/progress.py").is_file()


def port_folder():
    """The port: around the Workbench (which may also sit inside it), else on the Desktop under any name."""
    usual = "ratchet-deadlock-port"
    for p in places():
        for d in (p, p / usual):
            if is_port(d):
                return d
    below = (d for p in places() if p.is_dir() for d in p.iterdir())
    return next((d for d in below if is_port(d) and (d / "venv").is_dir()), HERE.parent / usual)
