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
