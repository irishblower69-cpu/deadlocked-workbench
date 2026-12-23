RAC4 WORKBENCH - SETUP FOR ANOTHER PC

Got this from GitHub? The packages are not there, because they hold game files. Copy
the packages folder from the shared drive into this one first. CHANGES.md says which
Workbench this setup installs and what is new in it.

1. On the other PC, open this folder and double-click SETUP.cmd.
2. Wait. It unpacks several hundred thousand small files, so it takes a while.
3. Start "Rac4 Workbench" from the shortcut on the Desktop.

Needs: 64-bit Windows 10 or 11 and 25 GB of free space. No administrator rights.
Python, Git and Java are included, so there is nothing else to install. It works for
any Windows user name. At the end setup checks itself and lists anything that failed.

WHERE IT GOES
The Desktop folder of your user folder. If your Windows user name has a space or an
accented letter, it goes to C:\Rac4 instead: the PS2 compilers cannot run from such a
path. The shortcut is on your Desktop either way.

TO PUT IT SOMEWHERE ELSE
Open a terminal in this folder and run, with the folder you want:
    SETUP.cmd -Dest D:\Decomp
No spaces or accented letters in that path.
The folders find each other, so you can also move them later, as long as they stay
side by side. After moving them, run SETUP.cmd -Dest again with the new folder to
renew the shortcuts.

LINUX COMPILERS
About 2,800 of the C files use Sony's Linux compilers, which need WSL 2 (Windows'
Linux support). Everything else works without it. Setup says so at the end if this PC
does not have it.
To add it, turn on virtualization in the PC's BIOS (Intel VT-x or AMD SVM), then
open PowerShell as administrator and run:
    wsl --install --no-distribution
Then restart and run SETUP.cmd again. It keeps what is already installed.

AI SOLVER
The solver needs a model, which is not included. Start Strata on that PC, or put
another PC's address in the Workbench's "model at" setting. Everything else works
without a model.

WHAT IT INSTALLS THERE
  rac4-workbench          the program, its source code, and Python, Git and Java
  ratchet-deadlock-port   the decomp project, compilers, game files and progress
  rac4-decomp-openrac     OpenRAC's repository, used by the OpenRAC fetch button
  ghidra_12.1.2_PUBLIC    Ghidra, with its PS2 add-ons
  Start Ghidra.cmd        starts Ghidra with the Java that came with this
  rac4-mcp                the small server that lets an AI agent read the project
And in your user folder:
  rac4_iso\func_inventory Ghidra's function tables and C for the US and PAL discs

If one of the first five folders is already there, setup renames it and keeps it. It
backs up your Workbench settings too. Ghidra tables already there are left alone.

This is a copy, not a sync: changes made on one PC do not appear on the other.
