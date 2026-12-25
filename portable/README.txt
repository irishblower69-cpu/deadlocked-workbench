DEADLOCKED WORKBENCH - SETUP FOR ANOTHER PC

Got this from GitHub? The packages are not there, because they hold game files. Copy
the packages folder from the shared drive into this one first. CHANGES.md says which
Workbench this setup installs and what is new in it.

1. On the other PC, open this folder and double-click SETUP.cmd.
2. Wait. It unpacks several hundred thousand small files, so it takes a while.
3. Start "Deadlocked Workbench" from the shortcut on the Desktop.

Needs: 64-bit Windows 10 or 11 and 25 GB of free space. It works for any Windows user name.
Python, Git and Java are included. What else is missing is downloaded from its publisher
and installed for you: WSL 2, Rust and Microsoft's C++ build tools. Windows asks for
permission for WSL 2 and the build tools; saying no only skips that one. See first what
would be installed with SETUP.cmd -ListDependencies, or skip it with -NoDependencies.
Installing the build tools accepts Microsoft's licence for them. At the end setup checks itself and lists anything that failed.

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

TO REBUILD THE WORKBENCH
The program is ready to run; this is only for changing it. Setup has installed Rust and the
C++ build tools, so in a new terminal, in the rac4-workbench folder, run:
    cargo build --release
The first build downloads its libraries. The new program is in target\release.

LINUX COMPILERS
About 2,800 of the C files use Sony's Linux compilers, which need WSL 2 (Windows'
Linux support). Everything else works without it. Setup says so at the end if this PC
does not have it.
Setup installs WSL 2. If virtualization is off in the PC's BIOS (Intel VT-x or AMD SVM),
turn it on there yourself. Then restart and run SETUP.cmd again. It keeps what is already installed.

AI SOLVER
The solver needs a model, which is not included. Start Strata on that PC, or put
another PC's address in the Workbench's "model at" setting. Everything else works
without a model.

WHAT IT INSTALLS THERE
  rac4-workbench          the program, its source code, and Python, Git and Java
  ratchet-deadlock-port   the decomp project, compilers, game files and progress
  rac4-decomp-openrac     a copy of OpenRAC's repository, to read (the fetch button downloads its own)
  PS2Recomp-main          the recompiler the Recomp tab uses, as source code
  ghidra_12.1.2_PUBLIC    Ghidra, with its PS2 add-ons
  Start Ghidra.cmd        starts Ghidra with the Java that came with this
  rac4-mcp                the small server that lets an AI agent read the project
And in your user folder:
  rac4_iso\func_inventory Ghidra's function tables and C for the US and PAL discs

If one of the first six folders is already there, setup renames it and keeps it. Matches in
your old port folder that the new one does not have are brought over, so your progress never
goes back, and the progress bars are counted again. Your Workbench settings are backed up and
kept. Ghidra tables already there are left alone.

This is a copy, not a sync: changes made on one PC do not appear on the other.
