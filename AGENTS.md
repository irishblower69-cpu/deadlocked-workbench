# Rules for working on the Workbench

## Every commit or push updates the setup

The setup for other PCs, and the `rac4-workbench-setup` repository, must always match the committed
Workbench. With each commit here:

1. Edit setup files only in `portable/`. All other copies are written from it.
2. Before the commit: `python update-setup.py --build`. Commit `bin/Deadlocked Workbench.exe` if it changed.
3. After the commit: `python update-setup.py`. It makes the setup from that commit, writes the
   packages to the shared folder, and updates the clone of `rac4-workbench-setup` beside this folder,
   with the added, changed and removed files in `CHANGES.md`. When neither the port nor Ghidra
   changed, `--packages 1` is enough; `--packages 1 2` when only the port's tools did.
4. `python update-setup.py --check` must say the setup is up to date.
5. Commit in `rac4-workbench-setup` too ("setup: Workbench <commit>"), and push it whenever this
   repository is pushed.

If `setup.ps1` changed, also run the setup into an empty folder with `-Dest <folder> -NoShortcut`.

Never put the packages on GitHub: they hold game files.

## It has to work on any PC

No folder, user name or address of one PC in the code, the scripts or the default settings. The PS2
compilers cannot run from a path with a space or an accented letter; everything else must.
