// Writes the decompiled C of functions of the open program to one file, and how each one went to a
// table beside it: ok; bad (it breaks off: the code is encrypted on the disc, or jumps out of
// the program); failed. Used by the Workbench's "Analyze all"
// (bulk_decompile.py), which sets RAC4_C_LIST (one hex address a line) and RAC4_C_OUT (the .c file).
// Run by hand it asks for the file and takes every function.
//@category RatchetDeadlocked
//@menupath Tools.RatchetDeadlocked.Export All C

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.util.task.TaskMonitor;

public class DumpRac4C extends GhidraScript {

	private record Result(long address, String name, long size, String state, String c) {}

	@Override
	public void run() throws Exception {
		String list = System.getenv("RAC4_C_LIST"), target = System.getenv("RAC4_C_OUT");
		File out = target != null ? new File(target) : askFile("Write the C to", "Save");
		List<Function> functions = new ArrayList<>();
		int missing = 0;
		if (list != null) {
			for (String line : Files.readAllLines(new File(list).toPath())) {
				Address at = toAddr(Long.parseLong(line.trim(), 16));
				Function f = getFunctionAt(at);
				if (f == null) {
					missing++;
				}
				else {
					functions.add(f);
				}
			}
		}
		else {
			currentProgram.getFunctionManager().getFunctions(true).forEach(functions::add);
		}
		DecompilerCallback<Result> callback = new DecompilerCallback<>(currentProgram, d -> d.toggleCCode(true)) {
			@Override
			public Result process(DecompileResults results, TaskMonitor m) {
				Function f = results.getFunction();
				String c = results.decompileCompleted() && results.getDecompiledFunction() != null
						? results.getDecompiledFunction().getC() : null;
				String state = c == null ? "failed"
						: c.contains("halt_baddata") || c.contains("bad instruction") || c.contains("Bad instruction") ? "bad" : "ok";
				return new Result(f.getEntryPoint().getOffset(), f.getName(), f.getBody().getNumAddresses(), state, c);
			}
		};
		callback.setTimeout(60);
		List<Result> results;
		try {
			results = new ArrayList<>(ParallelDecompiler.decompileFunctions(callback, functions, monitor));
		}
		finally {
			callback.dispose();
		}
		results.removeIf(r -> r == null);
		results.sort((a, b) -> Long.compareUnsigned(a.address, b.address));
		int ok = 0;
		File table = new File(out.getPath().replaceFirst("\\.c$", "") + ".tsv");
		try (PrintWriter c = new PrintWriter(out, StandardCharsets.UTF_8);
				PrintWriter t = new PrintWriter(table, StandardCharsets.UTF_8)) {
			c.print("// Ghidra's C of " + currentProgram.getName() + ": a draft to read or start from, not matched code.\n");
			for (Result r : results) {
				String at = String.format("%08X", r.address);
				t.print(at + "\t" + r.name + "\t" + r.size + "\t" + r.state + "\n");
				if (r.c != null) {
					c.print("\n// " + at + " " + r.name + ", " + r.size + " bytes" + (r.state.equals("ok") ? "" : ", " + r.state) + "\n" +
						r.c.strip() + "\n");
				}
				ok += r.state.equals("ok") ? 1 : 0;
			}
		}
		println("C of " + ok + " of " + (functions.size() + missing) + " functions, " + missing + " not in the program -> " + out);
	}
}
