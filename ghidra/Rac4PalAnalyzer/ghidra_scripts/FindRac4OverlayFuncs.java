// Creates and names the functions of a Ratchet: Deadlocked program (main, frontbin or a level, US or
// PAL) from our own catalogue: the ones Ghidra missed, "ours only", are created with their exact
// extent and bookmarked as RAC4_OURS_ONLY; the others get the catalogue's name, or Sony's where the
// function is known to be from its SDK. Names you gave yourself are kept. Run it after the analysis.
//@category RatchetDeadlocked
//@menupath Tools.RatchetDeadlocked.Find Overlay Functions

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.GZIPInputStream;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;

public class FindRac4OverlayFuncs extends GhidraScript {

	private static final String CATEGORY = "RAC4_OURS_ONLY";

	private int created, named, sony, kept, absorbed, failed;

	@Override
	public void run() throws Exception {
		if (currentProgram == null) {
			popup("Open main, frontbin or a level first.");
			return;
		}
		List<String> lines = table();
		if (lines == null) {
			return;
		}
		String program = lines.get(0).substring(2);
		monitor.initialize(lines.size() - 1);
		for (String line : lines.subList(1, lines.size())) {
			monitor.checkCancelled();
			monitor.incrementProgress(1);
			String[] f = line.split("\t", -1);
			one(program, toAddr(Long.parseLong(f[0], 16)), Integer.parseInt(f[1]), f[2], f[3]);
		}
		println(program + ": " + created + " created (bookmarked " + CATEGORY + "), " + named + " named, " + sony +
			" of them library functions (Sony SDK, C, math), " + kept + " kept your name, " + absorbed +
			" wrong starts inside created ones removed, " + failed + " failed");
	}

	/** The table made for exactly this ELF. */
	private List<String> table() throws Exception {
		String md5 = currentProgram.getExecutableMD5();
		File file;
		try {
			file = Application.getModuleDataFile("Rac4PalAnalyzer", "rac4/" + md5 + ".tsv.gz").getFile(true);
		}
		catch (FileNotFoundException e) {
			String text = "No table for this file (MD5 " + md5 + "). They are for the ELFs in baserom/us and " +
				"baserom/pal: main, frontbin and the levels, unchanged.";
			if (isRunningHeadless()) {
				printerr(text);
			}
			else {
				popup(text);
			}
			return null;
		}
		List<String> lines = new ArrayList<>();
		try (BufferedReader in = new BufferedReader(new InputStreamReader(
			new GZIPInputStream(new FileInputStream(file)), StandardCharsets.UTF_8))) {
			for (String line; (line = in.readLine()) != null;) {
				lines.add(line);
			}
		}
		return lines;
	}

	private void one(String program, Address start, int size, String name, String library) throws Exception {
		Function function = getFunctionAt(start);
		if (function == null) {
			function = create(start, size);
			if (function == null) {
				failed++;
				println("[FAILED] " + start + " " + name + " (" + size + " B)");
				return;
			}
			created++;
			createBookmark(start, CATEGORY, program + " | " + name + " | " + size + " B");
		}
		if (function.getSymbol().getSource() == SourceType.USER_DEFINED && !function.getName().equals(name)) {
			kept++;
			return;
		}
		if (!function.getName().equals(name)) {
			rename(function, name);
		}
		named++;
		if (!library.isEmpty()) {
			sony++;
			if (function.getComment() == null) {
				function.setComment("library: " + library);
			}
		}
	}

	/** Names the function. A plain label of that name at the same place is replaced by it. */
	private void rename(Function function, String name) throws Exception {
		for (Symbol symbol : currentProgram.getSymbolTable().getSymbols(function.getEntryPoint())) {
			if (symbol.getSymbolType() == SymbolType.LABEL && symbol.getName().equals(name)) {
				symbol.delete();
			}
		}
		function.setName(name, SourceType.IMPORTED);
	}

	/** Creates the function over exactly its bytes, taking them back from the functions Ghidra put there. */
	private Function create(Address start, int size) throws Exception {
		Address end = start.add(size - 1);
		if (!currentProgram.getMemory().contains(start, end)) {
			return null;
		}
		AddressSet body = new AddressSet(start, end);
		List<Function> inside = new ArrayList<>();
		currentProgram.getFunctionManager().getFunctionsOverlapping(body).forEachRemaining(inside::add);
		for (Function f : inside) {
			if (!body.contains(f.getEntryPoint())) {
				AddressSetView rest = f.getBody().subtract(body);
				f.setBody(rest);
			}
			else if (f.getSymbol().getSource() != SourceType.USER_DEFINED) {
				removeFunction(f);
				absorbed++;
			}
			else {
				return null;	// yours: not touched
			}
		}
		if (getInstructionAt(start) == null) {
			clearListing(start, end);
		}
		new DisassembleCommand(body, body, false).applyTo(currentProgram, monitor);
		if (getInstructionAt(start) == null) {
			return null;
		}
		new CreateFunctionCmd(null, start, body, SourceType.ANALYSIS).applyTo(currentProgram, monitor);
		return getFunctionAt(start);
	}
}
