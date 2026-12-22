package rac4pal.pass;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import rac4pal.FunctionStarts;

/**
 * Finds the functions nothing calls directly: ones reached only through tables
 * or registration, and unused ones. Walks the code no function covers, in
 * order, and creates a function at every place that can only be a start
 * (FunctionStarts.isStart).
 */
public class Rac4PalFunctionScannerAnalyzer extends AbstractAnalyzer {

	public Rac4PalFunctionScannerAnalyzer() {
		super("RAC4 Function Scanner",
			"Creates the EE functions that nothing calls directly, in the gaps between known ones.",
			AnalyzerType.BYTE_ANALYZER);
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after().after());
	}

	@Override
	public boolean canAnalyze(Program program) {
		return FunctionStarts.isEmotionEngine(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		FunctionStarts starts = new FunctionStarts(program);
		int created = 0;
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (!block.isExecute() || !block.isInitialized()) {
				continue;
			}
			Address address = block.getStart();
			while (address != null && address.compareTo(block.getEnd()) < 0) {
				monitor.checkCancelled();
				Function known = program.getFunctionManager().getFunctionContaining(address);
				if (known == null && starts.isStart(address, block) && starts.create(address, monitor)) {
					created++;
					known = program.getFunctionManager().getFunctionContaining(address);
				}
				long step = 4;
				if (known != null) {
					// the end of the part of the body this address is in
					Address end = known.getBody().getRangeContaining(address).getMaxAddress();
					step = Math.max(4, (end.subtract(address) + 4) & ~3L);
				}
				address = step > block.getEnd().subtract(address) ? null : address.add(step);
			}
		}
		Msg.info(this, "RAC4 Function Scanner: created " + created + " functions");
		return true;
	}
}
