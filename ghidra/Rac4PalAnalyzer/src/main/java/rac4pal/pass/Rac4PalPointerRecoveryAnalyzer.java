package rac4pal.pass;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import rac4pal.FunctionStarts;

/**
 * Follows the code pointers in data (handler tables, vtables, Moby class
 * tables) and creates a function at every target that can only be a start.
 * Switch tables point into the middle of functions and are left alone.
 */
public class Rac4PalPointerRecoveryAnalyzer extends AbstractAnalyzer {

	public Rac4PalPointerRecoveryAnalyzer() {
		super("RAC4 Pointer Recovery",
			"Creates the EE functions that tables in data point to.",
			AnalyzerType.BYTE_ANALYZER);
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after());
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
			if (block.isExecute() || !block.isInitialized()) {
				continue;
			}
			byte[] bytes = new byte[(int) block.getSize()];
			try {
				block.getBytes(block.getStart(), bytes);
			}
			catch (Exception e) {
				continue;
			}
			for (int i = 0; i + 4 <= bytes.length; i += 4) {
				if ((i & 0xFFFF) == 0) {
					monitor.checkCancelled();
				}
				long value = (bytes[i] & 0xFFL) | (bytes[i + 1] & 0xFFL) << 8 | (bytes[i + 2] & 0xFFL) << 16 |
					(bytes[i + 3] & 0xFFL) << 24;
				if (value == 0 || (value & 7) != 0) {
					continue;
				}
				Address target = program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
				MemoryBlock code = program.getMemory().getBlock(target);
				if (code != null && code.isExecute() && code.isInitialized() && starts.isStart(target, code) &&
					starts.create(target, monitor)) {
					created++;
				}
			}
		}
		Msg.info(this, "RAC4 Pointer Recovery: created " + created + " functions");
		return true;
	}
}
