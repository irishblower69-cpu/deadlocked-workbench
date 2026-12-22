package rac4pal;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

/** What the passes share: reading EE words and deciding where a function starts. */
public final class FunctionStarts {

	private static final int JR_RA = 0x03E00008;
	private static final int LONGEST = 0x4000; // instructions looked at for the end of a function

	private final Program program;

	public FunctionStarts(Program program) {
		this.program = program;
	}

	/** Only the PlayStation 2's EE: these rules mean nothing for another processor. */
	public static boolean isEmotionEngine(Program program) {
		return program.getLanguageID().toString().toLowerCase().startsWith("r5900");
	}

	/** The word at ADDRESS in the program's own byte order, 0 where there is none. */
	private int word(Address address) {
		try {
			return program.getMemory().getInt(address);
		}
		catch (MemoryAccessException e) {
			return 0;
		}
	}

	private static boolean isPlainJump(int word) {
		return word >>> 26 == 2; // j: a tail call at the end of a function
	}

	/**
	 * The compiler puts functions one after another on 8-byte boundaries. So a
	 * start is aligned, is not inside a function, and the code before it (after
	 * the nop padding) is the jr $ra or j and its delay slot of the previous
	 * one. A switch case fails that: jr $v0 or a branch comes before it.
	 */
	public boolean isStart(Address address, MemoryBlock block) {
		if ((address.getOffset() & 7) != 0 || word(address) == 0 ||
			program.getFunctionManager().getFunctionContaining(address) != null) {
			return false;
		}
		long before = address.subtract(block.getStart());
		if (before > 0) {
			long back = 4;
			while (back <= before && back <= 64 && word(address.subtract(back)) == 0) {
				back += 4;
			}
			// the last word is the delay slot, or the jump itself when the delay slot is a nop
			int last = back <= before ? word(address.subtract(back)) : 0;
			int previous = back + 4 <= before ? word(address.subtract(back + 4)) : 0;
			boolean nopSlot = back > 4 && (last == JR_RA || isPlainJump(last));
			if (!nopSlot && previous != JR_RA && !isPlainJump(previous)) {
				return false;
			}
		}
		return ends(address, block);
	}

	/** Whether the code from ADDRESS runs into a return or tail call before anything that is not code. */
	private boolean ends(Address address, MemoryBlock block) {
		long left = Math.min(LONGEST, block.getEnd().subtract(address) / 4);
		int zeros = 0;
		for (long i = 0; i < left; i++) {
			int word = word(address.add(i * 4));
			if (word == JR_RA || isPlainJump(word)) {
				return true;
			}
			zeros = word == 0 ? zeros + 1 : 0;
			if (zeros > 8) {
				return false;
			}
		}
		return false;
	}

	/** Disassembles and creates the function. False when Ghidra refuses it. */
	public boolean create(Address address, TaskMonitor monitor) {
		if (program.getListing().getInstructionAt(address) == null) {
			new DisassembleCommand(new AddressSet(address), null, true).applyTo(program, monitor);
		}
		if (program.getListing().getInstructionAt(address) == null) {
			return false;
		}
		return new CreateFunctionCmd(address).applyTo(program, monitor);
	}
}
