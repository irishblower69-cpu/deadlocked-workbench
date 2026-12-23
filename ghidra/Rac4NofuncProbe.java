// Categorize the RAC4 catalog addresses that have no function at their start:
// inside-another-function (interior entry), code-without-function-start, or
// data/no-code. Tells us whether the 1511 nofunc are missed code or not code.
// @category RAC4
// @author strata

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import java.io.BufferedReader;
import java.io.FileReader;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Rac4NofuncProbe extends GhidraScript {
    private static boolean isPort(java.io.File d) {
        return new java.io.File(d, "config/us/levels.tsv").isFile() && new java.io.File(d, "tools/progress.py").isFile();
    }

    /** The port, by what is in it and not by its name: around this script, then on the Desktop. */
    private java.io.File findPort() {
        java.util.List<java.io.File> near = new java.util.ArrayList<>();
        for (java.io.File d = sourceFile.getParentFile().getFile(false); d != null; d = d.getParentFile()) {
            near.add(d);
        }
        String home = System.getProperty("user.home");
        near.add(new java.io.File(home, "Desktop"));
        near.add(new java.io.File(home, "OneDrive/Desktop"));
        for (java.io.File d : near) {
            if (isPort(d)) {
                return d;
            }
            java.io.File[] inside = d.listFiles(java.io.File::isDirectory);
            for (java.io.File e : inside == null ? new java.io.File[0] : inside) {
                if (isPort(e)) {
                    return e;
                }
            }
        }
        return null;
    }

    @Override
    public void run() throws Exception {
        String repo = System.getenv("RAC4_REPO");
        if (repo == null || !isPort(new java.io.File(repo))) {
            java.io.File found = findPort();
            repo = (found != null ? found : askDirectory("Choose the port's folder", "Use")).getPath();
        }
        String mapTsv = repo + "/config/pal/map.tsv";
        AddressSpace ds = currentProgram.getAddressFactory().getDefaultAddressSpace();
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        Pattern mainRe = Pattern.compile("main:[A-Za-z_.]+:([0-9A-Fa-f]{8}):");

        Set<String> addrs = new TreeSet<String>();
        BufferedReader r = new BufferedReader(new FileReader(mapTsv));
        String line;
        while ((line = r.readLine()) != null) {
            if (line.isEmpty() || line.startsWith("#")) { continue; }
            String[] p = line.split("\t", -1);
            if (p.length < 5) { continue; }
            Matcher m = mainRe.matcher(p[4]);
            if (m.find()) { addrs.add(m.group(1).toUpperCase()); }
        }
        r.close();

        int inside = 0, codeNoFunc = 0, data = 0, total = 0;
        List<String> insideSamples = new ArrayList<String>();
        List<String> codeSamples = new ArrayList<String>();
        List<String> dataSamples = new ArrayList<String>();
        for (String hex : addrs) {
            total++;
            Address addr;
            try {
                addr = ds.getAddress(Long.parseLong(hex, 16));
            } catch (Exception e) { continue; }
            if (fm.getFunctionAt(addr) != null) { continue; }
            Function containing = fm.getFunctionContaining(addr);
            Instruction ins = listing.getInstructionAt(addr);
            if (containing != null) {
                inside++;
                if (insideSamples.size() < 10) { insideSamples.add("0x" + hex + " inside " + containing.getName(true)); }
            } else if (ins != null) {
                codeNoFunc++;
                if (codeSamples.size() < 10) { codeSamples.add("0x" + hex); }
            } else {
                data++;
                if (dataSamples.size() < 10) { dataSamples.add("0x" + hex); }
            }
        }
        println("nofunc probe: total=" + total + " insideFunc=" + inside
                + " codeNoFuncStart=" + codeNoFunc + " dataNoCode=" + data);
        for (String s : insideSamples) { println("  INSIDE  " + s); }
        for (String s : codeSamples) { println("  CODE   " + s); }
        for (String s : dataSamples) { println("  DATA   " + s); }
    }
}