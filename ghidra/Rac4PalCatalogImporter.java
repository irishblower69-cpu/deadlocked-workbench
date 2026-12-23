// Apply the RAC4 PAL catalog to the current program: function names from
// rac4-decomp config/pal/map.tsv (func_ names, main-image addresses) with a
// 989snd snd_* overlay for the shared sound library. Renames the functions the
// analyzer already found at those PAL addresses.
// @category RAC4
// @author strata

import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import java.io.BufferedReader;
import java.io.FileReader;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Rac4PalCatalogImporter extends GhidraScript {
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
        String sndCat = new java.io.File(sourceFile.getParentFile().getFile(false),
                "shared_989snd_rac4_catalog.tsv").getPath();
        AddressSpace ds = currentProgram.getAddressFactory().getDefaultAddressSpace();
        FunctionManager fm = currentProgram.getFunctionManager();
        Pattern mainRe = Pattern.compile("main:[A-Za-z_.]+:([0-9A-Fa-f]{8}):");
        Map<String, String> addrName = new HashMap<String, String>();

        BufferedReader r = new BufferedReader(new FileReader(mapTsv));
        String line;
        while ((line = r.readLine()) != null) {
            if (line.isEmpty() || line.startsWith("#")) { continue; }
            String[] p = line.split("\t", -1);
            if (p.length < 5) { continue; }
            String name = p[3].trim();
            Matcher m = mainRe.matcher(p[4]);
            if (!name.isEmpty() && m.find()) { addrName.put(m.group(1).toUpperCase(), name); }
        }
        r.close();

        int sndOver = 0;
        try {
            BufferedReader r2 = new BufferedReader(new FileReader(sndCat));
            r2.readLine();
            while ((line = r2.readLine()) != null) {
                String[] p = line.split("\t", -1);
                if (p.length >= 3) {
                    String snd = p[0].trim();
                    String pal = p[2].trim();
                    if (!snd.isEmpty() && pal.startsWith("0x") && !pal.equals("?")) {
                        addrName.put(pal.substring(2).toUpperCase(), snd);
                        sndOver++;
                    }
                }
            }
            r2.close();
        } catch (Exception e) {
            println("989snd overlay skipped: " + e);
        }

        int named = 0, nofunc = 0, badaddr = 0;
        for (Map.Entry<String, String> en : addrName.entrySet()) {
            Address addr;
            try {
                addr = ds.getAddress(Long.parseLong(en.getKey(), 16));
            } catch (Exception e) { badaddr++; continue; }
            Function fn = fm.getFunctionAt(addr);
            if (fn == null) { nofunc++; continue; }
            try {
                fn.setName(en.getValue(), SourceType.IMPORTED);
                named++;
            } catch (Exception e) { nofunc++; }
        }
        println("RAC4 catalog: entries=" + addrName.size() + " named=" + named
                + " nofunc=" + nofunc + " badaddr=" + badaddr + " snd_overlay=" + sndOver);
    }
}