// Craft Anything: turn off Ghidra's slowest whole-program analysis passes before a target is
// analysed. Each runs the decompiler over every function in the program, which can take hours on
// a big game; decompiling a chosen function later works that function out by itself.
//
// With an argument (a seeds file), the program was imported as a raw image we laid out ourselves
// (a classic Mac application): its functions, with our names, are made first, and each call Ghidra
// can't follow by itself (`jsr d16(a5)` through the jump table) is marked to go to its routine.
//@category CraftAnything

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

public class CraftAnythingFastAnalysis extends GhidraScript {
    private static final String[] SLOW = {
        "Decompiler Switch Analysis",
        "Decompiler Parameter ID",
        "Aggressive Instruction Finder",
        "Embedded Media",
    };

    @Override
    public void run() throws Exception {
        Map<String, String> options = getCurrentAnalysisOptionsAndValues(currentProgram);
        for (String name : SLOW) {
            if (options.containsKey(name)) {
                setAnalysisOption(currentProgram, name, "false");
                println("Craft Anything: skipping " + name);
            }
        }
        String[] args = getScriptArgs();
        if (args.length > 0) {
            seed(args[0]);
        }
    }

    private Address at(JsonObject o, String key) {
        JsonElement e = o.get(key);
        if (e == null) return null;
        try {
            return currentProgram.getAddressFactory().getAddress(e.getAsString().replaceFirst("^0x", ""));
        } catch (Exception ex) {
            return null;
        }
    }

    private void seed(String path) throws Exception {
        String text = new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8);
        JsonObject seeds = JsonParser.parseString(text).getAsJsonObject();
        int made = 0;
        int calls = 0;
        JsonArray functions = seeds.getAsJsonArray("functions");
        if (functions != null) {
            for (JsonElement e : functions) {
                if (monitor.isCancelled()) break;
                JsonObject f = e.getAsJsonObject();
                Address a = at(f, "address");
                if (a == null || currentProgram.getMemory().getBlock(a) == null) continue;
                if (currentProgram.getListing().getInstructionAt(a) == null) {
                    new DisassembleCommand(a, null, true).applyTo(currentProgram, monitor);
                }
                String name = f.has("name") ? f.get("name").getAsString() : null;
                if (currentProgram.getFunctionManager().getFunctionAt(a) == null) {
                    if (new CreateFunctionCmd(name, a, null, SourceType.IMPORTED).applyTo(currentProgram, monitor)) made++;
                }
            }
        }
        JsonArray overrides = seeds.getAsJsonArray("calls");
        if (overrides != null) {
            for (JsonElement e : overrides) {
                JsonObject c = e.getAsJsonObject();
                Address from = at(c, "from");
                Address to = at(c, "to");
                if (from == null || to == null || currentProgram.getMemory().getBlock(from) == null) continue;
                if (currentProgram.getListing().getInstructionAt(from) == null) {
                    new DisassembleCommand(from, null, true).applyTo(currentProgram, monitor);
                }
                Reference r = currentProgram.getReferenceManager()
                    .addMemoryReference(from, to, RefType.CALL_OVERRIDE_UNCONDITIONAL, SourceType.IMPORTED, 0);
                currentProgram.getReferenceManager().setPrimary(r, true);
                calls++;
            }
        }
        println("Craft Anything: seeded " + made + " functions and " + calls + " jump-table calls");
    }
}
