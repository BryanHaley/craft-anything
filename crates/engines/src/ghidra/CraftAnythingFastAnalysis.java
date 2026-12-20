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
import ghidra.program.model.lang.Register;
import java.math.BigInteger;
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
    // Whole-program finders and data passes, also off for a cartridge whose functions we give:
    // over a 16 MB Game Boy Advance ROM, mostly graphics, they hadn't finished in 90 minutes.
    // The given functions are still made, and decompiling one works it out by itself.
    private static final String[] WHOLE_PROGRAM = {
        "ASCII Strings",
        "Function Start Search",
        "Function Start Search After Code",
        "Function Start Search After Data",
        "ARM Aggressive Instruction Finder",
        "ARM Constant Reference Analyzer",
        "Create Address Tables",
        "Function ID",
        "Data Reference",
        "Scalar Operand References",
        "Non-Returning Functions - Discovered",
        "Condense Filler Bytes",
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
            JsonObject seeds = JsonParser.parseString(new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8)).getAsJsonObject();
            if (seeds.has("lean") && seeds.get("lean").getAsBoolean()) {
                for (String name : WHOLE_PROGRAM) {
                    if (options.containsKey(name)) {
                        setAnalysisOption(currentProgram, name, "false");
                        println("Craft Anything: skipping " + name);
                    }
                }
            }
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
        // Thumb code (a Game Boy Advance cartridge) decodes as ARM unless Thumb mode is set first.
        Register thumbMode = seeds.has("thumb") && seeds.get("thumb").getAsBoolean() ? currentProgram.getRegister("TMode") : null;
        // Thumb mode is set at every function before any is disassembled: set as each was reached,
        // it conflicted with the instructions an earlier one's disassembly had already made there.
        if (functions != null && thumbMode != null) {
            for (JsonElement e : functions) {
                Address a = at(e.getAsJsonObject(), "address");
                if (a == null || currentProgram.getMemory().getBlock(a) == null) continue;
                try {
                    currentProgram.getProgramContext().setValue(thumbMode, a, a, BigInteger.ONE);
                } catch (Exception ex) {
                    println("Craft Anything: couldn't set Thumb mode at " + a + ": " + ex.getMessage());
                }
            }
        }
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
        // Memory the image doesn't cover but the code uses (a Mac ROM's low memory), uninitialised,
        // made before the labels that go in it.
        JsonArray blocks = seeds.getAsJsonArray("blocks");
        if (blocks != null) {
            for (JsonElement e : blocks) {
                JsonObject b = e.getAsJsonObject();
                Address a = at(b, "address");
                long size = b.has("size") ? b.get("size").getAsLong() : 0;
                if (a == null || size <= 0 || currentProgram.getMemory().getBlock(a) != null) continue;
                try {
                    ghidra.program.model.mem.MemoryBlock block =
                        currentProgram.getMemory().createUninitializedBlock(b.get("name").getAsString(), a, size, false);
                    block.setRead(true);
                    block.setWrite(true);
                    block.setVolatile(true);
                } catch (Exception ex) {
                    println("Craft Anything: couldn't make block " + b + ": " + ex.getMessage());
                }
            }
        }
        int labels = 0;
        JsonArray data = seeds.getAsJsonArray("labels");
        if (data != null) {
            for (JsonElement e : data) {
                if (monitor.isCancelled()) break;
                JsonObject d = e.getAsJsonObject();
                Address a = at(d, "address");
                if (a == null || currentProgram.getMemory().getBlock(a) == null || !d.has("name")) continue;
                createLabel(a, d.get("name").getAsString(), true, SourceType.IMPORTED);
                // A byte, word or long gets that type, so its reads and writes show its name.
                long size = d.has("size") ? d.get("size").getAsLong() : 0;
                try {
                    if (size == 1) createByte(a);
                    else if (size == 2) createWord(a);
                    else if (size == 4) createDWord(a);
                } catch (Exception ignored) {
                    // Something is already defined there: the label is enough.
                }
                labels++;
            }
        }
        println("Craft Anything: seeded " + made + " functions, " + calls + " jump-table calls and " + labels + " labels");
    }
}
