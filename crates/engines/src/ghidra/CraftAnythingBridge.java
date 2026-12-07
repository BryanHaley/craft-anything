// Craft Anything headless bridge for Ghidra (our own clean-room implementation).
//
// Run as a Ghidra post-script: analyzeHeadless ... -postScript CraftAnythingBridge.java <descriptor>
//
// It opens a loopback TCP socket, writes {"host","port"} to the endpoint file named in the
// descriptor, accepts exactly one client, and answers newline-delimited JSON requests. Every
// request must carry the run token from the descriptor; the token is compared in constant time.
// The saved analysis is opened -readOnly: a function made on demand (code the analysis never made a
// function, e.g. reached only through tables of pointers) lives in memory for this run and is never
// saved. This file names no third-party product and copies no code.
//
// Protocol:
//   request:  {"id":<int>,"token":"<hex>","method":"<name>","params":{...}}
//   response: {"id":<int>,"ok":true,"result":<json>} | {"id":<int>,"ok":false,"error":{"code","message"}}
//
// Methods: ping, shutdown, native_functions_list, native_function_address, native_function_pseudocode,
// symbols_apply (names, structs, types and locals, applied in memory for this run).
//
//@category CraftAnything

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TimeoutTaskMonitor;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.LongLongDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.ShortDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.listing.Data;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;

public class CraftAnythingBridge extends GhidraScript {

    /** How long making a function on demand may take before the bridge gives up. */
    private static final long CREATE_SECONDS = 60;

    private String token = "";
    /** Entry points of the functions this run made on demand. */
    private final Set<Address> made = new HashSet<>();
    private DecompInterface decompiler;

    // RISC-V CSRs Ghidra 12.1's processor files label at the wrong number, with the number the
    // RISC-V privileged spec gives each. Its RV32 and RV64 .pspec files start the supervisor group at
    // sstatus (0x100) and give each next name the next number, but leave out the unused 0x101, so
    // `sie` (0x104) read as `stvec`; mcycle and minstret sit at 0xa00/0xa02 for 0xb00/0xb02. The
    // last three have no label at all (xv6's timer set-up read `DAT_csreg_030a` for menvcfg).
    private static final String[][] RISCV_CSRS = {
        {"sedeleg", "0x102"}, {"sideleg", "0x103"}, {"sie", "0x104"}, {"stvec", "0x105"},
        {"scounteren", "0x106"}, {"mcycle", "0xb00"}, {"minstret", "0xb02"},
        {"senvcfg", "0x10a"}, {"stimecmp", "0x14d"}, {"menvcfg", "0x30a"},
    };

    // Put the misplaced CSR labels where the spec has them, for this session (the saved analysis
    // is read-only, so an analysis made before this fix gets it too).
    private void fixRiscvCsrNames() {
        if (!currentProgram.getLanguage().getProcessor().toString().equalsIgnoreCase("RISCV")) {
            return;
        }
        int tx = currentProgram.startTransaction("Craft Anything: RISC-V CSR names");
        int moved = 0;
        try {
            ghidra.program.model.symbol.SymbolTable table = currentProgram.getSymbolTable();
            for (String[] csr : RISCV_CSRS) {
                Address right = currentProgram.getAddressFactory().getAddress("csreg:" + csr[1]);
                if (right == null) {
                    continue;
                }
                for (Symbol old : table.getGlobalSymbols(csr[0])) {
                    if (old.getAddress().getAddressSpace().getName().equals("csreg") && !old.getAddress().equals(right)) {
                        old.delete();
                    }
                }
                if (table.getGlobalSymbols(csr[0]).isEmpty()) {
                    table.createLabel(right, csr[0], SourceType.IMPORTED).setPrimary();
                    moved++;
                }
            }
        } catch (Exception e) {
            println("Craft Anything: couldn't correct the RISC-V CSR names: " + e.getMessage());
        } finally {
            currentProgram.endTransaction(tx, true);
        }
        println("Craft Anything: moved " + moved + " RISC-V CSR names to their numbers");
    }

    // The calling convention we add to a 64-bit RISC-V program.
    private static final String RV64_CONVENTION = "craft_rv64";

    // Ghidra 12.1's RISC-V compiler spec says integer arguments and results in a0-a7 are
    // zero-extended to 64 bits; RV64's calling convention sign-extends a 32-bit int. So an `int`
    // a function returns could never be negative to the decompiler, and every `if (r < 0)` after a
    // call went as unreachable: xv6's fetchstr lost `blt a0, zero` after copyinstr, sys_pipe its
    // cleanup when pipealloc fails. The program gets a copy of the spec's default convention with
    // those registers extended by type (`inttype`: an int is sign-extended, an unsigned one zero-
    // extended), and every function on the default convention moves to it, for this session.
    private void signExtendRv64Integers() {
        if (!currentProgram.getLanguage().getProcessor().toString().equalsIgnoreCase("RISCV")
            || currentProgram.getDefaultPointerSize() != 8) {
            return;
        }
        ghidra.program.model.lang.PrototypeModel standard = currentProgram.getCompilerSpec().getDefaultCallingConvention();
        if (standard == null) {
            return;
        }
        String spec;
        try {
            spec = new String(Files.readAllBytes(Paths.get(currentProgram.getCompilerSpec().getCompilerSpecDescription().getSource())), StandardCharsets.UTF_8);
        } catch (Exception e) {
            println("Craft Anything: couldn't read the RISC-V compiler spec: " + e.getMessage());
            return;
        }
        int start = spec.indexOf("<prototype name=\"" + standard.getName() + "\"");
        int end = start < 0 ? -1 : spec.indexOf("</prototype>", start);
        if (end < 0) {
            println("Craft Anything: no " + standard.getName() + " prototype in the RISC-V compiler spec");
            return;
        }
        String proto = spec.substring(start, end + "</prototype>".length())
            .replace("name=\"" + standard.getName() + "\"", "name=\"" + RV64_CONVENTION + "\"")
            .replace("extension=\"zero\"", "extension=\"inttype\"");
        int tx = currentProgram.startTransaction("Craft Anything: RV64 integer extension");
        int moved = 0;
        try {
            new ghidra.program.database.SpecExtension(currentProgram).addReplaceCompilerSpecExtension(proto, monitor);
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                String now = f.getCallingConventionName();
                if (standard.getName().equals(now) || Function.UNKNOWN_CALLING_CONVENTION_STRING.equals(now)
                    || Function.DEFAULT_CALLING_CONVENTION_STRING.equals(now)) {
                    f.setCallingConvention(RV64_CONVENTION);
                    moved++;
                }
            }
        } catch (Exception e) {
            println("Craft Anything: couldn't sign-extend RV64 integer results: " + e.getMessage());
        } finally {
            currentProgram.endTransaction(tx, true);
        }
        println("Craft Anything: " + moved + " function(s) now sign-extend 32-bit integers in a0-a7");
    }

    // The most device-memory blocks made for one program, and the size each is rounded to.
    private static final int MAX_DEVICE_BLOCKS = 64;
    private static final long DEVICE_PAGE = 0x1000;

    // Code that stores to fixed addresses no part of the file covers is talking to devices (xv6's
    // UART at 0x10000000). With no memory block there, the decompiler treats them as plain memory
    // and drops a store that a later one overwrites: uartinit's seven stores read as four, the
    // divisor-latch write among the lost. Each referenced page outside every block becomes an
    // uninitialised volatile block, for this session, so every access stays in the pseudo-C.
    private void markDeviceMemoryVolatile() {
        ghidra.program.model.mem.Memory memory = currentProgram.getMemory();
        ghidra.program.model.address.AddressSpace ram = currentProgram.getAddressFactory().getDefaultAddressSpace();
        java.util.TreeSet<Long> pages = new java.util.TreeSet<>();
        ghidra.program.model.address.AddressIterator targets =
            currentProgram.getReferenceManager().getReferenceDestinationIterator(new ghidra.program.model.address.AddressSet(ram.getMinAddress(), ram.getMaxAddress()), true);
        while (targets.hasNext() && pages.size() <= MAX_DEVICE_BLOCKS * 4) {
            Address a = targets.next();
            if (!memory.contains(a)) {
                pages.add(a.getOffset() & ~(DEVICE_PAGE - 1));
            }
        }
        if (pages.isEmpty()) {
            return;
        }
        int tx = currentProgram.startTransaction("Craft Anything: device memory");
        int made = 0;
        try {
            // Runs of neighbouring pages make one block each.
            Long start = null;
            long end = 0;
            java.util.List<long[]> runs = new java.util.ArrayList<>();
            for (long p : pages) {
                if (start != null && p == end) {
                    end = p + DEVICE_PAGE;
                    continue;
                }
                if (start != null) {
                    runs.add(new long[] {start, end});
                }
                start = p;
                end = p + DEVICE_PAGE;
            }
            runs.add(new long[] {start, end});
            for (long[] run : runs) {
                if (made >= MAX_DEVICE_BLOCKS) {
                    break;
                }
                Address from = ram.getAddress(run[0]);
                long size = run[1] - run[0];
                // Never over memory the file has (a run that touches it is left out).
                if (memory.intersects(from, from.add(size - 1))) {
                    continue;
                }
                try {
                    MemoryBlock block = memory.createUninitializedBlock("device_" + Long.toHexString(run[0]), from, size, false);
                    block.setRead(true);
                    block.setWrite(true);
                    block.setVolatile(true);
                    made++;
                } catch (Exception e) {
                    println("Craft Anything: couldn't mark " + from + " as device memory: " + e.getMessage());
                }
            }
        } finally {
            currentProgram.endTransaction(tx, true);
        }
        println("Craft Anything: marked " + made + " device memory range(s) volatile");
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("CraftAnythingBridge: missing descriptor path");
            return;
        }
        String descriptorText = new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8);
        this.token = jsonString(descriptorText, "token");
        String endpointPath = jsonString(descriptorText, "endpoint_path");

        fixRiscvCsrNames();
        markDeviceMemoryVolatile();
        signExtendRv64Integers();
        decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);

        // Loopback only; port chosen by the OS.
        ServerSocket server = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        try {
            int port = server.getLocalPort();
            writeEndpoint(endpointPath, port);
            server.setSoTimeout(300000); // never block forever waiting for the one client
            Socket client = server.accept();
            serve(client);
        } finally {
            server.close();
            if (decompiler != null) {
                decompiler.dispose();
            }
        }
    }

    private void serve(Socket client) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(client.getInputStream(), StandardCharsets.UTF_8));
        BufferedWriter out = new BufferedWriter(new OutputStreamWriter(client.getOutputStream(), StandardCharsets.UTF_8));
        String line;
        while ((line = in.readLine()) != null) {
            if (line.trim().isEmpty()) {
                continue;
            }
            long id = jsonLong(line, "id", 0);
            String reqToken = jsonString(line, "token");
            String method = jsonString(line, "method");
            if (!tokensMatch(reqToken, this.token)) {
                writeError(out, id, "bad_input", "bad token");
                break; // close on a bad token
            }
            if ("shutdown".equals(method)) {
                writeResult(out, id, "{\"shutdown\":true,\"temporary_project\":true}");
                break;
            }
            try {
                String result = dispatch(method, line);
                if (result == null) {
                    writeError(out, id, "not_found", "no such item");
                } else {
                    writeResult(out, id, result);
                }
            } catch (NotFound e) {
                writeError(out, id, "not_found", e.getMessage());
            } catch (Exception e) {
                writeError(out, id, "bridge_error", safe(e.getMessage()));
            }
        }
        client.close();
    }

    /** A lookup that found nothing; the message says why. */
    private static final class NotFound extends Exception {
        NotFound(String why) {
            super(why);
        }
    }

    private String dispatch(String method, String line) throws NotFound {
        if ("ping".equals(method)) {
            return "{\"name\":\"CraftAnything bridge\",\"provider\":{\"id\":\"ghidra\",\"version\":\""
                + jsonEscape(ghidra.framework.Application.getApplicationVersion())
                + "\"},\"read_only\":true,\"analysed\":true,\"analysis_cut_short\":false,\"target\":{\"name\":\""
                + jsonEscape(currentProgram.getName()) + "\",\"image_base\":\"0x"
                + Long.toHexString(currentProgram.getImageBase().getAddressableWordOffset()) + "\",\"unit_size\":"
                + currentProgram.getAddressFactory().getDefaultAddressSpace().getAddressableUnitSize() + "}}";
        }
        if ("native_functions_list".equals(method)) {
            StringBuilder sb = new StringBuilder("{\"functions\":[");
            FunctionManager fm = currentProgram.getFunctionManager();
            boolean first = true;
            for (Function f : fm.getFunctions(true)) {
                if (!first) sb.append(",");
                first = false;
                sb.append("{\"name\":\"").append(jsonEscape(f.getName())).append("\",\"address\":\"0x")
                  .append(f.getEntryPoint().toString()).append("\"}");
            }
            sb.append("]}");
            return sb.toString();
        }
        if ("native_function_address".equals(method)) {
            String name = jsonString(line, "function");
            Function f = findByName(name);
            if (f == null) return null;
            return "{\"name\":\"" + jsonEscape(f.getName()) + "\",\"address\":\"0x" + f.getEntryPoint().toString() + "\"}";
        }
        if ("symbols_apply".equals(method)) {
            return applySymbols(line);
        }
        if ("native_function_disassemble".equals(method)) {
            // The instructions of the function at (or containing) an address, as Ghidra decodes
            // them: for code the built-in decoder doesn't read (RISC-V and others).
            Function f = resolveFunction(line);
            if (f == null) {
                Address a = addressOf(jsonString(line, "address"));
                if (a == null) return null;
                f = createFunctionAt(a);
                made.add(f.getEntryPoint());
            }
            StringBuilder sb = new StringBuilder("{\"name\":\"" + jsonEscape(f.getName()) + "\",\"address\":\"0x" + f.getEntryPoint().toString() + "\",\"instructions\":[");
            // The fast analysis leaves code undisassembled (the decompiler decodes bytes itself), so
            // a function's body may hold no instructions: decode from its entry, following the flow.
            ghidra.program.model.address.AddressSetView body = f.getBody();
            if (!currentProgram.getListing().getInstructions(body, true).hasNext()) {
                int tx = currentProgram.startTransaction("Craft Anything: disassemble");
                try {
                    DisassembleCommand cmd = new DisassembleCommand(f.getEntryPoint(), null, true);
                    cmd.applyTo(currentProgram, monitor);
                    ghidra.program.model.address.AddressSetView done = cmd.getDisassembledAddressSet();
                    if (done != null && !done.isEmpty()) body = done;
                } finally {
                    currentProgram.endTransaction(tx, true);
                }
            }
            ghidra.program.model.listing.InstructionIterator it = currentProgram.getListing().getInstructions(body, true);
            int count = 0;
            while (it.hasNext() && count < 20000) {
                ghidra.program.model.listing.Instruction insn = it.next();
                if (count > 0) sb.append(",");
                StringBuilder bytes = new StringBuilder();
                try {
                    for (byte b : insn.getBytes()) bytes.append(String.format("%02x", b & 0xff));
                } catch (Exception ex) {
                    // Bytes that can't be read are left out; the instruction text is still there.
                }
                Symbol label = currentProgram.getSymbolTable().getPrimarySymbol(insn.getAddress());
                sb.append("{\"address\":\"0x").append(Long.toHexString(insn.getAddress().getAddressableWordOffset()))
                  .append("\",\"bytes\":\"").append(bytes)
                  .append("\",\"text\":\"").append(jsonEscape(insn.toString())).append("\"");
                if (label != null && !insn.getAddress().equals(f.getEntryPoint())) {
                    sb.append(",\"label\":\"").append(jsonEscape(label.getName())).append("\"");
                }
                sb.append("}");
                count++;
            }
            sb.append("],\"truncated\":").append(it.hasNext()).append("}");
            return sb.toString();
        }
        if ("native_references_to".equals(method)) {
            // Who refers to an address, from Ghidra's references: for code the built-in decoder
            // doesn't read. The fast analysis leaves much code undecoded, so the first ask
            // disassembles every function and lets the analyzers act on what changed (operand and
            // constant references, such as an auipc + addi pair to a string), within a time limit.
            // A name finds its symbol in any address space (AVR keeps RAM apart from code, where
            // an ELF address like 0x800649 means nothing); the address is the fallback.
            Address a = null;
            String name = jsonString(line, "name");
            if (name != null && !name.isEmpty()) {
                for (Symbol s : currentProgram.getSymbolTable().getGlobalSymbols(name)) {
                    a = s.getAddress();
                    break;
                }
            }
            if (a == null) a = addressOf(jsonString(line, "address"));
            if (a == null) return null;
            ensureReferences(line);
            StringBuilder sb = new StringBuilder("{\"address\":\"0x" + Long.toHexString(a.getAddressableWordOffset())
                + "\",\"engine_address\":\"" + jsonEscape(a.toString(true)) + "\",\"references\":[");
            ghidra.program.model.symbol.ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(a);
            int count = 0;
            java.util.Set<Address> seen = new java.util.HashSet<>();
            while (it.hasNext() && count < 5000) {
                ghidra.program.model.symbol.Reference r = it.next();
                Address from = r.getFromAddress();
                // An external-symbol entry isn't a use of the address (a real firmware's `card`
                // had one "from" 0).
                if (r.getReferenceType() == ghidra.program.model.symbol.RefType.EXTERNAL_REF) continue;
                if (!seen.add(from)) continue;
                if (count > 0) sb.append(",");
                sb.append("{\"from\":\"0x").append(Long.toHexString(from.getAddressableWordOffset()))
                  .append("\",\"type\":\"").append(jsonEscape(r.getReferenceType().getName()))
                  .append("\",\"call\":").append(r.getReferenceType().isCall())
                  .append(",\"data\":").append(r.getReferenceType().isData());
                Function f = currentProgram.getFunctionManager().getFunctionContaining(from);
                if (f != null) {
                    sb.append(",\"function\":\"").append(jsonEscape(f.getName()))
                      .append("\",\"function_address\":\"0x").append(Long.toHexString(f.getEntryPoint().getAddressableWordOffset())).append("\"");
                }
                sb.append("}");
                count++;
            }
            boolean more = it.hasNext();
            // Ghidra's analysis doesn't make every reference: AVR keeps RAM in its own address
            // space, and on a real firmware one of three sts to a RAM global had none. With no
            // references, or for an address outside the code space, read the instructions'
            // operands too: an address operand that is this address, or, outside the code space, a
            // number operand equal to its offset. Each instruction counts once.
            boolean dataSpace = !a.getAddressSpace().equals(currentProgram.getAddressFactory().getDefaultAddressSpace());
            boolean scanned = false;
            int found = count;
            if (count == 0 || dataSpace) {
                scanned = true;
                ghidra.program.model.listing.InstructionIterator ins = currentProgram.getListing().getInstructions(true);
                while (ins.hasNext() && count < 5000) {
                    ghidra.program.model.listing.Instruction insn = ins.next();
                    for (int op = 0; op < insn.getNumOperands(); op++) {
                        boolean hit = false;
                        for (Object o : insn.getOpObjects(op)) {
                            if (o instanceof Address && a.equals(o)) hit = true;
                            if (dataSpace && o instanceof ghidra.program.model.scalar.Scalar
                                && ((ghidra.program.model.scalar.Scalar) o).getUnsignedValue() == a.getOffset()) hit = true;
                        }
                        if (!hit) continue;
                        ghidra.program.model.symbol.RefType rt = insn.getOperandRefType(op);
                        Address from = insn.getAddress();
                        if (!seen.add(from)) break;
                        if (count > 0) sb.append(",");
                        sb.append("{\"from\":\"0x").append(Long.toHexString(from.getAddressableWordOffset()))
                          .append("\",\"type\":\"").append(jsonEscape(rt == null ? "DATA" : rt.getName()))
                          .append("\",\"call\":false,\"data\":true,\"operand\":true");
                        Function f = currentProgram.getFunctionManager().getFunctionContaining(from);
                        if (f != null) {
                            sb.append(",\"function\":\"").append(jsonEscape(f.getName()))
                              .append("\",\"function_address\":\"0x").append(Long.toHexString(f.getEntryPoint().getAddressableWordOffset())).append("\"");
                        }
                        sb.append("}");
                        count++;
                        break;
                    }
                }
                more = ins.hasNext() && count >= 5000;
            }
            sb.append("],\"truncated\":").append(more)
              .append(",\"operand_scan\":").append(scanned)
              .append(",\"from_operands\":").append(count - found)
              .append(",\"instructions\":").append(currentProgram.getListing().getNumInstructions())
              .append(",\"functions\":").append(currentProgram.getFunctionManager().getFunctionCount())
              .append(",\"analysis_cut_short\":").append(referencesCutShort).append("}");
            return sb.toString();
        }
        if ("native_function_pseudocode".equals(method)) {
            Function f = resolveFunction(line);
            if (f == null) {
                Address a = addressOf(jsonString(line, "address"));
                if (a == null) return null;
                f = createFunctionAt(a);
                made.add(f.getEntryPoint());
            }
            boundJumpTables(f);
            DecompileResults results = decompiler.decompileFunction(f, 0, monitor);
            String c = results != null && results.getDecompiledFunction() != null
                ? results.getDecompiledFunction().getC() : null;
            if (c == null) {
                throw new IllegalStateException("the decompiler gave no result: " + safe(results == null ? null : results.getErrorMessage()));
            }
            String sig = results.getDecompiledFunction().getSignature();
            // Our RV64 convention is the spec's own with one fix; its name says nothing to a reader.
            c = c.replace(" " + RV64_CONVENTION + " ", " ");
            sig = sig == null ? null : sig.replace(" " + RV64_CONVENTION + " ", " ");
            return "{\"name\":\"" + jsonEscape(f.getName()) + "\",\"address\":\"0x" + f.getEntryPoint().toString()
                + "\",\"signature\":\"" + jsonEscape(sig == null ? "" : sig) + "\",\"pseudocode\":\"" + jsonEscape(c)
                + "\",\"created\":" + made.contains(f.getEntryPoint()) + "}";
        }
        return null;
    }

    // What has been worked out about the program, told to this run's analysis so what uses it
    // decompiles with it: names, structs, the types at addresses, names of locals. In memory only
    // (the saved analysis is read-only); Craft Anything sends it again on each start.
    // What earlier calls applied, so a name, type or local missing from the next call (the person
    // cleared it) is put back as the analysis had it.
    private final Set<Address> namedHere = new HashSet<>();
    private final Set<Address> typedHere = new HashSet<>();
    private final Map<String, String[]> renamedHere = new HashMap<>();

    private String applySymbols(String line) {
        JsonObject params = JsonParser.parseString(line).getAsJsonObject().getAsJsonObject("params");
        if (params == null) params = new JsonObject();
        int names = 0, structs = 0, types = 0, locals = 0, cleared = 0;
        List<String> errors = new ArrayList<>();
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        Map<String, DataType> defined = new HashMap<>();
        int tx = currentProgram.startTransaction("Craft Anything: names and types");
        try {
            for (JsonElement e : items(params, "structs")) {
                JsonObject s = e.getAsJsonObject();
                String name = text(s, "name");
                try {
                    StructureDataType st = new StructureDataType(name, s.get("size").getAsInt());
                    for (JsonElement fe : items(s, "fields")) {
                        JsonObject f = fe.getAsJsonObject();
                        DataType dt = typeNamed(text(f, "type"), defined, dtm);
                        int count = f.has("count") ? f.get("count").getAsInt() : 1;
                        if (count > 1) dt = new ArrayDataType(dt, count, dt.getLength());
                        st.replaceAtOffset(f.get("offset").getAsInt(), dt, dt.getLength(), text(f, "name"), null);
                    }
                    defined.put(name, dtm.addDataType(st, DataTypeConflictHandler.REPLACE_HANDLER));
                    structs++;
                } catch (Exception ex) {
                    errors.add("struct " + name + ": " + safe(ex.getMessage()));
                }
            }
            FunctionManager fm = currentProgram.getFunctionManager();
            Set<Address> wantNames = new HashSet<>();
            for (JsonElement e : items(params, "names")) {
                Address a = addressOf(text(e.getAsJsonObject(), "address"));
                if (a != null) wantNames.add(a);
            }
            for (Address a : new ArrayList<>(namedHere)) {
                if (wantNames.contains(a)) continue;
                try {
                    Function f = fm.getFunctionAt(a);
                    if (f != null) {
                        f.setName(null, SourceType.DEFAULT);
                    } else {
                        for (Symbol sym : currentProgram.getSymbolTable().getSymbols(a)) {
                            if (sym.getSource() == SourceType.USER_DEFINED) sym.delete();
                        }
                    }
                    cleared++;
                } catch (Exception ex) {
                    errors.add("clearing the name at 0x" + a + ": " + safe(ex.getMessage()));
                }
                namedHere.remove(a);
            }
            for (JsonElement e : items(params, "names")) {
                JsonObject n = e.getAsJsonObject();
                String name = text(n, "name");
                try {
                    Address a = addressOf(text(n, "address"));
                    if (a == null) throw new IllegalArgumentException("no such address");
                    Function f = fm.getFunctionAt(a);
                    if (f != null) {
                        f.setName(name, SourceType.USER_DEFINED);
                    } else {
                        currentProgram.getSymbolTable().createLabel(a, name, SourceType.USER_DEFINED).setPrimary();
                    }
                    namedHere.add(a);
                    names++;
                } catch (Exception ex) {
                    errors.add("name " + name + ": " + safe(ex.getMessage()));
                }
            }
            Set<Address> wantTypes = new HashSet<>();
            for (JsonElement e : items(params, "types")) {
                Address a = addressOf(text(e.getAsJsonObject(), "address"));
                if (a != null) wantTypes.add(a);
            }
            for (Address a : new ArrayList<>(typedHere)) {
                if (wantTypes.contains(a)) continue;
                Data d = currentProgram.getListing().getDataAt(a);
                if (d != null) {
                    currentProgram.getListing().clearCodeUnits(a, a.add(Math.max(1, d.getLength()) - 1), false);
                    cleared++;
                }
                typedHere.remove(a);
            }
            for (JsonElement e : items(params, "types")) {
                JsonObject t = e.getAsJsonObject();
                String type = text(t, "type");
                try {
                    Address a = addressOf(text(t, "address"));
                    if (a == null) throw new IllegalArgumentException("no such address");
                    DataType dt = typeNamed(type, defined, dtm);
                    currentProgram.getListing().clearCodeUnits(a, a.add(Math.max(1, dt.getLength()) - 1), false);
                    currentProgram.getListing().createData(a, dt);
                    typedHere.add(a);
                    types++;
                } catch (Exception ex) {
                    errors.add("type " + type + " at " + text(t, "address") + ": " + safe(ex.getMessage()));
                }
            }
            Set<String> wantLocals = new HashSet<>();
            for (JsonElement e : items(params, "locals")) {
                JsonObject l = e.getAsJsonObject();
                wantLocals.add(text(l, "function") + "|" + text(l, "from"));
            }
            for (String key : new ArrayList<>(renamedHere.keySet())) {
                if (wantLocals.contains(key)) continue;
                String[] was = renamedHere.remove(key);
                try {
                    Address a = addressOf(was[0]);
                    Function f = a == null ? null : fm.getFunctionContaining(a);
                    HighSymbol hs = f == null ? null : localNamed(f, was[2]);
                    if (hs != null) {
                        HighFunctionDBUtil.updateDBVariable(hs, was[1], null, SourceType.USER_DEFINED);
                        cleared++;
                    }
                } catch (Exception ex) {
                    errors.add("putting back local " + was[1] + ": " + safe(ex.getMessage()));
                }
            }
            for (JsonElement e : items(params, "locals")) {
                JsonObject l = e.getAsJsonObject();
                String from = text(l, "from");
                String key = text(l, "function") + "|" + from;
                String[] before = renamedHere.get(key);
                if (before != null && before[2].equals(text(l, "to"))) {
                    locals++;
                    continue;
                }
                try {
                    Address a = addressOf(text(l, "function"));
                    Function f = a == null ? null : fm.getFunctionContaining(a);
                    if (f == null) throw new IllegalArgumentException("no function there");
                    // Renamed before to another name: that one is what the decompiler shows now.
                    HighSymbol found = localNamed(f, before != null ? before[2] : from);
                    if (found == null) throw new IllegalArgumentException("no local named " + from);
                    HighFunctionDBUtil.updateDBVariable(found, text(l, "to"), null, SourceType.USER_DEFINED);
                    renamedHere.put(key, new String[] {text(l, "function"), from, text(l, "to")});
                    locals++;
                } catch (Exception ex) {
                    errors.add("local " + from + ": " + safe(ex.getMessage()));
                }
            }
        } finally {
            currentProgram.endTransaction(tx, true);
        }
        decompiler.flushCache();
        StringBuilder sb = new StringBuilder("{\"names\":").append(names).append(",\"structs\":").append(structs)
            .append(",\"types\":").append(types).append(",\"locals\":").append(locals).append(",\"cleared\":").append(cleared)
            .append(",\"errors\":[");
        for (int i = 0; i < errors.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append("\"").append(jsonEscape(errors.get(i))).append("\"");
        }
        return sb.append("]}").toString();
    }

    private HighSymbol localNamed(Function f, String name) {
        DecompileResults r = decompiler.decompileFunction(f, 60, monitor);
        HighFunction hf = r == null ? null : r.getHighFunction();
        if (hf == null) throw new IllegalStateException("the decompiler gave no result");
        for (java.util.Iterator<HighSymbol> it = hf.getLocalSymbolMap().getSymbols(); it.hasNext(); ) {
            HighSymbol hs = it.next();
            if (name.equals(hs.getName())) return hs;
        }
        return null;
    }

    private static JsonArray items(JsonObject o, String key) {
        return o.has(key) && o.get(key).isJsonArray() ? o.getAsJsonArray(key) : new JsonArray();
    }

    private static String text(JsonObject o, String key) {
        return o.has(key) && !o.get(key).isJsonNull() ? o.get(key).getAsString() : "";
    }

    // A basic type by our name, a struct defined in this call, or one the program already has.
    private static DataType typeNamed(String name, Map<String, DataType> defined, DataTypeManager dtm) {
        switch (name) {
            case "byte": return ByteDataType.dataType;
            case "char": return CharDataType.dataType;
            case "short": return ShortDataType.dataType;
            case "int": return IntegerDataType.dataType;
            case "long": return LongLongDataType.dataType;
            case "float": return FloatDataType.dataType;
            case "double": return DoubleDataType.dataType;
            case "pointer": return PointerDataType.dataType;
            default:
                DataType d = defined.get(name);
                if (d == null) d = dtm.getDataType("/" + name);
                if (d == null) throw new IllegalArgumentException("unknown type " + name);
                return d;
        }
    }

    private boolean referencesReady = false;
    private boolean referencesCutShort = false;
    private static final int REFERENCE_SECONDS = 600;

    // Disassemble every function and run the analyzers on what that changed, once per run, in
    // memory (the saved analysis is read-only). A time limit cuts it short, which is reported.
    // `entries`: the functions Craft Anything knows from the program's symbols, in Ghidra's
    // addresses. Ghidra makes no function where nothing it follows calls (an AVR interrupt
    // handler, reached from the vector table; a static initializer), so the code there, and every
    // reference it makes, was missing; these are disassembled and made functions first.
    private void ensureReferences(String line) {
        if (referencesReady) return;
        referencesReady = true;
        TimeoutTaskMonitor limit = TimeoutTaskMonitor.timeoutIn(REFERENCE_SECONDS, TimeUnit.SECONDS, monitor);
        int tx = currentProgram.startTransaction("Craft Anything: references");
        try {
            ghidra.program.model.address.AddressSet entries = new ghidra.program.model.address.AddressSet();
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (!currentProgram.getListing().getInstructions(f.getBody(), true).hasNext()) entries.add(f.getEntryPoint());
            }
            java.util.List<Address> known = new ArrayList<>();
            java.util.List<Address[]> ranges = new ArrayList<>();
            try {
                JsonObject params = JsonParser.parseString(line).getAsJsonObject().getAsJsonObject("params");
                JsonArray list = params == null ? null : params.getAsJsonArray("entries");
                if (list != null) {
                    for (JsonElement e : list) {
                        // [start, end] from the symbol table, or a bare start.
                        JsonArray pair = e.isJsonArray() ? e.getAsJsonArray() : null;
                        Address a = addressOf(pair != null ? pair.get(0).getAsString() : e.getAsString());
                        Address end = pair != null && pair.size() > 1 ? addressOf(pair.get(1).getAsString()) : null;
                        if (a != null && end != null && a.compareTo(end) < 0) ranges.add(new Address[] {a, end});
                        MemoryBlock block = a == null ? null : currentProgram.getMemory().getBlock(a);
                        if (block == null || !block.isExecute() || !block.isInitialized()) continue;
                        if (currentProgram.getListing().getInstructionAt(a) == null) entries.add(a);
                        if (currentProgram.getFunctionManager().getFunctionAt(a) == null) known.add(a);
                    }
                }
            } catch (Exception e) {
                // Without the list, only Ghidra's own functions are filled in.
            }
            if (!entries.isEmpty()) new DisassembleCommand(entries, null, true).applyTo(currentProgram, limit);
            // Inside each symbol's range, code reached only through a computed jump (an AVR
            // interrupt handler's switch) is still undecoded: decode each gap, as a linear
            // disassembler does, so the references made there are seen.
            ghidra.program.model.listing.Listing listing = currentProgram.getListing();
            for (Address[] r : ranges) {
                Address at = r[0];
                int tries = 0;
                while (at != null && at.compareTo(r[1]) < 0 && !limit.isCancelled() && tries < 100000) {
                    tries++;
                    ghidra.program.model.listing.CodeUnit cu = listing.getCodeUnitAt(at);
                    boolean undecoded = cu == null || (cu instanceof Data && !((Data) cu).isDefined());
                    if (undecoded) {
                        new DisassembleCommand(at, null, true).applyTo(currentProgram, limit);
                        cu = listing.getCodeUnitAt(at);
                        if (cu == null || (cu instanceof Data && !((Data) cu).isDefined())) {
                            at = at.next();
                            continue;
                        }
                    }
                    at = cu.getMaxAddress().next();
                }
            }
            for (Address a : known) {
                if (limit.isCancelled()) break;
                if (currentProgram.getListing().getInstructionAt(a) != null) new CreateFunctionCmd(a).applyTo(currentProgram, limit);
            }
            ghidra.app.plugin.core.analysis.AutoAnalysisManager mgr = ghidra.app.plugin.core.analysis.AutoAnalysisManager.getAnalysisManager(currentProgram);
            mgr.reAnalyzeAll(null);
            mgr.startAnalysis(limit);
        } catch (Exception e) {
            referencesCutShort = true;
        } finally {
            currentProgram.endTransaction(tx, true);
        }
        if (limit.didTimeout()) referencesCutShort = true;
    }

    private Function resolveFunction(String line) {
        Address a = addressOf(jsonString(line, "address"));
        if (a != null) {
            Function f = currentProgram.getFunctionManager().getFunctionContaining(a);
            if (f != null) return f;
        }
        String name = jsonString(line, "function");
        return findByName(name);
    }

    private Address addressOf(String addr) {
        if (addr == null || addr.isEmpty()) return null;
        try {
            return currentProgram.getAddressFactory().getAddress(addr.replaceFirst("^0x", ""));
        } catch (Exception e) {
            return null;
        }
    }

    // The quick analysis never made a function here (e.g. code reached only through tables of
    // pointers): disassemble from the address and make one, bounded in time. In memory only.
    private Function createFunctionAt(Address a) throws NotFound {
        MemoryBlock block = currentProgram.getMemory().getBlock(a);
        if (block == null || !block.isExecute() || !block.isInitialized()) {
            throw new NotFound("the address is not in executable memory");
        }
        TimeoutTaskMonitor limit = TimeoutTaskMonitor.timeoutIn(CREATE_SECONDS, TimeUnit.SECONDS, monitor);
        int tx = currentProgram.startTransaction("Craft Anything: function on demand");
        Function f = null;
        try {
            if (currentProgram.getListing().getInstructionAt(a) == null) {
                new DisassembleCommand(a, null, true).applyTo(currentProgram, limit);
            }
            if (currentProgram.getListing().getInstructionAt(a) == null) {
                throw new NotFound(limit.didTimeout() ? "disassembling took longer than " + CREATE_SECONDS + " seconds"
                    : "Ghidra could not disassemble code at this address");
            }
            CreateFunctionCmd cmd = new CreateFunctionCmd(a);
            if (cmd.applyTo(currentProgram, limit)) f = cmd.getFunction();
            if (f == null) {
                throw new NotFound(limit.didTimeout() ? "making a function took longer than " + CREATE_SECONDS + " seconds"
                    : "Ghidra could not make a function at this address (" + safe(cmd.getStatusMsg()) + ")");
            }
            return f;
        } finally {
            currentProgram.endTransaction(tx, f != null);
        }
    }

    // A jump on a byte through a table of 32-bit offsets with no bounds check (`movzx` a byte,
    // `lea` the table, `movsxd` an entry, `add`, `jmp reg`; Rust's async state machines do this):
    // the decompiler can't tell where the table ends, reads 256 entries, follows the ones that land
    // inside other functions and the decompile grows without end (#1715). Give it the table's real
    // targets, the way a person overrides a switch, before decompiling. Guarded tables only get
    // their targets added, so the code behind them joins the body and its own tables are found.
    // In memory for this run, like a function made on demand.
    private void boundJumpTables(Function f) {
        TimeoutTaskMonitor limit = TimeoutTaskMonitor.timeoutIn(CREATE_SECONDS, TimeUnit.SECONDS, monitor);
        Listing listing = currentProgram.getListing();
        Set<Address> seen = new HashSet<>();
        int tx = currentProgram.startTransaction("Craft Anything: bound jump tables");
        boolean done = false;
        try {
            // Each round can add code with more tables in it; a few rounds cover real functions.
            for (int round = 0; round < 16 && !limit.isCancelled(); round++) {
                boolean grew = false;
                // Collected first: disassembling the targets changes the listing being walked.
                List<Instruction> jumps = new ArrayList<>();
                for (Instruction i : listing.getInstructions(f.getBody(), true)) {
                    FlowType flow = i.getFlowType();
                    if (flow.isComputed() && flow.isJump() && !flow.isConditional() && (i.getOperandType(0) & OperandType.REGISTER) != 0
                        && seen.add(i.getAddress())) {
                        jumps.add(i);
                    }
                }
                for (Instruction jmp : jumps) {
                    if (limit.isCancelled()) break;
                    Dispatch d = dispatchBefore(jmp);
                    if (d == null) continue;
                    List<Address> targets = tableTargets(f, jmp.getAddress(), d.table);
                    if (targets.isEmpty()) continue;
                    for (Address t : targets) {
                        jmp.addOperandReference(0, t, RefType.COMPUTED_JUMP, SourceType.USER_DEFINED);
                        if (listing.getInstructionAt(t) == null) {
                            new DisassembleCommand(t, null, true).applyTo(currentProgram, limit);
                        }
                    }
                    if (!d.guarded) {
                        new JumpTable(jmp.getAddress(), new ArrayList<>(targets), true, 0).writeOverride(f);
                        println("Craft Anything: bounded the jump table at " + jmp.getAddress() + " to " + targets.size() + " entries");
                    }
                    grew = true;
                }
                if (!grew) break;
                CreateFunctionCmd.fixupFunctionBody(currentProgram, f, limit);
            }
            done = true;
        } catch (Exception e) {
            // Best effort: everything is undone and the decompile goes ahead as it would have.
            println("Craft Anything: couldn't bound the jump tables in " + f.getName() + ": " + safe(e.getMessage()));
        } finally {
            currentProgram.endTransaction(tx, done);
        }
    }

    /** A table dispatch: the table's address, and whether a bounds check or mask comes before it. */
    private static final class Dispatch {
        final Address table;
        final boolean guarded;

        Dispatch(Address table, boolean guarded) {
            this.table = table;
            this.guarded = guarded;
        }
    }

    // Walks back from `jmp reg` to the `movsxd [base + index*4]`, the `lea` that sets `base` to the
    // table and the `movzx` of a byte into `index`, then two instructions further. A guard bounds
    // that index: an `and` of it, or a `cmp` of it (or of the byte it was loaded from) followed by a
    // conditional jump. Other instructions in between, other conditional jumps too, aren't guards.
    private Dispatch dispatchBefore(Instruction jmp) {
        Listing listing = currentProgram.getListing();
        Register base = null;
        Register index = null;
        Address table = null;
        String loadedFrom = null;
        boolean jumpAfter = false;
        boolean guarded = false;
        int further = -1;
        Instruction i = jmp;
        for (int n = 0; n < 20 && further != 0; n++) {
            if (further > 0) further--;
            i = listing.getInstructionBefore(i.getAddress());
            if (i == null) break;
            FlowType flow = i.getFlowType();
            if (flow.isCall() || flow.isTerminal() || (flow.isJump() && !flow.isConditional())) break;
            if (flow.isConditional()) {
                jumpAfter = true;
                continue;
            }
            String m = i.getMnemonicString();
            if (base == null) {
                if ("MOVSXD".equals(m) && i.toString().contains("*0x4]")) {
                    List<Register> regs = new ArrayList<>();
                    for (Object o : i.getOpObjects(1)) {
                        if (o instanceof Register r) regs.add(r.getBaseRegister());
                    }
                    if (regs.size() != 2) return null;
                    base = regs.get(0);
                    index = regs.get(1);
                }
                continue;
            }
            Register written = i.getRegister(0) == null ? null : i.getRegister(0).getBaseRegister();
            if (table == null && "LEA".equals(m) && base.equals(written)) {
                table = leaTarget(i);
                if (table == null) return null;
            } else if (loadedFrom == null) {
                if (("AND".equals(m) || ("CMP".equals(m) && jumpAfter)) && index.equals(written)) guarded = true;
                if ("MOVZX".equals(m) && index.equals(written) && i.toString().contains("byte ptr")) loadedFrom = i.getDefaultOperandRepresentation(1);
            } else if ("CMP".equals(m) && jumpAfter && loadedFrom.equals(i.getDefaultOperandRepresentation(0))) {
                guarded = true;
            }
            if (table != null && loadedFrom != null && further < 0) further = 2;
        }
        return table != null && loadedFrom != null ? new Dispatch(table, guarded) : null;
    }

    // The table's targets: an entry is the target's offset from the table. The table ends where
    // another one starts (an address a `lea` in this function, or anything else, refers to) or at
    // the first entry whose target isn't the start of an instruction in this function.
    private List<Address> tableTargets(Function f, Address jmp, Address table) {
        List<Address> targets = new ArrayList<>();
        Sweep s = sweep(f, jmp);
        if (s == null) return targets;
        Address end = s.tables.higher(table);
        for (int k = 0; k < 256; k++) {
            try {
                Address at = table.add(4L * k);
                if ((end != null && at.compareTo(end) >= 0) || (k > 0 && currentProgram.getReferenceManager().hasReferencesTo(at))) break;
                Address t = table.add(currentProgram.getMemory().getInt(at));
                if (!s.starts.contains(t)) break;
                targets.add(t);
            } catch (Exception e) {
                break;
            }
        }
        return targets;
    }

    /** What a linear pass over one function's bytes found: where instructions start, what `lea`s point at. */
    private static final class Sweep {
        final Set<Address> starts = new HashSet<>();
        final TreeSet<Address> tables = new TreeSet<>();
    }

    /** Sweeps by the start of the stretch they cover, for this run. */
    private final Map<Address, Sweep> sweeps = new HashMap<>();

    // The code after an unguarded table is reached only through it, so the analysis never
    // disassembled it and nothing marks where the next table starts. Decode the function's whole
    // stretch in a row, in memory only: its `.pdata` entry on Windows, else up to the next function.
    private Sweep sweep(Function f, Address jmp) {
        Address[] range = pdataRange(jmp);
        if (range == null) {
            MemoryBlock block = currentProgram.getMemory().getBlock(f.getEntryPoint());
            if (block == null) return null;
            FunctionIterator next = currentProgram.getFunctionManager().getFunctions(f.getEntryPoint().next(), true);
            Address hi = next.hasNext() ? next.next().getEntryPoint() : block.getEnd();
            range = new Address[] {f.getEntryPoint(), hi};
        }
        Sweep s = sweeps.get(range[0]);
        if (s != null) return s;
        s = new Sweep();
        PseudoDisassembler decoder = new PseudoDisassembler(currentProgram);
        Address a = range[0];
        try {
            for (int n = 0; n < SWEEP_INSTRUCTIONS && a.compareTo(range[1]) < 0; n++) {
                PseudoInstruction i;
                try {
                    i = decoder.disassemble(a);
                } catch (Exception e) {
                    i = null;
                }
                if (i == null) {
                    a = a.add(1);
                    continue;
                }
                s.starts.add(a);
                Address t = "LEA".equals(i.getMnemonicString()) ? leaTarget(i) : null;
                if (t != null) s.tables.add(t);
                a = a.add(i.getLength());
            }
        } catch (Exception e) {
            // Ran off the end of the address space: keep what was found.
        }
        sweeps.put(range[0], s);
        return s;
    }

    /** The instructions one sweep decodes at most (a function that big is very rare). */
    private static final int SWEEP_INSTRUCTIONS = 1 << 20;

    // The x64 exception table (`.pdata`: begin, end and unwind RVAs) holds every function's extent.
    private Address[] pdataRange(Address at) {
        MemoryBlock pdata = currentProgram.getMemory().getBlock(".pdata");
        if (pdata == null || !pdata.isInitialized()) return null;
        Address base = currentProgram.getImageBase();
        try {
            for (long off = 0; off + 12 <= pdata.getSize(); off += 12) {
                Address begin = base.add(Integer.toUnsignedLong(currentProgram.getMemory().getInt(pdata.getStart().add(off))));
                Address end = base.add(Integer.toUnsignedLong(currentProgram.getMemory().getInt(pdata.getStart().add(off + 4))));
                if (begin.compareTo(at) <= 0 && at.compareTo(end) < 0) return new Address[] {begin, end};
            }
        } catch (Exception e) {
            return null;
        }
        return null;
    }

    // Where a `lea` with a fixed address (`[rip + x]`) points.
    private Address leaTarget(Instruction i) {
        for (Reference r : i.getReferencesFrom()) {
            if (r.isMemoryReference() && !r.getReferenceType().isFlow()) return r.getToAddress();
        }
        Object[] op = i.getOpObjects(1);
        if (op.length != 1) return null;
        if (op[0] instanceof Address a) return a;
        if (op[0] instanceof Scalar s && i.toString().contains("[0x")) return toAddr(s.getUnsignedValue());
        return null;
    }

    private Function findByName(String name) {
        if (name == null || name.isEmpty()) return null;
        List<Function> fs = getGlobalFunctions(name);
        return fs.isEmpty() ? null : fs.get(0);
    }

    // ---- tiny JSON helpers (we control both ends; no external JSON library needed) ----

    private static void writeResult(BufferedWriter out, long id, String resultJson) throws Exception {
        out.write("{\"id\":" + id + ",\"ok\":true,\"result\":" + resultJson + "}\n");
        out.flush();
    }

    private static void writeError(BufferedWriter out, long id, String code, String message) throws Exception {
        out.write("{\"id\":" + id + ",\"ok\":false,\"error\":{\"code\":\"" + code + "\",\"message\":\"" + jsonEscape(message) + "\"}}\n");
        out.flush();
    }

    private static boolean tokensMatch(String a, String b) {
        if (a == null || b == null) return false;
        byte[] x = a.getBytes(StandardCharsets.UTF_8);
        byte[] y = b.getBytes(StandardCharsets.UTF_8);
        if (x.length != y.length) return false;
        int diff = 0;
        for (int i = 0; i < x.length; i++) diff |= (x[i] ^ y[i]);
        return diff == 0;
    }

    private static void writeEndpoint(String path, int port) throws Exception {
        String json = "{\"host\":\"127.0.0.1\",\"port\":" + port + "}";
        Path target = Paths.get(path);
        Path partial = Paths.get(path + ".part");
        Files.write(partial, json.getBytes(StandardCharsets.UTF_8));
        Files.move(partial, target, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }

    // Minimal, forgiving extractors for the flat request objects we send.
    private static String jsonString(String json, String key) {
        String needle = "\"" + key + "\"";
        int k = json.indexOf(needle);
        if (k < 0) return "";
        int colon = json.indexOf(':', k + needle.length());
        if (colon < 0) return "";
        int i = colon + 1;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) i++;
        if (i >= json.length() || json.charAt(i) != '"') return "";
        i++;
        StringBuilder sb = new StringBuilder();
        while (i < json.length()) {
            char c = json.charAt(i);
            if (c == '\\' && i + 1 < json.length()) {
                char n = json.charAt(i + 1);
                switch (n) {
                    case 'n': sb.append('\n'); break;
                    case 't': sb.append('\t'); break;
                    case 'r': sb.append('\r'); break;
                    default: sb.append(n); break;
                }
                i += 2;
                continue;
            }
            if (c == '"') break;
            sb.append(c);
            i++;
        }
        return sb.toString();
    }

    private static long jsonLong(String json, String key, long dflt) {
        String needle = "\"" + key + "\"";
        int k = json.indexOf(needle);
        if (k < 0) return dflt;
        int colon = json.indexOf(':', k + needle.length());
        if (colon < 0) return dflt;
        int i = colon + 1;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) i++;
        int start = i;
        while (i < json.length() && (Character.isDigit(json.charAt(i)) || json.charAt(i) == '-')) i++;
        try {
            return Long.parseLong(json.substring(start, i));
        } catch (Exception e) {
            return dflt;
        }
    }

    private static String jsonEscape(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }
}
