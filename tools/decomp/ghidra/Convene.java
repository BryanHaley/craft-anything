// Give each function the calling convention and parameters read from the machine code, then
// decompile those asked for.  args: conventions.txt, entries.txt, out folder
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.*;
import java.util.*;

public class Convene extends GhidraScript {
    public void run() throws Exception {
        String[] a = getScriptArgs();
        int set = 0, failed = 0;
        for (String line : Files.readAllLines(Path.of(a[0]))) {
            String[] w = line.trim().split(" ");           // entry convention parameters varargs
            Address at = toAddr(Long.parseLong(w[0], 16));
            Function f = getFunctionAt(at);
            if (f == null) f = createFunction(at, null);
            if (f == null || !f.getName().startsWith("FUN_")) continue;
            int n = Integer.parseInt(w[2]);
            boolean same = f.getParameterCount() == n && w[1].equals(f.getCallingConventionName());
            try {
                if (!same) {
                    List<Variable> ps = new ArrayList<>();
                    for (int i = 0; i < n; i++) {
                        DataType t = i < f.getParameterCount() ? f.getParameter(i).getDataType() : Undefined4DataType.dataType;
                        ps.add(new ParameterImpl("param_" + (i + 1), t.getLength() == 4 ? t : Undefined4DataType.dataType, currentProgram));
                    }
                    f.updateFunction(w[1], null, ps, Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED);
                    set++;
                }
                if (w[3].equals("1")) f.setVarArgs(true);
            } catch (Exception e) { failed++; }
        }
        println("SET " + set + " failed " + failed);
        DecompInterface d = new DecompInterface();
        DecompileOptions o = new DecompileOptions();
        d.setOptions(o);
        d.openProgram(currentProgram);
        int done = 0;
        for (String e : Files.readString(Path.of(a[1])).trim().split("\\s+")) {
            Function f = getFunctionAt(toAddr(Long.parseLong(e, 16)));
            if (f == null) continue;
            DecompileResults r = d.decompileFunction(f, 60, monitor);
            if (r.getDecompiledFunction() == null) continue;
            Files.writeString(Path.of(a[2], e + ".c"), r.getDecompiledFunction().getC());
            done++;
        }
        println("DONE " + done);
    }
}
