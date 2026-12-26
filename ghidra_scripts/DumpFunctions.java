// Writes the decompilation of every function to one file. Run as a -postScript.
// Args: <absoluteOutputPath>
//@category Firmware
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.io.*;
public class DumpFunctions extends GhidraScript {
    public void run() throws Exception {
        if (getScriptArgs().length != 1) throw new IllegalArgumentException("args: <absoluteOutputPath>");
        String out = getScriptArgs()[0];
        DecompInterface d = new DecompInterface();
        // Not applied by default when headless; needed to fold read-only data into constants.
        DecompileOptions options = new DecompileOptions();
        options.grabFromProgram(currentProgram);
        d.setOptions(options);
        d.openProgram(currentProgram);
        try (PrintWriter w = new PrintWriter(out)) {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (monitor.isCancelled()) break;
                DecompileResults r = d.decompileFunction(f, 60, monitor);
                w.println("// " + f.getEntryPoint() + " " + f.getName());
                w.println(r.decompileCompleted() ? r.getDecompiledFunction().getC()
                                                 : "// FAILED: " + r.getErrorMessage());
            }
        } finally { d.dispose(); }
    }
}
