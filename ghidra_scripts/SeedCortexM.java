// Prepares a raw Cortex-M image for analysis. Run as a -preScript.
// Ghidra's BinaryLoader does not read the vector table, so without this a raw
// image is analysed "successfully" with zero functions.
// Args: <vectorTableAddr> <vectorCount> [<ramStart> <ramSize>]   e.g. 0x08004000 64 0x20000000 0x5000
//@category Firmware
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import java.math.BigInteger;

public class SeedCortexM extends GhidraScript {
    private void block(String name, long start, long size, boolean isVolatile) {
        try {
            MemoryBlock b = currentProgram.getMemory()
                .createUninitializedBlock(name, toAddr(start), size, false);
            b.setPermissions(true, true, false);
            b.setVolatile(isVolatile);
        } catch (Exception e) {
            println("SeedCortexM: block " + name + " not created: " + e.getMessage());
        }
    }

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        if (a.length != 2 && a.length != 4) {
            throw new IllegalArgumentException("args: <vectorTableAddr> <vectorCount> [<ramStart> <ramSize>]");
        }
        long table = Long.decode(a[0]);
        int count = Integer.decode(a[1]);
        if (a.length == 4) block("RAM", Long.decode(a[2]), Long.decode(a[3]), false);
        block("PERIPH", 0x40000000L, 0x20000000L, true);
        block("PPB", 0xE0000000L, 0x100000L, true);

        // Raw images import writable, which stops the decompiler folding literal pools
        // and strings into constants.
        MemoryBlock image = currentProgram.getMemory().getBlock(toAddr(table));
        if (image == null) throw new IllegalArgumentException("no memory at vector table address " + a[0]);
        image.setPermissions(true, false, true);

        long sp = getInt(toAddr(table)) & 0xffffffffL;
        println(String.format("SeedCortexM: initial SP 0x%08x", sp));
        Register tmode = currentProgram.getRegister("TMode");
        int good = 0, bad = 0;
        for (int i = 1; i < count; i++) {
            long v = getInt(toAddr(table + 4L * i)) & 0xffffffffL;
            if (v == 0 || v == 0xffffffffL) continue;
            Address t = toAddr(v & ~1L);
            MemoryBlock b = currentProgram.getMemory().getBlock(t);
            if ((v & 1) == 0 || b == null || !b.isInitialized()) {
                println(String.format("SeedCortexM: vector %d = 0x%08x is not Thumb code in this image", i, v));
                bad++;
                continue;
            }
            good++;
            if (getFunctionAt(t) != null) continue;
            currentProgram.getProgramContext().setValue(tmode, t, t, BigInteger.ONE);
            disassemble(t);
            Function f = createFunction(t, i == 1 ? "Reset_Handler" : "vector_" + i);
            if (f == null) println("SeedCortexM: could not create a function at " + t);
        }
        println("SeedCortexM: " + good + " vectors in image, " + bad + " outside it");
        if (bad > good) println("SeedCortexM: WARNING most vectors miss the image: base or table address is probably wrong");
    }
}
