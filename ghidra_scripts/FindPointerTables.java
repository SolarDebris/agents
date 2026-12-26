// Finds tables of records that hold function pointers: CLI commands, HTTP routes, protocol
// dispatch, RTOS task lists, driver tables. Works on any architecture, after analysis.
// A table is a run of equally spaced records whose same column always points at code. It is
// reported when another column holds string pointers or distinct small integers (IDs).
// Rows marked NO FUNCTION point at code that analysis missed: create those functions.
// Args: [minRows] [maxRecordWords]   defaults 4 and 16
//@category Firmware
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import java.util.*;

public class FindPointerTables extends GhidraScript {
    private static final int MAX_GAP = 3;
    private int width;
    private boolean big;
    private List<MemoryBlock> blocks = new ArrayList<>();
    private Map<MemoryBlock, byte[]> contents = new HashMap<>();

    private String stringAt(long v) {
        for (MemoryBlock b : blocks) {
            long o = v - b.getStart().getOffset();
            byte[] d = contents.get(b);
            if (o < 0 || o >= d.length) continue;
            int i = (int) o;
            if (i > 0 && d[i - 1] >= 0x20 && d[i - 1] < 0x7f) return null;
            StringBuilder s = new StringBuilder();
            while (i < d.length && d[i] >= 0x20 && d[i] < 0x7f && s.length() < 200) s.append((char) d[i++]);
            return s.length() >= 2 && i < d.length && (d[i] == 0 || s.length() == 200) ? s.toString() : null;
        }
        return null;
    }

    private Function codeAt(long v) {
        if (v == 0) return null;
        try {
            Address a = toAddr(v);
            Function f = getFunctionAt(a);
            // ARM Thumb and MIPS16 pointers carry the instruction set in bit 0.
            return f != null || (v & 1) == 0 ? f : getFunctionAt(toAddr(v & ~1L));
        } catch (Exception e) {
            return null;
        }
    }

    // ELF symbol and relocation tables are also rows of code pointers and small integers.
    private boolean loaderMetadata(long v) {
        Data data = getDataContaining(toAddr(v));
        while (data != null) {
            if (data.getDataType().getName().startsWith("Elf")) return true;
            data = data.getParent();
        }
        return false;
    }

    // A pointer into executable memory where nothing is defined that rules out a function.
    private boolean undefinedCode(long v) {
        if (v == 0) return false;
        for (MemoryBlock b : blocks) {
            long o = v - b.getStart().getOffset();
            if (o < 0 || o >= b.getSize()) continue;
            Address a = b.getStart().add(o & ~1L);
            return b.isExecute() && getFunctionContaining(a) == null && currentProgram.getListing().getDefinedDataContaining(a) == null
                && stringAt(v) == null
                && (getInstructionContaining(a) == null || getInstructionAt(a) != null);
        }
        return false;
    }

    private long word(byte[] d, int w) {
        long v = 0;
        for (int k = 0; k < width; k++) v = (v << 8) | (d[w * width + (big ? k : width - 1 - k)] & 0xff);
        return v;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        int minRows = args.length > 0 ? Integer.decode(args[0]) : 4;
        int maxWords = args.length > 1 ? Integer.decode(args[1]) : 16;
        width = currentProgram.getDefaultPointerSize() == 8 ? 8 : 4;
        big = currentProgram.getLanguage().isBigEndian();
        if (currentProgram.getFunctionManager().getFunctionCount() == 0) {
            println("FindPointerTables: no functions defined. Fix the load and run analysis first.");
            return;
        }
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            if (!b.isInitialized() || b.isOverlay() || !b.getStart().getAddressSpace().isMemorySpace()
                || !b.getStart().getAddressSpace().equals(currentProgram.getAddressFactory().getDefaultAddressSpace())
                || b.getSize() > Integer.MAX_VALUE - 16) continue;
            byte[] d = new byte[(int) b.getSize()];
            b.getBytes(b.getStart(), d);
            blocks.add(b);
            contents.put(b, d);
        }

        int found = 0;
        for (MemoryBlock b : blocks) {
            byte[] d = contents.get(b);
            int lead = (int) ((width - (b.getStart().getOffset() % width)) % width);
            if (lead != 0) d = Arrays.copyOfRange(d, Math.min(lead, d.length), d.length);
            long start = b.getStart().getOffset() + lead;
            int count = d.length / width;
            BitSet code = new BitSet(count);
            for (int w = 0; w < count; w++) {
                if ((w & 0xffff) == 0) monitor.checkCancelled();
                if (codeAt(word(d, w)) != null && !loaderMetadata(start + (long) w * width)) code.set(w);
            }
            BitSet used = new BitSet(count);
            for (int w = code.nextSetBit(0); w >= 0; w = code.nextSetBit(w + 1)) {
                if (used.get(w)) continue;
                int bestRows = 0, bestStride = 0, bestFirst = 0, bestCol = 0;
                boolean bestStrings = false;
                for (int stride = 2; stride <= maxWords; stride++) {
                    int rows = 1;
                    while (true) {
                        int next = w + rows * stride;
                        if (next >= count || used.get(next)) break;
                        // Step over a few missed functions if the table clearly continues after them.
                        int gap = 0;
                        while (gap <= MAX_GAP && next + gap * stride < count && !code.get(next + gap * stride)
                            && !used.get(next + gap * stride)
                            && undefinedCode(word(d, next + gap * stride))) gap++;
                        int resume = next + gap * stride;
                        if (gap > MAX_GAP || resume >= count || !code.get(resume) || used.get(resume)) break;
                        rows += gap;
                        rows++;
                    }
                    if (rows < minRows) continue;
                    // The record may start before the function pointer column.
                    for (int col = w - stride + 1; col < w + stride; col++) {
                        if (col < 0 || col == w || col + (rows - 1) * stride >= count) continue;
                        int strings = 0, small = 0;
                        Set<Long> distinct = new HashSet<>();
                        for (int r = 0; r < rows; r++) {
                            long v = word(d, col + r * stride);
                            distinct.add(v);
                            if (stringAt(v) != null) strings++;
                            else if (v < 0x10000) small++;
                        }
                        // Mostly distinct, so shared help text or flags do not count as keys.
                        boolean varied = distinct.size() * 10 >= rows * 8;
                        boolean s = varied && strings * 10 >= rows * 9;
                        boolean ids = varied && small == rows;
                        if (!s && !ids) continue;
                        if (rows > bestRows && (s || !bestStrings) || s && !bestStrings) {
                            bestRows = rows; bestStride = stride; bestCol = col;
                            bestFirst = Math.min(col, w); bestStrings = s;
                        }
                    }
                }
                if (bestRows == 0) continue;
                found++;
                println(String.format("TABLE 0x%x rows=%d recordSize=0x%x key=%s", start + (long) bestFirst * width,
                    bestRows, bestStride * width, bestStrings ? "string" : "id"));
                for (int r = 0; r < bestRows; r++) {
                    for (int k = 0; k < bestStride; k++) {
                        int at = bestFirst + r * bestStride + k;
                        if (at < count) used.set(at);
                    }
                    long key = word(d, bestCol + r * bestStride);
                    long target = word(d, w + r * bestStride);
                    String name = stringAt(key);
                    println(String.format("  %s -> 0x%x %s", name != null ? "\"" + name + "\"" : "0x" + Long.toHexString(key),
                        target, codeAt(target) != null ? codeAt(target).getName() : "NO FUNCTION"));
                }
            }
        }
        println("FindPointerTables: " + found + " tables");
    }
}
