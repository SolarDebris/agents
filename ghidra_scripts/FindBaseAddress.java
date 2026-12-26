// Ranks load addresses for a raw firmware image of any architecture.
// Every aligned word that could be an absolute pointer, and has others near it, votes for the bases at which it
// would land exactly on the start of a string. The true base collects far more votes than
// chance. Import the image raw at any address, without analysis, then run this.
// Uses the program's endianness and pointer size, so import with the right language.
// Tries alignments 0x1000, 0x100 and 0x10 in turn and stops at the first STRONG result, since
// a small header or vector area often leaves the base unaligned. The last line is the verdict:
// a base, a probable base to confirm, or none.
// Args: [alignment]   try only this alignment.
//@category Firmware
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import java.util.*;

public class FindBaseAddress extends GhidraScript {
    private static final int MIN_STRING = 8;
    private static final int NEAR = 4;
    private static final long MAX_VOTES = 20_000_000L;

    private static boolean text(byte b) {
        return (b >= 0x20 && b < 0x7f) || b == '\n' || b == '\r' || b == '\t';
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        long[] aligns = args.length > 0 ? new long[] { Long.decode(args[0]) } : new long[] { 0x1000, 0x100, 0x10 };
        for (long align : aligns) {
            if (align <= 0 || (align & (align - 1)) != 0 || align > 0x1000000) {
                throw new IllegalArgumentException("alignment must be a power of two up to 0x1000000");
            }
        }

        // Largest run of adjoining initialized blocks, so an image already split into code and
        // data blocks is still read whole.
        Address start = null, runStart = null, runEnd = null;
        long size = 0, run = 0;
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            if (!b.isInitialized() || b.isOverlay()) continue;
            if (runEnd == null || !b.getStart().equals(runEnd.next())) { runStart = b.getStart(); run = 0; }
            runEnd = b.getEnd();
            run += b.getSize();
            if (run > size) { size = run; start = runStart; }
        }
        if (start == null || size > Integer.MAX_VALUE - 16) {
            throw new IllegalStateException("need one initialized region smaller than 2 GB");
        }
        byte[] data = new byte[(int) size];
        currentProgram.getMemory().getBytes(start, data);

        // Offsets of NUL-terminated strings.
        List<Integer> strings = new ArrayList<>();
        for (int i = 0; i < data.length;) {
            if (!text(data[i])) { i++; continue; }
            int s = i;
            while (i < data.length && text(data[i])) i++;
            if (i - s >= MIN_STRING && i < data.length && data[i] == 0) strings.add(s);
        }

        // Distinct aligned words.
        int width = currentProgram.getDefaultPointerSize() == 8 ? 8 : 4;
        boolean big = currentProgram.getLanguage().isBigEndian();
        long limit = width == 4 ? 0x100000000L : Long.MAX_VALUE;
        long[] words = new long[data.length / width];
        for (int w = 0; w < words.length; w++) {
            long v = 0;
            for (int k = 0; k < width; k++) {
                v = (v << 8) | (data[w * width + (big ? k : width - 1 - k)] & 0xff);
            }
            words[w] = v;
        }
        // Real pointers sit near other pointers into the same image. Instructions that look like
        // pointers, such as MIPS addiu, mostly do not.
        long[] near = new long[words.length];
        int m = 0;
        for (int w = 0; w < words.length; w++) {
            if (words[w] <= 0xfff) continue;
            for (int k = Math.max(0, w - NEAR); k <= Math.min(words.length - 1, w + NEAR); k++) {
                if (words[k] != words[w] && Math.abs(words[k] - words[w]) < data.length) {
                    near[m++] = words[w];
                    break;
                }
            }
        }
        words = Arrays.stream(near, 0, m).sorted().distinct().toArray();
        println(String.format("FindBaseAddress: %d bytes, %d strings, %d candidate pointers",
            data.length, strings.size(), words.length));
        if (strings.size() < 20) {
            println("FindBaseAddress: too few strings to vote. If entropy is high the image is encrypted or"
                + " compressed. If it is just small, use its vector table: the base plus the offset of"
                + " the reset code equals the reset vector.");
            return;
        }

        // A base that stays first at every alignment, well clear of the next, is usually right even
        // below the STRONG margin. Code that looks like pointers can prop up the runner-up.
        Set<Long> leaders = new HashSet<>();
        boolean clear = true;
        for (long align : aligns) {
            if (vote(align, words, strings, data.length, limit)) return;
            leaders.add(leader);
            clear &= leaderMargin >= 2 && leaderHits >= 100;
        }
        if (clear && leaders.size() == 1) {
            println(String.format("FindBaseAddress: VERDICT probable base 0x%x. Confirm it before use: load"
                + " there, analyze, and check that code references land on the starts of strings.", leader));
            return;
        }
        println("FindBaseAddress: VERDICT no trustworthy base. Do not use the values above. Check the"
            + " processor and endianness, strip headers, split the image, or decompress it.");
    }

    private long leader = -1, leaderHits;
    private double leaderMargin;

    private boolean vote(long align, long[] words, List<Integer> strings, int length, long limit) throws Exception {
        println(String.format("FindBaseAddress: alignment 0x%x", align));
        leader = -1; leaderHits = 0; leaderMargin = 0;
        // Sample strings so the number of votes stays bounded, then rescore with all of them.
        List<Integer> sample = new ArrayList<>(strings);
        Collections.shuffle(sample, new Random(1));
        long keep = Math.max(20, MAX_VOTES * align / Math.max(1, words.length));
        if (sample.size() > keep) sample = sample.subList(0, (int) keep);

        Map<Long, List<Integer>> byLow = new HashMap<>();
        for (int s : sample) byLow.computeIfAbsent(s & (align - 1), x -> new ArrayList<>()).add(s);
        long[] votes = new long[(int) MAX_VOTES];
        int n = 0;
        for (long p : words) {
            monitor.checkCancelled();
            List<Integer> hits = byLow.get(p & (align - 1));
            if (hits == null) continue;
            for (int s : hits) {
                long base = p - s;
                if (base >= 0 && base <= limit - length && n < votes.length) votes[n++] = base;
            }
        }
        Arrays.sort(votes, 0, n);
        List<long[]> ranked = new ArrayList<>();
        for (int i = 0; i < n;) {
            int j = i;
            while (j < n && votes[j] == votes[i]) j++;
            ranked.add(new long[] { votes[i], j - i });
            i = j;
        }
        ranked.sort((a, b) -> Long.compare(b[1], a[1]));
        if (ranked.isEmpty()) {
            println("FindBaseAddress: no candidates");
            return false;
        }

        List<long[]> top = new ArrayList<>();
        for (long[] c : ranked.subList(0, Math.min(20, ranked.size()))) {
            long hits = 0;
            for (int s : strings) if (Arrays.binarySearch(words, c[0] + s) >= 0) hits++;
            top.add(new long[] { c[0], hits });
        }
        top.sort((a, b) -> Long.compare(b[1], a[1]));
        for (long[] c : top.subList(0, Math.min(5, top.size()))) {
            println(String.format("FindBaseAddress: base 0x%x  %d strings referenced (%.1f%%)",
                c[0], c[1], 100.0 * c[1] / strings.size()));
        }
        double margin = top.size() > 1 ? (double) top.get(0)[1] / Math.max(1, top.get(1)[1]) : 99;
        leader = top.get(0)[0]; leaderHits = top.get(0)[1]; leaderMargin = margin;
        boolean strong = margin >= 3 && top.get(0)[1] >= 20;
        println(String.format("FindBaseAddress: best is %.1fx the runner-up: %s", margin, strong ? "STRONG" : "WEAK"));
        if (strong) println(String.format("FindBaseAddress: VERDICT base 0x%x", top.get(0)[0]));
        return strong;
    }
}
