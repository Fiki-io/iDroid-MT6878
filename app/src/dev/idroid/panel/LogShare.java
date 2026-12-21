// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.app.Activity;
import android.content.ClipData;
import android.content.Context;
import android.content.Intent;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * The logs, for a problem's report: one ZIP archive, shared with what the user picks (the
 * settings' "share the logs", SettingsActivity), through LogProvider. In it: this device and
 * app (SettingsActivity.device), what files/ holds, ikernel's log and those of the GPU's host
 * and the firmware's preparation, the debugging files beside them, this app's logcat and iOS's
 * crash reports. A log is its last LOG_TAIL bytes: ikernel's grows for as long as iOS runs.
 */
final class LogShare {
    private static final long LOG_TAIL = 16L << 20, LOGCAT_TAIL = 4L << 20, CRASH_TAIL = 1L << 20;
    private static final int CRASH_REPORTS = 30;
    private static final String[] LOGS = {"ikernel.log", "gpu-host.log", "gpu-probe.log", "fwprep.log", "fwprep-job.log", "fwprep-registry.log"};
    private static final String[] SETTINGS = {"ikernel.args", "ikernel.run", "gpu-host.args"};
    private static final String[] CRASH_DIRS = {
        "root/private/var/mobile/Library/Logs/CrashReporter", "root/private/var/root/Library/Logs/CrashReporter",
    };

    private LogShare() {}

    /** Writes the archive (on a thread of the caller's: it reads megabytes) and returns it. */
    static File collect(Context c) throws IOException {
        return archive(LogProvider.dir(c), out -> {
            File home = Kernel.home(c);
            text(out, "summary.txt", buildSummary(home));
            text(out, "device.txt", "Collected " + new Date() + "\n\n" + SettingsActivity.device(c)
                    + "- Saved IPv4 default route: " + NetworkSummary.ipv4(new File(home, "network-v4"))
                    + "\n\n" + listing(home));
            for (String name : LOGS) tail(out, name, new File(home, name), LOG_TAIL);
            for (String name : SETTINGS) tail(out, name, new File(home, name), LOG_TAIL);
            tail(out, PREVIOUS, new File(home, PREVIOUS), PREVIOUS_BYTES);
            logcat(out);
            for (String d : CRASH_DIRS) crashReports(out, new File(home, d));
        });
    }

    // A short, human-readable summary with all key GPU/memory metrics (full logs stay in the ZIP).
    static String excerpt(Context c) {
        File home = Kernel.home(c);
        return SettingsActivity.device(c) + "\n" + buildSummary(home);
    }

    /** Builds a compact (~15-line) summary of the latest gpu-host.log and ikernel.log metrics. */
    static String buildSummary(File home) {
        StringBuilder out = new StringBuilder("=== iDroid Ringkasan ===\n");
        String gpuHead = readHead(new File(home, "gpu-host.log"), 256 << 10);
        String gpuTail = readTail(new File(home, "gpu-host.log"), 2 << 20);
        String kern = readTail(new File(home, "ikernel.log"), 512 << 10);
        if (gpuTail.isEmpty() && gpuHead.isEmpty()) {
            out.append("GPU: gpu-host.log kosong / belum ada\n");
        } else {
            String ahb = lastLineOr(gpuTail, gpuHead, "imported range (1024 MiB)");
            String surfImp = lastLineOr(gpuTail, gpuHead, "imported range (256 MiB)");
            String surfAlias = lastLineOr(gpuTail, gpuHead, "alias hit for IOSurface");
            String surfZc = lastLineOr(gpuTail, gpuHead, "enabling zero-copy IOSurface views");
            String compFin = lastLineOr(gpuTail, gpuHead, "compute-finish:");
            String cohMode = lastLineOr(gpuTail, gpuHead, "coherence-mode:");
            String vkDev = lastLineOr(gpuTail, gpuHead, "metal2vulkan: device:");
            String vkExts = lastLineOr(gpuTail, gpuHead, "metal2vulkan: vk-exts:");
            String shadowDiag = lastLineOr(gpuTail, gpuHead, "shadow-diag:");
            String surfAhb = lastLineOr(gpuTail, gpuHead, "surf-ram: AHB");
            String disp = lastLineOr(gpuTail, gpuHead, "gpu-host: the display:");
            String hint = lastLineOr(gpuTail, gpuHead, "the frame hint:");
            String blkHeap = lastLineOr(gpuTail, gpuHead, "peak-block: src=heap");
            String blkRead = lastLineOr(gpuTail, gpuHead, "peak-block: src=read");
            String blkBufW = lastLineOr(gpuTail, gpuHead, "peak-block: src=bufw");
            String blkBufR = lastLineOr(gpuTail, gpuHead, "peak-block: src=bufr");
            String blkBuf = lastLineOr(gpuTail, gpuHead, "peak-block: src=buf ");
            String surfRam = lastLineOr(gpuTail, gpuHead, "surf-ram:");
            String blk = lastLineOr(gpuTail, gpuHead, "16m-block:");
            String pass = lastLineOr(gpuTail, gpuHead, "passes over ");
            String flush = lastLineOr(gpuTail, gpuHead, "large-flush:");
            String flushSplit = lastLineOr(gpuTail, gpuHead, "coherence-split:");
            String settle = lastLineOr(gpuTail, gpuHead, "large-settle:");
            String peakFlush = lastLineOr(gpuTail, gpuHead, "peak-flush:");
            String peakSettle = lastLineOr(gpuTail, gpuHead, "peak-settle:");
            String pipesDiag = lastLineOr(gpuTail, gpuHead, "rt-diag pipelines:");
            String handlersDiag = lastLineOr(gpuTail, gpuHead, "rt-diag completed handlers");
            String counts = lastLineOr(gpuTail, gpuHead, "degradation counts:");
            int planeRef = countOccurrences(gpuTail, "plane-layout refused:");
            if (planeRef == 0 && !gpuHead.equals(gpuTail)) {
                planeRef = countOccurrences(gpuHead, "plane-layout refused:");
            }
            String planeWhy = lastLineOr(gpuTail, gpuHead, "plane-layout refused:");

            if (ahb != null) out.append("BAR2: ").append(trimPrefix(ahb, "ahb-region:")).append('\n');
            if (surfAhb != null) out.append("SurfAHB: ").append(trimPrefix(surfAhb, "surf-ram:")).append('\n');
            if (surfImp != null) out.append("SurfImp: ").append(trimPrefix(surfImp, "ahb-region:")).append('\n');
            if (surfAlias != null) out.append("SurfAlias: ").append(trimPrefix(surfAlias, "ahb-region:")).append('\n');
            if (surfZc != null) out.append("SurfZC: ").append(trimPrefix(surfZc, "ahb-region:")).append('\n');
            if (compFin != null) out.append("ComputeFin: ").append(trimPrefix(compFin, "compute-finish:")).append('\n');
            if (cohMode != null) out.append("CohMode: ").append(trimPrefix(cohMode, "coherence-mode:")).append('\n');
            if (vkDev != null) out.append("VkDev: ").append(trimPrefix(vkDev, "metal2vulkan: device:")).append('\n');
            if (vkExts != null) out.append("VkExts: ").append(trimPrefix(vkExts, "metal2vulkan: vk-exts:")).append('\n');
            if (shadowDiag != null) out.append("ShadowDiag: ").append(trimPrefix(shadowDiag, "shadow-diag:")).append('\n');
            if (disp != null) out.append("Display: ").append(trimPrefix(disp, "the display:")).append('\n');
            if (hint != null) out.append("Frame: ").append(trimPrefix(hint, "the frame hint:")).append('\n');
            if (blkHeap != null) out.append("BlkHeap: ").append(trimPrefix(blkHeap, "peak-block:")).append('\n');
            if (blkRead != null) out.append("BlkRead: ").append(trimPrefix(blkRead, "peak-block:")).append('\n');
            if (blkBufW != null) out.append("BlkBufW: ").append(trimPrefix(blkBufW, "peak-block:")).append('\n');
            if (blkBufR != null) out.append("BlkBufR: ").append(trimPrefix(blkBufR, "peak-block:")).append('\n');
            if (blkBufW == null && blkBufR == null && blkBuf != null)
                out.append("BlkBuf: ").append(trimPrefix(blkBuf, "peak-block:")).append('\n');
            if (blkHeap == null && blkRead == null && blkBufW == null && blkBufR == null && blkBuf == null && blk != null)
                out.append("BAR2-block: ").append(trimPrefix(blk, "16m-block:")).append('\n');
            if (surfRam != null) out.append("SurfRam: ").append(trimPrefix(surfRam, "surf-ram:")).append('\n');
            if (pass != null) out.append("Pass: ").append(trimPrefix(pass, "passes over ")).append('\n');
            if (peakFlush != null) out.append("PeakFlush: ").append(trimPrefix(peakFlush, "peak-flush:")).append('\n');
            else if (flush != null) out.append("FlushLog: ").append(trimPrefix(flush, "large-flush:")).append('\n');
            if (flushSplit != null) out.append("FlushSplit: ").append(trimPrefix(flushSplit, "coherence-split:")).append('\n');
            if (peakSettle != null) out.append("PeakSettle: ").append(trimPrefix(peakSettle, "peak-settle:")).append('\n');
            else if (settle != null) out.append("SettleLog: ").append(trimPrefix(settle, "large-settle:")).append('\n');
            if (pipesDiag != null) out.append("Pipelines: ").append(trimPrefix(pipesDiag, "rt-diag pipelines:")).append('\n');
            if (handlersDiag != null) out.append("Handlers: ").append(trimPrefix(handlersDiag, "rt-diag completed handlers")).append('\n');
            out.append("PlaneRefused: ").append(planeRef).append('\n');
            if (planeWhy != null) out.append("PlaneWhy: ").append(trimPrefix(planeWhy, "plane-layout refused:")).append('\n');

            if (counts != null) {
                long fBytes = metric(counts, "rt-shared-flushed-bytes");
                long fNs = metric(counts, "rt-shared-flush-ns");
                long fCalls = Math.max(0, metric(counts, "rt-shared-flushes"));
                long iBytes = metric(counts, "rt-shared-invalidated-bytes");
                long iNs = metric(counts, "rt-shared-invalidate-ns");
                long iCalls = Math.max(0, metric(counts, "rt-shared-invalidates"));
                long fuN = Math.max(0, metric(counts, "rt-first-use-variant-waits"));
                long fuNs = Math.max(0, metric(counts, "rt-first-use-variant-wait-ns"));
                long fuMax = Math.max(0, metric(counts, "rt-first-use-variant-wait-max-ns"));
                long ufN = Math.max(0, metric(counts, "rt-first-use-unfinished-waits"));
                long ufNs = Math.max(0, metric(counts, "rt-first-use-unfinished-wait-ns"));
                long ufMax = Math.max(0, metric(counts, "rt-first-use-unfinished-wait-max-ns"));
                long pcBytes = Math.max(0, metric(counts, "rt-pipeline-cache-bytes-most"));
                long pcRep = Math.max(0, metric(counts, "rt-pipeline-caches-replaced"));
                long pcSkipW = Math.max(0, metric(counts, "rt-pipeline-cache-writes-skipped"));
                long pcSkipL = Math.max(0, metric(counts, "rt-pipeline-cache-looks-skipped"));
                long overN = Math.max(0, metric(counts, "rt-over-copies"));
                long overB = Math.max(0, metric(counts, "rt-over-copy-bytes"));
                long homeMoves = Math.max(0, metric(counts, "rt-home-moves"));
                long barriers = Math.max(0, metric(counts, "rt-submit-barriers"));
                long fills = Math.max(0, metric(counts, "rt-fills-cache-view"));
                long fillKib = Math.max(0, metric(counts, "rt-fills-cache-view-kib"));
                long fillNs = Math.max(0, metric(counts, "rt-fills-cache-view-cpu-ns"));
                long dls = Math.max(0, metric(counts, "rt-downloads-cache-view"));
                long dlKib = Math.max(0, metric(counts, "rt-downloads-cache-view-kib"));
                long dlNs = Math.max(0, metric(counts, "rt-downloads-cache-view-cpu-ns"));
                long surfRef = Math.max(0, metric(counts, "rt-shape-in-place-refused-no-import"));
                long pipeNs = Math.max(0, metric(counts, "rt-pipeline-creation-ns"));
                long makeNs = Math.max(0, metric(counts, "rt-render-content-make-ns"));
                long transNs = Math.max(0, metric(counts, "rt-translation-ns"));
                long shCopies = Math.max(0, metric(counts, "rt-attachment-read-copies"));
                long shBytes = Math.max(0, metric(counts, "rt-attachment-read-copy-bytes"));
                long shInPlace = Math.max(0, metric(counts, "rt-attachment-in-place-reads"));
                long schedNs = Math.max(0, metric(counts, "rt-commit-to-scheduled-ns"));
                long shapeDlB = Math.max(0, metric(counts, "rt-shape-download-bytes"));
                long shapeNoPg = Math.max(0, metric(counts, "rt-shape-in-place-refused-no-pages"));

                out.append(String.format(Locale.ROOT,
                        "Coherence: flush=%.1fMB(%.1fms,n=%d) inv=%.1fMB(%.1fms,n=%d)\n",
                        mb(fBytes), Math.max(0.0, ms(fNs)), fCalls, mb(iBytes), Math.max(0.0, ms(iNs)), iCalls));
                out.append(String.format(Locale.ROOT,
                        "FirstUse: var=%d(%.1fms,max=%.1fms) unfin=%d(%.1fms,max=%.1fms)\n",
                        fuN, ms(fuNs), ms(fuMax), ufN, ms(ufNs), ms(ufMax)));
                out.append(String.format(Locale.ROOT,
                        "PipeCache: max=%.1fMB replaced=%d skipW=%d skipL=%d\n",
                        mb(pcBytes), pcRep, pcSkipW, pcSkipL));
                out.append(String.format(Locale.ROOT,
                        "TexCopy: %d (%.1fMB) | homeMoves=%d barriers=%d\n",
                        overN, mb(overB), homeMoves, barriers));
                out.append(String.format(Locale.ROOT,
                        "SurfCopy: fill=%d(%.1fMB,%.1fms) dl=%d(%.1fMB,%.1fms) refusedNoImport=%d\n",
                        fills, fillKib / 1024.0, ms(fillNs), dls, dlKib / 1024.0, ms(dlNs), surfRef));
                out.append(String.format(Locale.ROOT,
                        "Compile: pipe=%.2fs make=%.2fs trans=%.2fs\n",
                        pipeNs / 1e9, makeNs / 1e9, transNs / 1e9));
                out.append(String.format(Locale.ROOT,
                        "Shadow: copies=%d(%.1fMB) inPlace=%d | Sched=%.2fs shapeDl=%.1fMB noPages=%d\n",
                        shCopies, mb(shBytes), shInPlace, schedNs / 1e9, mb(shapeDlB), shapeNoPg));
            } else {
                out.append("Stats60s: belum muncul (tunggu iOS jalan >1 menit)\n");
                out.append("--- gpu-host.log (5 baris akhir) ---\n");
                out.append(lastLines(gpuTail.isEmpty() ? gpuHead : gpuTail, 5));
            }
        }
        if (!kern.isEmpty()) {
            int kills = countOccurrences(kern, "jetsam: killed");
            int sheds = countOccurrences(kern, "shed at memory level");
            int faults = countOccurrences(kern, "host fault signal");
            String qosPin = lastLineContaining(kern, "QoS pin:");
            String isaTraps = lastLineContaining(kern, "isa-traps:");
            String jitPaca = lastLineContaining(kern, "jit-paca:");
            String ccPaca = lastLineContaining(kern, "cc-paca:");
            String pacaMiss = lastLineContaining(kern, "paca-miss:");
            String jscvtMiss = lastLineContaining(kern, "jscvt-miss:");
            String jet = lastLineContaining(kern, "jetsam:");
            if (qosPin != null) out.append("QosPin: ").append(trimPrefix(qosPin, "QoS pin:")).append('\n');
            if (isaTraps != null) out.append("IsaTraps: ").append(trimPrefix(isaTraps, "isa-traps:")).append('\n');
            if (jitPaca != null) out.append("JitPaca: ").append(trimPrefix(jitPaca, "jit-paca:")).append('\n');
            if (ccPaca != null) out.append("CcPaca: ").append(trimPrefix(ccPaca, "cc-paca:")).append('\n');
            if (pacaMiss != null) out.append("PacaMiss: ").append(trimPrefix(pacaMiss, "paca-miss:")).append('\n');
            if (jscvtMiss != null) out.append("JscvtMiss: ").append(trimPrefix(jscvtMiss, "jscvt-miss:")).append('\n');
            out.append("Jetsam: kills=").append(kills).append(" sheds=").append(sheds).append(" faults=").append(faults);
            if (jet != null) out.append(" | ").append(trimPrefix(jet, "jetsam:"));
            out.append('\n');
        }
        String cam = CameraLink.lastConfig;
        if (cam != null && !cam.isEmpty()) {
            out.append("Camera: ").append(cam).append('\n');
        }
        String camList = CameraLink.camList;
        if (camList != null && !camList.isEmpty()) {
            out.append("CamList: ").append(camList).append('\n');
        }
        return out.toString();
    }

    private static String lastLineOr(String tail, String head, String needle) {
        String hit = lastLineContaining(tail, needle);
        return hit != null ? hit : lastLineContaining(head, needle);
    }

    private static String readHead(File file, int maxBytes) {
        if (!file.isFile()) return "";
        try (RandomAccessFile r = new RandomAccessFile(file, "r")) {
            long len = r.length();
            int n = (int) Math.min(len, maxBytes);
            byte[] buf = new byte[n];
            r.readFully(buf);
            return new String(buf, java.nio.charset.StandardCharsets.UTF_8);
        } catch (IOException ignored) {
            return "";
        }
    }

    private static String readTail(File file, int maxBytes) {
        if (!file.isFile()) return "";
        try (RandomAccessFile r = new RandomAccessFile(file, "r")) {
            long len = r.length();
            long start = Math.max(0, len - maxBytes);
            byte[] buf = new byte[(int) (len - start)];
            r.seek(start);
            r.readFully(buf);
            return new String(buf, java.nio.charset.StandardCharsets.UTF_8);
        } catch (IOException ignored) {
            return "";
        }
    }

    private static String lastLineContaining(String text, String needle) {
        int idx = text.lastIndexOf(needle);
        if (idx < 0) return null;
        int start = text.lastIndexOf('\n', idx) + 1;
        int end = text.indexOf('\n', idx);
        if (end < 0) end = text.length();
        return text.substring(start, end).trim();
    }

    private static String lastLines(String text, int count) {
        String s = text.endsWith("\n") ? text.substring(0, text.length() - 1) : text;
        int idx = s.length();
        for (int i = 0; i < count && idx > 0; i++) {
            int nl = s.lastIndexOf('\n', idx - 1);
            if (nl < 0) { idx = 0; break; }
            idx = nl;
        }
        return s.substring(idx == 0 ? 0 : idx + 1) + "\n";
    }

    private static int countOccurrences(String text, String needle) {
        int count = 0, pos = 0;
        while ((pos = text.indexOf(needle, pos)) >= 0) {
            count++;
            pos += needle.length();
        }
        return count;
    }

    private static String trimPrefix(String line, String marker) {
        int i = line.indexOf(marker);
        return (i >= 0 ? line.substring(i + marker.length()) : line).trim();
    }

    private static long metric(String line, String key) {
        int i = line.indexOf(key + " ");
        if (i < 0) return -1;
        int p = i + key.length() + 1;
        int end = p;
        while (end < line.length() && Character.isDigit(line.charAt(end))) end++;
        if (end == p) return -1;
        try {
            return Long.parseLong(line.substring(p, end));
        } catch (NumberFormatException ignored) {
            return -1;
        }
    }

    private static double mb(long bytes) { return bytes < 0 ? -1 : bytes / 1048576.0; }
    private static double ms(long nanos) { return nanos < 0 ? -1 : nanos / 1e6; }

    // At most 100 lines per file. Read one extra byte to recognize an exact line boundary.
    static void appendExcerpt(StringBuilder text, File file, int limit) {
        if (!file.isFile()) return;
        try (RandomAccessFile r = new RandomAccessFile(file, "r")) {
            long end = r.length(), start = Math.max(0, end - limit - 1);
            byte[] buf = new byte[(int) (end - start)];
            r.seek(start);
            r.readFully(buf);
            int first = buf.length;
            int lines = 0;
            while (first > 0) {
                if (buf[--first] == '\n' && first < buf.length - 1 && ++lines == 100) {
                    first++;
                    break;
                }
            }
            if (first == 0 && buf.length > limit) {
                while (first < buf.length && buf[first++] != '\n') {}
            }
            if (first < buf.length) {
                text.append("\n--- ").append(file.getName()).append(" ---\n")
                        .append(new String(buf, first, buf.length - first, java.nio.charset.StandardCharsets.UTF_8));
            }
        } catch (IOException ignored) {
            // A missing or truncated log does not prevent sharing the other one.
        }
    }

    interface Contents {
        void write(ZipOutputStream out) throws IOException;
    }

    private static File lastArchive;  // break ties on filesystems with coarse modification times

    // A recipient may still be opening the previous URI. Serialize collectors across
    // activity recreations, never reuse a name and rotate only after a successful close.
    static synchronized File archive(File dir, Contents contents) throws IOException {
        if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("no " + dir);
        String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(new Date());
        File zip = File.createTempFile("idroid-logs-" + stamp + "-", ".zip", dir);
        try (ZipOutputStream out = new ZipOutputStream(new FileOutputStream(zip))) {
            contents.write(out);
        } catch (IOException | RuntimeException e) {
            zip.delete();
            throw e;
        }
        File previous = null;
        File[] files = dir.listFiles();
        if (files != null) for (File f : files) {
            String name = f.getName();
            if (f.equals(zip) || !name.startsWith("idroid-logs-") || !name.endsWith(".zip")) continue;
            if (previous == null || f.equals(lastArchive)
                    || (!previous.equals(lastArchive) && f.lastModified() > previous.lastModified())) {
                if (previous != null) previous.delete();
                previous = f;
            } else {
                f.delete();
            }
        }
        lastArchive = zip;
        return zip;
    }

    static void shareSummary(Activity a, String text) {
        Intent send = new Intent(Intent.ACTION_SEND).setType("text/plain")
                .putExtra(Intent.EXTRA_TEXT, text);
        a.startActivity(Intent.createChooser(send, a.getString(R.string.exit_title)));
    }

    /** The share sheet, for an archive collect made. */
    static void share(Activity a, File zip) {
        android.net.Uri uri = LogProvider.uri(zip);
        Intent send = new Intent(Intent.ACTION_SEND)
                .setType("application/zip")
                .putExtra(Intent.EXTRA_STREAM, uri)
                .putExtra(Intent.EXTRA_SUBJECT, zip.getName())
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        send.setClipData(ClipData.newRawUri(zip.getName(), uri));  // the grant reaches the chooser's pick
        Intent chooser = Intent.createChooser(send, a.getString(R.string.settings_logs));
        // Not to iOS: InstallActivity takes ZIP files too.
        chooser.putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS,
                new android.content.ComponentName[] {new android.content.ComponentName(a, InstallActivity.class)});
        a.startActivity(chooser);
    }

    /**
     * What files/ holds, one level down: which debugging files are there, how big things are,
     * and when each file was last written. A log is not always this boot's: gpu-probe.log is
     * written by the first-run guide alone, so after an update it is still the older version's.
     */
    private static String listing(File home) {
        StringBuilder s = new StringBuilder("files/:\n");
        File[] files = home.listFiles();
        if (files == null) return s.append("  (cannot list)\n").toString();
        Arrays.sort(files);
        SimpleDateFormat time = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.ROOT);
        for (File f : files)
            s.append("  ").append(f.getName()).append(f.isDirectory() ? "/"
                    : "  " + f.length() + " bytes  " + time.format(new Date(f.lastModified()))).append('\n');
        return s.toString();
    }

    private static void text(ZipOutputStream out, String name, String text) throws IOException {
        out.putNextEntry(new ZipEntry(name));
        out.write(text.getBytes("UTF-8"));
        out.closeEntry();
    }

    /** A file's last bytes, with a line that says what was left out. */
    static void tail(ZipOutputStream out, String name, File f, long max) throws IOException {
        if (!f.isFile()) return;
        try (RandomAccessFile r = new RandomAccessFile(f, "r")) {
            long len = r.length(), from = Math.max(0, len - max);
            out.putNextEntry(new ZipEntry(name));
            if (from > 0) out.write(("[the first " + from + " of " + len + " bytes are left out]\n").getBytes("UTF-8"));
            // A boot can truncate the file and a running guest can keep appending.
            // Stop at EOF or the original end. Include the preceding byte in the scan
            // so a line starting exactly at the limit is kept.
            boolean skip = from > 0;
            long start = skip ? from - 1 : from;
            r.seek(start);
            byte[] buf = new byte[64 << 10];
            for (long left = len - start; left > 0; ) {
                int n = r.read(buf, 0, (int) Math.min(buf.length, left));
                if (n <= 0) break;
                left -= n;
                int i = 0;
                while (skip && i < n) skip = buf[i++] != '\n';
                if (i < n) out.write(buf, i, n - i);
            }
            out.closeEntry();
        } catch (IOException e) {
            out.closeEntry();  // (one unreadable file does not spoil the rest)
        }
    }

    private static final String PREVIOUS = "ikernel.previous.log";
    private static final int PREVIOUS_BYTES = 64 * 1024;

    // ProcessBuilder truncates ikernel.log even if the user only reopens the app to
    // share a failure. Keep one bounded tail per device, never a growing log history.
    static void beforeBoot(File home) {
        File previous = new File(home, PREVIOUS);
        File tmp = null;
        try (RandomAccessFile in = new RandomAccessFile(new File(home, "ikernel.log"), "r")) {
            long end = in.length();
            long start = Math.max(0, end - PREVIOUS_BYTES);
            in.seek(start == 0 ? 0 : start - 1);
            int preceding = start == 0 ? '\n' : in.read();
            byte[] data = new byte[(int) (end - start)];
            in.readFully(data);
            int offset = 0;
            if (preceding != '\n') {
                while (offset < data.length && data[offset++] != '\n') {}
            }
            if (offset == data.length) {
                previous.delete();
                return;
            }
            tmp = File.createTempFile("previous-boot-", ".tmp", home);
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(data, offset, data.length - offset);
            }
            if (!tmp.renameTo(previous)) previous.delete();
            else tmp = null;
        } catch (IOException ignored) {
            // First boot, or no space. Never mislabel an older boot or block startup.
            previous.delete();
        } finally {
            if (tmp != null) tmp.delete();
        }
    }

    /** This app's own log lines (an app reads no one else's), the last LOGCAT_TAIL bytes of them. */
    private static void logcat(ZipOutputStream out) throws IOException {
        Process p;
        try {
            p = new ProcessBuilder("logcat", "-d", "-v", "threadtime").redirectErrorStream(true).start();
        } catch (IOException e) {
            text(out, "logcat.txt", "logcat did not start: " + e + "\n");
            return;
        }
        // Read it all, keeping the end: a ring of LOGCAT_TAIL bytes.
        byte[] ring = new byte[(int) LOGCAT_TAIL];
        long total = 0;
        try (InputStream in = p.getInputStream()) {
            byte[] buf = new byte[64 << 10];
            for (int n; (n = in.read(buf)) > 0; total += n)
                for (int i = 0; i < n; ) {
                    int at = (int) ((total + i) % ring.length), k = Math.min(n - i, ring.length - at);
                    System.arraycopy(buf, i, ring, at, k);
                    i += k;
                }
        } finally {
            p.destroy();
        }
        out.putNextEntry(new ZipEntry("logcat.txt"));
        if (total <= ring.length) out.write(ring, 0, (int) total);
        else {
            int at = (int) (total % ring.length);
            out.write(ring, at, ring.length - at);
            out.write(ring, 0, at);
        }
        out.closeEntry();
    }

    /** The newest of iOS's crash reports in a directory. */
    private static void crashReports(ZipOutputStream out, File dir) throws IOException {
        File[] files = dir.listFiles(File::isFile);
        if (files == null || files.length == 0) return;
        Arrays.sort(files, (x, y) -> Long.compare(y.lastModified(), x.lastModified()));
        String prefix = "crash/" + dir.getParentFile().getParentFile().getParentFile().getName() + "/";  // mobile/, root/
        for (int i = 0; i < Math.min(files.length, CRASH_REPORTS); i++)
            tail(out, prefix + files[i].getName(), files[i], CRASH_TAIL);
    }
}
