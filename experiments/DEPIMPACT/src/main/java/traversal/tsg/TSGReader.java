package traversal.tsg;

import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Pure-Java zero-copy read-only reader for TraceSage Graph (.tsg v2 / TSG2) files.
 * Binary layout matches parser/tsg_format.py exactly (little-endian).
 */
public final class TSGReader implements Closeable {
   public static final int KIND_PROCESS = 0;
   public static final int KIND_FILE = 1;
   public static final int KIND_NETWORK = 2;

   public static final int FLAG_HAS_START = 1 << 0;
   public static final int FLAG_HAS_END = 1 << 1;
   public static final int FLAG_HAS_RESULT = 1 << 2;
   public static final int FLAG_LEGACY_BYTES = 1 << 5;
   public static final int FLAG_IS_OUT = 1 << 6;
   public static final int FLAG_END_OVERFLOW = 1 << 7;

   private static final int EXTRA_PAYLOAD_RAW = 1 << 0;
   private static final int EXTRA_PAYLOAD_TEXT = 1 << 1;
   private static final int EXTRA_TO_PATH = 1 << 2;
   private static final int EXTRA_MODE = 1 << 3;
   private static final int EXTRA_END_NS = 1 << 4;

   private static final int HEADER_SIZE = 192;
   private static final int VDIR_RECORD_SIZE = 36;
   private static final int ADJ_OFF_RECORD_SIZE = 24;
   private static final int EDGE_RECORD_SIZE = 40;

   public static final class RawEdge {
      public final int srcVid;
      public final int dstVid;
      public final long eventId;
      public final long startNs;
      public final long endNs;
      public final String syscall;
      public final String action;
      public final String optype;
      public final long amount;
      public final Long result;
      public final int relCode;

      public RawEdge(
         int srcVid, int dstVid, long eventId, long startNs, long endNs,
         String syscall, String action, long amount, Long result, int relCode
      ) {
         this.srcVid = srcVid;
         this.dstVid = dstVid;
         this.eventId = eventId;
         this.startNs = startNs;
         this.endNs = endNs;
         this.syscall = syscall;
         this.action = action;
         this.optype = (syscall != null && !syscall.isEmpty()) ? syscall : (action == null ? "" : action);
         this.amount = amount;
         this.result = result;
         this.relCode = relCode;
      }
   }

   private final Path path;
   private final FileChannel channel;
   private final int vertexCount;
   private final long edgeCount;
   private final long incidenceCount;

   private final MappedByteBuffer vdirBuf;
   private final MappedByteBuffer vkeysBuf;
   private final MappedByteBuffer vpropBuf;
   private final MappedByteBuffer adjOffBuf;
   private final MappedByteBuffer adjBuf;
   private final MappedByteBuffer extrasBuf;

   private final String[] syscalls;
   private final String[] actions;
   private final int[][] kindBounds = new int[3][2];

   public TSGReader(Path path) throws IOException {
      if (!Files.isRegularFile(path)) {
         throw new IOException("TSG index file not found: " + path);
      }
      this.path = path;
      this.channel = FileChannel.open(path, StandardOpenOption.READ);
      try {
         if (this.channel.size() < HEADER_SIZE) {
            throw new IOException("TSG file too short or corrupted: " + path);
         }
         ByteBuffer hdr = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
         while (hdr.hasRemaining()) {
            if (this.channel.read(hdr) < 0) {
               throw new IOException("Unexpected EOF reading TSG header: " + path);
            }
         }
         hdr.flip();
         byte[] magic = new byte[4];
         hdr.get(magic);
         if (!"TSG2".equals(new String(magic, StandardCharsets.US_ASCII))) {
            throw new IOException("Invalid TSG magic: " + new String(magic, StandardCharsets.US_ASCII));
         }
         int version = hdr.getInt();
         if (version != 2) {
            throw new IOException("Unsupported TSG version: " + version + " (expected 2)");
         }
         hdr.getInt(); // flags
         hdr.getInt(); // pad
         long vCount = hdr.getLong();
         if (vCount > Integer.MAX_VALUE) {
            throw new IOException("Vertex count exceeds int32 range: " + vCount);
         }
         this.vertexCount = (int)vCount;
         this.edgeCount = hdr.getLong();
         this.incidenceCount = hdr.getLong();
         hdr.getLong(); // max_event_id

         long metaOff = hdr.getLong();
         long metaLen = hdr.getLong();
         long vdirOff = hdr.getLong();
         long vdirLen = hdr.getLong();
         long vkeysOff = hdr.getLong();
         long vkeysLen = hdr.getLong();
         long vpropOff = hdr.getLong();
         long vpropLen = hdr.getLong();
         long adjOffOff = hdr.getLong();
         long adjOffLen = hdr.getLong();
         long adjOff = hdr.getLong();
         long adjLen = hdr.getLong();
         long extrasOff = hdr.getLong();
         long extrasLen = hdr.getLong();
         // eid section (off, len) ignored by traversal

         byte[] metaBytes = new byte[(int)metaLen];
         ByteBuffer metaBuf = ByteBuffer.wrap(metaBytes);
         this.channel.read(metaBuf, metaOff);
         JSONObject meta = new JSONObject(new String(metaBytes, StandardCharsets.UTF_8));
         this.syscalls = toStringArray(meta.optJSONArray("syscalls"));
         this.actions = toStringArray(meta.optJSONArray("actions"));

         this.vdirBuf = mapSection(vdirOff, vdirLen);
         this.vkeysBuf = mapSection(vkeysOff, vkeysLen);
         this.vpropBuf = mapSection(vpropOff, vpropLen);
         this.adjOffBuf = mapSection(adjOffOff, adjOffLen);
         this.adjBuf = mapSection(adjOff, adjLen);
         this.extrasBuf = mapSection(extrasOff, extrasLen);

         computeKindBounds();
      } catch (IOException | RuntimeException ex) {
         this.channel.close();
         throw ex;
      }
   }

   private MappedByteBuffer mapSection(long offset, long length) throws IOException {
      if (length <= 0) {
         return null;
      }
      MappedByteBuffer buf = this.channel.map(FileChannel.MapMode.READ_ONLY, offset, length);
      buf.order(ByteOrder.LITTLE_ENDIAN);
      return buf;
   }

   private static String[] toStringArray(JSONArray arr) {
      if (arr == null) {
         return new String[0];
      }
      String[] out = new String[arr.length()];
      for (int i = 0; i < arr.length(); i++) {
         out[i] = arr.optString(i, "");
      }
      return out;
   }

   private void computeKindBounds() {
      for (int k = 0; k < 3; k++) {
         int lo = 0;
         int hi = this.vertexCount;
         while (lo < hi) {
            int mid = (lo + hi) >>> 1;
            int kc = this.vdirBuf.get(mid * VDIR_RECORD_SIZE + 24) & 0xFF;
            if (kc < k) {
               lo = mid + 1;
            } else {
               hi = mid;
            }
         }
         int start = lo;
         hi = this.vertexCount;
         while (lo < hi) {
            int mid = (lo + hi) >>> 1;
            int kc = this.vdirBuf.get(mid * VDIR_RECORD_SIZE + 24) & 0xFF;
            if (kc <= k) {
               lo = mid + 1;
            } else {
               hi = mid;
            }
         }
         this.kindBounds[k][0] = start;
         this.kindBounds[k][1] = lo;
      }
   }

   public Path path() {
      return this.path;
   }

   public int vertexCount() {
      return this.vertexCount;
   }

   public long edgeCount() {
      return this.edgeCount;
   }

   public long incidenceCount() {
      return this.incidenceCount;
   }

   public int kindCode(int vid) {
      return this.vdirBuf.get(vid * VDIR_RECORD_SIZE + 24) & 0xFF;
   }

   public String kindName(int vid) {
      int kc = kindCode(vid);
      if (kc == KIND_PROCESS) {
         return "Process";
      }
      if (kc == KIND_FILE) {
         return "File";
      }
      if (kc == KIND_NETWORK) {
         return "Network";
      }
      throw new IllegalStateException("Unknown kind_code: " + kc);
   }

   public int[] kindBounds(int kindCode) {
      return this.kindBounds[kindCode];
   }

   public String vertexKey(int vid) {
      int base = vid * VDIR_RECORD_SIZE;
      int keyOff = (int)this.vdirBuf.getLong(base);
      int keyLen = this.vdirBuf.getInt(base + 8);
      byte[] bytes = new byte[keyLen];
      for (int i = 0; i < keyLen; i++) {
         bytes[i] = this.vkeysBuf.get(keyOff + i);
      }
      return new String(bytes, StandardCharsets.UTF_8);
   }

   public JSONObject vertexProps(int vid) {
      int base = vid * VDIR_RECORD_SIZE;
      int propOff = (int)this.vdirBuf.getLong(base + 12);
      int propLen = this.vdirBuf.getInt(base + 20);
      byte[] bytes = new byte[propLen];
      for (int i = 0; i < propLen; i++) {
         bytes[i] = this.vpropBuf.get(propOff + i);
      }
      return new JSONObject(new String(bytes, StandardCharsets.UTF_8));
   }

   /** O(log V) binary search over sorted vkeys UTF-8 byte slices. Returns -1 if not found. */
   public int findVertexId(int kindCode, String key) {
      byte[] target = key.getBytes(StandardCharsets.UTF_8);
      int lo = this.kindBounds[kindCode][0];
      int hi = this.kindBounds[kindCode][1];
      while (lo < hi) {
         int mid = (lo + hi) >>> 1;
         int base = mid * VDIR_RECORD_SIZE;
         int keyOff = (int)this.vdirBuf.getLong(base);
         int keyLen = this.vdirBuf.getInt(base + 8);
         int cmp = compareSlice(this.vkeysBuf, keyOff, keyLen, target);
         if (cmp == 0) {
            return mid;
         }
         if (cmp < 0) {
            lo = mid + 1;
         } else {
            hi = mid;
         }
      }
      return -1;
   }

   private static int compareSlice(MappedByteBuffer buf, int off, int len, byte[] target) {
      int minLen = Math.min(len, target.length);
      for (int i = 0; i < minLen; i++) {
         int a = buf.get(off + i) & 0xFF;
         int b = target[i] & 0xFF;
         if (a != b) {
            return a - b;
         }
      }
      return len - target.length;
   }

   /** Returns all incoming (parent -> vid) edges, sorted by event_id ascending. */
   public List<RawEdge> incomingEdges(int vid) {
      return readEdges(vid, false);
   }

   /** Returns all outgoing (vid -> child) edges, sorted by event_id ascending. */
   public List<RawEdge> outgoingEdges(int vid) {
      return readEdges(vid, true);
   }

   private List<RawEdge> readEdges(int vid, boolean wantOutgoing) {
      int kc = kindCode(vid);
      int offBase = vid * ADJ_OFF_RECORD_SIZE;
      long startIdx;
      int count;
      if (kc == KIND_PROCESS) {
         // Process vertices store all incident edges in the single 'in' block; FLAG_IS_OUT distinguishes direction.
         startIdx = this.adjOffBuf.getLong(offBase);
         count = this.adjOffBuf.getInt(offBase + 8);
      } else if (wantOutgoing) {
         startIdx = this.adjOffBuf.getLong(offBase + 12);
         count = this.adjOffBuf.getInt(offBase + 20);
      } else {
         startIdx = this.adjOffBuf.getLong(offBase);
         count = this.adjOffBuf.getInt(offBase + 8);
      }

      if (count <= 0) {
         return List.of();
      }

      List<RawEdge> edges = new ArrayList<>(kc == KIND_PROCESS ? Math.max(16, count / 2) : count);
      for (int i = 0; i < count; i++) {
         int pos = (int)((startIdx + i) * EDGE_RECORD_SIZE);
         int flags = this.adjBuf.get(pos + 37) & 0xFF;
         boolean isOut = (flags & FLAG_IS_OUT) != 0;
         if (isOut != wantOutgoing) {
            continue;
         }
         int peerVid = this.adjBuf.getInt(pos);
         long eventId = Integer.toUnsignedLong(this.adjBuf.getInt(pos + 4));
         long rawStartNs = this.adjBuf.getLong(pos + 8);
         long rawResVal = this.adjBuf.getLong(pos + 16);
         long durNs = Integer.toUnsignedLong(this.adjBuf.getInt(pos + 24));
         long extraOff = Integer.toUnsignedLong(this.adjBuf.getInt(pos + 28));
         int sid = this.adjBuf.getShort(pos + 32) & 0xFFFF;
         int aid = this.adjBuf.getShort(pos + 34) & 0xFFFF;
         int relCode = this.adjBuf.get(pos + 36) & 0xFF;

         boolean hasStart = (flags & FLAG_HAS_START) != 0;
         boolean hasEnd = (flags & FLAG_HAS_END) != 0;
         boolean hasResult = (flags & FLAG_HAS_RESULT) != 0;
         boolean legacyBytes = (flags & FLAG_LEGACY_BYTES) != 0;
         boolean endOverflow = (flags & FLAG_END_OVERFLOW) != 0;

         long startNs = hasStart ? rawStartNs : 0L;
         long endNs;
         if (hasEnd) {
            endNs = endOverflow ? readOverflowEndNs(extraOff) : (startNs + durNs);
         } else {
            endNs = startNs;
         }

         Long result = hasResult ? Long.valueOf(rawResVal) : null;
         long amount;
         if (hasResult) {
            amount = rawResVal > 0L ? rawResVal : 0L;
         } else if (legacyBytes) {
            amount = rawResVal > 0L ? rawResVal : 0L;
         } else {
            amount = 0L;
         }

         String syscall = sid < this.syscalls.length ? this.syscalls[sid] : "";
         String action = aid < this.actions.length ? this.actions[aid] : "";
         int srcVid = isOut ? vid : peerVid;
         int dstVid = isOut ? peerVid : vid;

         edges.add(new RawEdge(srcVid, dstVid, eventId, startNs, endNs, syscall, action, amount, result, relCode));
      }

      edges.sort(Comparator.comparingLong((RawEdge e) -> e.eventId)
         .thenComparingInt(e -> relTieBreaker(e.relCode, wantOutgoing)));
      return edges;
   }

   private static int relTieBreaker(int relCode, boolean outgoing) {
      // Match Neo4j UNION ALL order on identical event_id ties:
      // incoming: p2p(4) -> n2p(3) -> f2p(1); outgoing: p2p(4) -> p2f(0) -> p2n(2)
      if (!outgoing) {
         if (relCode == 4) return 0;
         if (relCode == 3) return 1;
         if (relCode == 1) return 2;
      } else {
         if (relCode == 4) return 0;
         if (relCode == 0) return 1;
         if (relCode == 2) return 2;
      }
      return 3;
   }

   private long readOverflowEndNs(long extraOff) {
      if (extraOff <= 0 || this.extrasBuf == null) {
         return 0L;
      }
      int pos = (int)(extraOff - 1L);
      int mask = this.extrasBuf.get(pos) & 0xFF;
      pos += 1;
      if ((mask & EXTRA_PAYLOAD_RAW) != 0 || (mask & EXTRA_PAYLOAD_TEXT) != 0) {
         int ln = this.extrasBuf.getShort(pos) & 0xFFFF;
         pos += 2 + ln;
      }
      if ((mask & EXTRA_TO_PATH) != 0) {
         int ln = this.extrasBuf.getShort(pos) & 0xFFFF;
         pos += 2 + ln;
      }
      if ((mask & EXTRA_MODE) != 0) {
         int ln = this.extrasBuf.getShort(pos) & 0xFFFF;
         pos += 2 + ln;
      }
      if ((mask & EXTRA_END_NS) != 0) {
         return this.extrasBuf.getLong(pos);
      }
      return 0L;
   }

   @Override
   public void close() throws IOException {
      this.channel.close();
   }
}
