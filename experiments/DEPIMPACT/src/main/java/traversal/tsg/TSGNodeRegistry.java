package traversal.tsg;

import model.EntityNode;
import model.FileEntity;
import model.NetworkEntity;
import model.ProcessEntity;
import org.json.JSONObject;

/**
 * Deterministic numeric vertex registry backed directly by TSG2.
 *
 * TSG2 stores vertices strictly sorted by (kind_code: Process=0, File=1, Network=2, key ascending),
 * matching Neo4jNodeRegistry's deterministic ordering. Each vid in 0..N-1 maps to id = vid + 1L.
 */
public final class TSGNodeRegistry {
   public static final String LABEL_PROCESS = "Process";
   public static final String LABEL_FILE = "File";
   public static final String LABEL_NETWORK = "Network";

   private final TSGReader reader;
   private final EntityNode[] cache;

   public TSGNodeRegistry(TSGReader reader) {
      this.reader = reader;
      this.cache = new EntityNode[reader.vertexCount()];
   }

   public int size() {
      return this.cache.length;
   }

   public EntityNode nodeByVid(int vid) {
      if (vid < 0 || vid >= this.cache.length) {
         return null;
      }
      EntityNode cached = this.cache[vid];
      if (cached != null) {
         return cached;
      }
      EntityNode built = buildNode(vid);
      if (built != null) {
         this.cache[vid] = built;
      }
      return built;
   }

   public EntityNode nodeById(long id) {
      int vid = (int)(id - 1L);
      return nodeByVid(vid);
   }

   public int vidOf(EntityNode node) {
      return (int)(node.getId() - 1L);
   }

   private EntityNode buildNode(int vid) {
      long id = vid + 1L;
      int kc = this.reader.kindCode(vid);
      JSONObject props = this.reader.vertexProps(vid);
      String key = props.optString("key", "");
      if (key.isEmpty()) {
         key = this.reader.vertexKey(vid);
      }

      if (kc == TSGReader.KIND_PROCESS) {
         String pid = optString(props, "pid");
         String exePath = optString(props, "exe_path");
         if (exePath.isEmpty()) {
            exePath = optString(props, "exepath");
         }
         String name = optString(props, "name");
         if (name.isEmpty() && !exePath.isEmpty() && !exePath.equals("<NA>")) {
            int lastSlash = exePath.lastIndexOf('/');
            name = (lastSlash >= 0) ? exePath.substring(lastSlash + 1) : exePath;
         }
         if (exePath.isEmpty() && name.isEmpty()) {
            String cmdline = optString(props, "cmdline");
            if (!cmdline.isEmpty()) {
               String first = cmdline.trim().split("\\s+")[0];
               if (first.startsWith("/")) {
                  exePath = first;
                  name = first.substring(first.lastIndexOf('/') + 1);
               }
            }
         }
         if (exePath.isEmpty() && name.isEmpty()) {
            exePath = "<NA>";
         }
         ProcessEntity p = new ProcessEntity(pid, "", "", "", name, id, exePath, "", "", 0L, "", "");
         return new EntityNode(p);
      }

      if (kc == TSGReader.KIND_FILE) {
         String path = optString(props, "path");
         if (path.isEmpty()) {
            path = key;
         }
         FileEntity f = new FileEntity("", "", path, id, "", "");
         return new EntityNode(f);
      }

      if (kc == TSGReader.KIND_NETWORK) {
         String endpoints = optString(props, "endpoints");
         if (endpoints.isEmpty()) {
            endpoints = key;
         }
         String lip = "";
         String lport = "";
         String rip = "";
         String rport = "";
         if (!endpoints.isEmpty() && endpoints.contains("->")) {
            String[] parts = endpoints.split("->");
            if (parts.length == 2) {
               int colon1 = parts[0].lastIndexOf(':');
               if (colon1 > 0) {
                  lip = parts[0].substring(0, colon1);
                  lport = parts[0].substring(colon1 + 1);
               }
               int colon2 = parts[1].lastIndexOf(':');
               if (colon2 > 0) {
                  rip = parts[1].substring(0, colon2);
                  rport = parts[1].substring(colon2 + 1);
               }
            }
         } else {
            lip = optString(props, "lip");
            rip = optString(props, "rip");
            lport = optString(props, "lport");
            rport = optString(props, "rport");
         }
         NetworkEntity n = new NetworkEntity(lip, rip, lport, rport, id, "", "");
         return new EntityNode(n);
      }

      return null;
   }

   private static String optString(JSONObject obj, String key) {
      if (obj == null || !obj.has(key) || obj.isNull(key)) {
         return "";
      }
      Object val = obj.get(key);
      return val == null ? "" : val.toString();
   }
}
