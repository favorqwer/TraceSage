package traversal.tsg;

import gql.Expression;
import gql.Match;
import gql.Property;
import gql.TraversalExpression;
import java.io.Closeable;
import java.io.IOException;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import main.Main;
import model.Edge;
import model.EntityNode;
import model.EventEdge;
import model.PoiEventInfo;
import org.jgrapht.graph.DirectedPseudograph;
import org.json.JSONTokener;
import traversal.DBTraversal;

/**
 * Zero-Neo4j DBTraversal implementation reading TraceSage .tsg (TSG2) single-file indexes directly.
 */
public final class TSGTraversal implements DBTraversal, Closeable {
   private Path explicitTsgPath;
   private Long poiEventId;
   private TSGReader reader;
   private TSGNodeRegistry registry;

   public TSGTraversal() {
   }

   public TSGTraversal(Path tsgPath) {
      this.explicitTsgPath = tsgPath;
   }

   public void setPoiEventId(long poiEventId) {
      this.poiEventId = poiEventId;
   }

   @Override
   public void initial(String scenarioOrPath) {
      if (this.reader != null) {
         return;
      }
      Path resolved = resolveTsgPath(this.explicitTsgPath, scenarioOrPath);
      try {
         this.reader = new TSGReader(resolved);
         this.registry = new TSGNodeRegistry(this.reader);
         System.out.println(
            "TSG loaded: " + resolved + ", vertices=" + this.reader.vertexCount() + ", edges=" + this.reader.edgeCount()
         );
      } catch (IOException ex) {
         throw new IllegalStateException("Failed to open TSG file: " + resolved, ex);
      }
   }

   public String connectionDescription() {
      return this.reader == null ? "tsg://uninitialized" : "tsg://" + this.reader.path().getFileName();
   }

   @Override
   public void close() {
      if (this.reader != null) {
         try {
            this.reader.close();
         } catch (IOException ignored) {
         }
         this.reader = null;
      }
   }

   private static Path resolveTsgPath(Path explicit, String scenarioOrPath) {
      if (explicit != null) {
         if (Files.isRegularFile(explicit)) {
            return explicit.toAbsolutePath().normalize();
         }
         Path fromRoot = searchUpwards(explicit);
         if (fromRoot != null) {
            return fromRoot;
         }
         throw new IllegalStateException("TSG file not found: " + explicit);
      }
      if (scenarioOrPath != null && !scenarioOrPath.isEmpty()) {
         Path direct = Paths.get(scenarioOrPath);
         if (Files.isRegularFile(direct)) {
            return direct.toAbsolutePath().normalize();
         }
         String fileName = scenarioOrPath.endsWith(".tsg") ? scenarioOrPath : (scenarioOrPath + ".tsg");
         String configuredDir = System.getenv("TRACESAGE_GRAPH_DIR");
         Path found;
         if (configuredDir == null || configuredDir.isEmpty()) {
            found = searchUpwards(Paths.get("output", "parser-v2", fileName));
         } else {
            Path configuredFile = Paths.get(configuredDir, fileName);
            found = Files.isRegularFile(configuredFile) ? configuredFile.toAbsolutePath().normalize() : null;
         }
         if (found != null) {
            return found;
         }
      }
      throw new IllegalStateException(
         "Cannot resolve TSG file for '" + scenarioOrPath + "'. Pass --tsg <path> or check TRACESAGE_GRAPH_DIR or output/parser-v2/<scenario>.tsg."
      );
   }

   private static Path searchUpwards(Path relative) {
      Path dir = Paths.get(System.getProperty("user.dir")).toAbsolutePath();
      for (int i = 0; i < 6 && dir != null; i++) {
         Path candidate = dir.resolve(relative).normalize();
         if (Files.isRegularFile(candidate)) {
            return candidate;
         }
         dir = dir.getParent();
      }
      return null;
   }

   @Override
   public DirectedPseudograph<EntityNode, EventEdge> traverse(
      String pattern, EntityNode forwardEntry, Edge edge, String direction, Expression exprInWhere, boolean isWithClause, Match match
   ) {
      DirectedPseudograph<EntityNode, EventEdge> jg = new DirectedPseudograph<>(EventEdge.class);
      long edgeTime = 0L;
      String property = "";
      long startTime = 0L;
      long endTime = 0L;
      long size = 0L;
      boolean backward = direction != null && direction.toLowerCase().contains("backward");
      boolean forward = direction != null && direction.toLowerCase().contains("forward");
      TraversalExpression traversalExpr = exprInWhere.getTraversalExpression();
      boolean hasMaxTraversal = traversalExpr != null && traversalExpr.getMax() != null;
      boolean hasMinTraversal = traversalExpr != null && traversalExpr.getMin() != null;
      if (hasMaxTraversal) {
         edgeTime = 0L;
         property = traversalExpr.getMax().getCollect().getPropertyExpression().getPropertyLookup().toString();
      } else if (hasMinTraversal) {
         edgeTime = Long.MAX_VALUE;
         property = traversalExpr.getMin().getCollect().getPropertyExpression().getPropertyLookup().toString();
      }

      if (!isWithClause) {
         gql.NodePattern srcPattern = match.getPattern().getPatternPart().getNodePattern();
         gql.NodePattern dstPattern = match.getPattern().getPatternPart().getPatternElementChain().getNodePattern();
         String srcLabel = srcPattern.getLabel().getNodeLabel();
         String dstLabel = dstPattern.getLabel().getNodeLabel();
         int srcKindCode = labelToKindCode(srcLabel);
         int dstKindCode = labelToKindCode(dstLabel);

         String eventKey = match.getPattern().getPatternPart().getPatternElementChain().getRelationshipPattern().getDetail().getMapLiteral().getPropertyKeyname();
         String eventValue = match.getPattern()
            .getPatternPart()
            .getPatternElementChain()
            .getRelationshipPattern()
            .getDetail()
            .getMapLiteral()
            .getLiteral()
            .replaceAll("^\"|\"$", "");

         String endpointValue = null;
         String pathValue = null;
         String processKey = null;
         String lip = null;
         String lport = null;
         String rip = null;
         String rport = null;
         List<Property> props = dstPattern.getPropertyLst();
         if (props != null) {
            for (Property p : props) {
               String k = p.getPropertyKeyname().toLowerCase();
               String val = p.getExpression().replaceAll("^\"|\"$", "");
               if (k.endsWith("ip")) {
                  val = stripCidrSuffix(val);
               }
               if ("endpoints".equals(k)) {
                  endpointValue = val;
               } else if ("srcip".equals(k) || "lip".equals(k)) {
                  lip = val;
               } else if ("srcport".equals(k) || "lport".equals(k)) {
                  lport = val;
               } else if ("dstip".equals(k) || "rip".equals(k)) {
                  rip = val;
               } else if ("dstport".equals(k) || "rport".equals(k)) {
                  rport = val;
               } else if ("name".equals(k) || "path".equals(k)) {
                  pathValue = val;
               } else if ("key".equals(k) && dstKindCode == TSGReader.KIND_PROCESS) {
                  processKey = (String) new JSONTokener(p.getExpression()).nextValue();
               }
            }
         }

         String targetKey = null;
         if (dstKindCode == TSGReader.KIND_FILE) {
            targetKey = pathValue;
         } else if (dstKindCode == TSGReader.KIND_PROCESS) {
            targetKey = processKey;
         } else if (dstKindCode == TSGReader.KIND_NETWORK) {
            if (endpointValue == null && lip != null && lport != null && rip != null && rport != null) {
               endpointValue = lip + ":" + lport + "->" + rip + ":" + rport;
            }
            targetKey = endpointValue;
         }

         int dstVid = targetKey != null ? this.reader.findVertexId(dstKindCode, targetKey) : -1;
         if (dstVid < 0) {
            System.err.println("No matching POI vertex found in TSG: kind=" + dstLabel + ", key=" + targetKey);
            return jg;
         }

         int selectedSrcVid = -1;
         int selectedDstVid = -1;
         TSGReader.RawEdge selectedPoi = null;
         for (TSGReader.RawEdge raw : this.reader.incomingEdges(dstVid)) {
            if (poiEventId != null && raw.eventId != poiEventId) {
               continue;
            }
            if (this.reader.kindCode(raw.srcVid) != srcKindCode) {
               continue;
            }
            if (!eventValue.equals(raw.action) && !eventValue.equals(raw.syscall)) {
               continue;
            }
            if (poiEventId != null && selectedPoi != null) {
               throw new IllegalArgumentException("POI event ID matches more than one edge: " + poiEventId);
            }
            long candidate = property.isEmpty()
               ? (backward ? raw.endNs : raw.startNs)
               : ("starttime".equalsIgnoreCase(property) ? raw.startNs : raw.endNs);
            boolean improved = hasMaxTraversal
               ? edgeTime < candidate
               : hasMinTraversal ? edgeTime > candidate
               : backward ? edgeTime < raw.endNs
               : forward && edgeTime > raw.startNs;
            if (improved) {
               edgeTime = candidate;
               size = raw.amount;
               startTime = raw.startNs;
               endTime = raw.endNs;
               selectedSrcVid = raw.srcVid;
               selectedDstVid = raw.dstVid;
               selectedPoi = raw;
            }
         }

         if (selectedSrcVid < 0 || selectedDstVid < 0) {
            System.err.println("No matching POI edge found for " + direction + " traversal.");
            return jg;
         }

         EntityNode poiSourceNode = this.registry.nodeByVid(selectedSrcVid);
         EntityNode poiSinkNode = this.registry.nodeByVid(selectedDstVid);
         EntityNode startNode = backward ? poiSinkNode : poiSourceNode;
         if (startNode == null) {
            System.err.println("No matching POI node found for " + direction + " traversal.");
            return jg;
         }

         System.out.println("startNode: " + startNode.getId());
         Main.poiEdge.setPoiAmount((double)size);
         String poiSTStr = String.valueOf(startTime);
         BigDecimal poiStarttime = new BigDecimal(poiSTStr.substring(0, 10) + "." + poiSTStr.substring(10));
         Main.poiEdge.setPoiStarttime(poiStarttime);
         String poiETStr = String.valueOf(endTime);
         BigDecimal poiEndtime = new BigDecimal(poiETStr.substring(0, 10) + "." + poiETStr.substring(10));
         Main.poiEdge.setPoiEndtime(poiEndtime);
         String poiEventType = "optype".equalsIgnoreCase(eventKey) ? eventValue : null;
         Main.poiEventInfo = poiSourceNode == null || poiSinkNode == null
            ? null
            : new PoiEventInfo(poiSourceNode.getSignature(), poiSinkNode.getSignature(), poiEventType, poiStarttime, poiEndtime);
         Main.highRP = new String[]{startNode.getSignature()};
         Main.detection = startNode.getSignature();

         if (backward) {
            TSGBackwardExpander expander = new TSGBackwardExpander(startNode, edgeTime, edge, exprInWhere, jg, this.reader, this.registry);
            if (poiEventId != null) {
               expander.setExplicitPoi(selectedPoi);
               System.out.println("POI event_id: " + poiEventId);
            }
            expander.expand();
         } else if (forward) {
            new TSGForwardExpander(startNode, edgeTime, edge, exprInWhere, jg, this.reader, this.registry).expand();
         }
      } else {
         if (hasMaxTraversal) {
            edgeTime = 0L;
         } else if (hasMinTraversal) {
            edgeTime = Long.MAX_VALUE;
         }
         long nodeId = Long.parseLong(pattern.substring(pattern.indexOf(':') + 1, pattern.indexOf('}')));
         EntityNode startNode = this.registry.nodeById(nodeId);
         if (startNode == null) {
            System.err.println("No matching start node found for forward traversal.");
            return jg;
         }
         int startVid = this.registry.vidOf(startNode);
         for (TSGReader.RawEdge raw : this.reader.outgoingEdges(startVid)) {
            long candidate = "starttime".equalsIgnoreCase(property) ? raw.startNs : raw.endNs;
            if (hasMaxTraversal && edgeTime < candidate) {
               edgeTime = candidate;
            } else if (hasMinTraversal && edgeTime > candidate) {
               edgeTime = candidate;
            }
         }
         new TSGForwardExpander(startNode, edgeTime, edge, exprInWhere, jg, this.reader, this.registry).expand();
      }

      return jg;
   }

   private static int labelToKindCode(String label) {
      if (TSGNodeRegistry.LABEL_PROCESS.equals(label)) {
         return TSGReader.KIND_PROCESS;
      }
      if (TSGNodeRegistry.LABEL_FILE.equals(label)) {
         return TSGReader.KIND_FILE;
      }
      if (TSGNodeRegistry.LABEL_NETWORK.equals(label)) {
         return TSGReader.KIND_NETWORK;
      }
      throw new IllegalArgumentException("Unknown vertex label: " + label);
   }

   private static String stripCidrSuffix(String value) {
      if (value.endsWith("/32")) {
         return value.substring(0, value.length() - 3);
      }
      if (value.endsWith("/128")) {
         return value.substring(0, value.length() - 4);
      }
      return value;
   }
}
