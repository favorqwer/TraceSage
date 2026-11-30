package traversal.tsg;

import gql.Expression;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Queue;
import model.Edge;
import model.EntityNode;
import model.EventEdge;
import org.jgrapht.graph.DirectedPseudograph;
import util.ExpressionUtils;

/**
 * Causally valid backward BFS expander reading incoming edges directly from TSGReader.
 * Mirrors Neo4jBackwardExpander semantics with zero database overhead.
 */
public final class TSGBackwardExpander {
   private final EntityNode startNode;
   private final long edgeTime;
   private final Expression exprInWhere;
   private final DirectedPseudograph<EntityNode, EventEdge> jg;
   private final TSGReader reader;
   private final TSGNodeRegistry registry;
   private final HashMap<EntityNode, Long> timeMap = new HashMap<>();
   private TSGReader.RawEdge explicitPoi;

   public TSGBackwardExpander(
      EntityNode startNode, long edgeTime, Edge edge, Expression exprInWhere,
      DirectedPseudograph<EntityNode, EventEdge> jg, TSGReader reader, TSGNodeRegistry registry
   ) {
      this.startNode = startNode;
      this.edgeTime = edgeTime;
      this.exprInWhere = exprInWhere;
      this.jg = jg;
      this.reader = reader;
      this.registry = registry;
   }

   void setExplicitPoi(TSGReader.RawEdge explicitPoi) {
      this.explicitPoi = explicitPoi;
   }

   public void expand() {
      Queue<EntityNode> queue = new LinkedList<>();
      queue.offer(this.startNode);
      this.jg.addVertex(this.startNode);
      this.timeMap.putIfAbsent(this.startNode, this.edgeTime);

      if (this.exprInWhere.getTraversalExpression() != null) {
         Queue<String> expQueue = ExpressionUtils.extractExpFromWhere(this.exprInWhere.toString());
         String collectExp = ExpressionUtils.extractCollectExp(expQueue)
            .replaceAll("max\\s*\\(", "max(")
            .replaceAll("min\\s*\\(", "min(");
         boolean useMax = collectExp.contains("max(");
         boolean useMin = collectExp.contains("min(");
         String compareProp = collectExp.substring(collectExp.lastIndexOf('.'));
         boolean propIsStart = compareProp.contains("starttime");
         String whereStr = this.exprInWhere.toString();
         boolean lhsIsStart = whereStr.contains(".starttime");
         String op = extractOperator(whereStr);

         while (!queue.isEmpty()) {
            EntityNode curNode = queue.poll();
            long curThreshold = this.timeMap.get(curNode);
            int curVid = this.registry.vidOf(curNode);
            List<TSGReader.RawEdge> incoming = this.reader.incomingEdges(curVid);

            for (TSGReader.RawEdge raw : incoming) {
               long lhs = lhsIsStart ? raw.startNs : raw.endNs;
               if (!compare(lhs, op, curThreshold) && !matchesExplicitPoi(raw)) {
                  continue;
               }
               EntityNode sNode = this.registry.nodeByVid(raw.srcVid);
               if (sNode == null) {
                  continue;
               }
               if (!this.jg.containsVertex(sNode)) {
                  this.jg.addVertex(sNode);
                  queue.offer(sNode);
               }

               long thresholdForSource = propIsStart ? raw.startNs : raw.endNs;
               if (useMax) {
                  this.timeMap.putIfAbsent(sNode, 0L);
                  if (this.timeMap.get(sNode) < thresholdForSource) {
                     this.timeMap.put(sNode, thresholdForSource);
                  }
               } else if (useMin) {
                  this.timeMap.putIfAbsent(sNode, Long.MAX_VALUE);
                  if (this.timeMap.get(sNode) > thresholdForSource) {
                     this.timeMap.put(sNode, thresholdForSource);
                  }
               }

               EventEdge e = toEventEdge(sNode, curNode, raw);
               if (explicitPoi != null) {
                  e.trackSourceEvents();
               }
               if (!this.jg.containsEdge(e)) {
                  this.jg.addEdge(sNode, curNode, e);
               }
            }
         }
      } else {
         while (!queue.isEmpty()) {
            EntityNode curNode = queue.poll();
            int curVid = this.registry.vidOf(curNode);
            for (TSGReader.RawEdge raw : this.reader.incomingEdges(curVid)) {
               EntityNode sNode = this.registry.nodeByVid(raw.srcVid);
               if (sNode == null) {
                  continue;
               }
               if (!this.jg.containsVertex(sNode)) {
                  this.jg.addVertex(sNode);
                  queue.offer(sNode);
               }
               EventEdge e = toEventEdge(sNode, curNode, raw);
               if (!this.jg.containsEdge(e)) {
                  this.jg.addEdge(sNode, curNode, e);
               }
            }
         }
      }
   }

   private boolean matchesExplicitPoi(TSGReader.RawEdge raw) {
      return explicitPoi != null && raw.eventId == explicitPoi.eventId
            && raw.srcVid == explicitPoi.srcVid && raw.dstVid == explicitPoi.dstVid
            && raw.relCode == explicitPoi.relCode && raw.startNs == explicitPoi.startNs
            && raw.endNs == explicitPoi.endNs;
   }

   static EventEdge toEventEdge(EntityNode src, EntityNode dst, TSGReader.RawEdge raw) {
      EventEdge e = new EventEdge(src, dst, raw.eventId, raw.optype, raw.amount, raw.startNs, raw.endNs, "", "");
      if (raw.result != null) {
         e.setResult(raw.result);
      }
      return e;
   }

   static String extractOperator(String whereStr) {
      if (whereStr.contains("<=")) {
         return "<=";
      }
      if (whereStr.contains(">=")) {
         return ">=";
      }
      if (whereStr.contains("<")) {
         return "<";
      }
      if (whereStr.contains(">")) {
         return ">";
      }
      return "=";
   }

   static boolean compare(long lhs, String op, long rhs) {
      switch (op) {
         case "<":
            return lhs < rhs;
         case "<=":
            return lhs <= rhs;
         case ">":
            return lhs > rhs;
         case ">=":
            return lhs >= rhs;
         case "=":
            return lhs == rhs;
         default:
            return false;
      }
   }
}
