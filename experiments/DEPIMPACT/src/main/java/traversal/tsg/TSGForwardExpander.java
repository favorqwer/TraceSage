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
 * Causally valid forward BFS expander reading outgoing edges directly from TSGReader.
 * Mirrors Neo4jForwardExpander semantics with zero database overhead.
 */
public final class TSGForwardExpander {
   private final EntityNode startNode;
   private final long edgeTime;
   private final Expression exprInWhere;
   private final DirectedPseudograph<EntityNode, EventEdge> jg;
   private final TSGReader reader;
   private final TSGNodeRegistry registry;
   private final HashMap<EntityNode, Long> timeMap = new HashMap<>();

   public TSGForwardExpander(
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
         String op = TSGBackwardExpander.extractOperator(whereStr);

         while (!queue.isEmpty()) {
            EntityNode curNode = queue.poll();
            long curThreshold = this.timeMap.get(curNode);
            int curVid = this.registry.vidOf(curNode);
            List<TSGReader.RawEdge> outgoing = this.reader.outgoingEdges(curVid);

            for (TSGReader.RawEdge raw : outgoing) {
               long lhs = lhsIsStart ? raw.startNs : raw.endNs;
               if (!TSGBackwardExpander.compare(lhs, op, curThreshold)) {
                  continue;
               }
               EntityNode eNode = this.registry.nodeByVid(raw.dstVid);
               if (eNode == null) {
                  continue;
               }
               if (!this.jg.containsVertex(eNode)) {
                  this.jg.addVertex(eNode);
                  queue.offer(eNode);
               }

               long thresholdForSink = propIsStart ? raw.startNs : raw.endNs;
               if (useMax) {
                  this.timeMap.putIfAbsent(eNode, 0L);
                  if (this.timeMap.get(eNode) < thresholdForSink) {
                     this.timeMap.put(eNode, thresholdForSink);
                  }
               } else if (useMin) {
                  this.timeMap.putIfAbsent(eNode, Long.MAX_VALUE);
                  if (this.timeMap.get(eNode) > thresholdForSink) {
                     this.timeMap.put(eNode, thresholdForSink);
                  }
               }

               EventEdge e = TSGBackwardExpander.toEventEdge(curNode, eNode, raw);
               if (!this.jg.containsEdge(e)) {
                  this.jg.addEdge(curNode, eNode, e);
               }
            }
         }
      } else {
         while (!queue.isEmpty()) {
            EntityNode curNode = queue.poll();
            int curVid = this.registry.vidOf(curNode);
            for (TSGReader.RawEdge raw : this.reader.outgoingEdges(curVid)) {
               EntityNode eNode = this.registry.nodeByVid(raw.dstVid);
               if (eNode == null) {
                  continue;
               }
               if (!this.jg.containsVertex(eNode)) {
                  this.jg.addVertex(eNode);
                  queue.offer(eNode);
               }
               EventEdge e = TSGBackwardExpander.toEventEdge(curNode, eNode, raw);
               if (!this.jg.containsEdge(e)) {
                  this.jg.addEdge(curNode, eNode, e);
               }
            }
         }
      }
   }
}
