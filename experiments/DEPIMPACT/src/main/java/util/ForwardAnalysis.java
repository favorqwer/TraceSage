package util;

import java.math.BigDecimal;
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import model.EntityNode;
import model.EventEdge;
import org.jgrapht.graph.DirectedPseudograph;

/**
 * ForwardAnalysis - 内存因果子图的前向影响分析
 *
 * 支持单起点与多起点（用于同 (src_ip, dst_ip, dst_port) 临时端口组联合前向扩展），
 * 维护 earliestReached 并在更早因果路径到达已访问节点时重入队补扫。
 */
public class ForwardAnalysis {
   private final DirectedPseudograph<EntityNode, EventEdge> input;

   public ForwardAnalysis(DirectedPseudograph<EntityNode, EventEdge> graph) {
      this.input = graph;
   }

   public DirectedPseudograph<EntityNode, EventEdge> forwardLimitedByTime(EntityNode start, BigDecimal poiTime) {
      if (start == null) {
         return new DirectedPseudograph<>(EventEdge.class);
      }
      return forwardLimitedByTimeMulti(Collections.singletonList(start), poiTime);
   }

   public DirectedPseudograph<EntityNode, EventEdge> forwardLimitedByTimeMulti(Collection<EntityNode> starts, BigDecimal poiTime) {
      DirectedPseudograph<EntityNode, EventEdge> res = new DirectedPseudograph<>(EventEdge.class);
      if (starts == null || starts.isEmpty()) {
         return res;
      }

      Map<EntityNode, BigDecimal> earliestReached = new HashMap<>();
      Set<EntityNode> inQueue = new HashSet<>();
      Queue<EntityNode> queue = new ArrayDeque<>();

      for (EntityNode start : starts) {
         if (start == null || !this.input.containsVertex(start)) {
            continue;
         }
         res.addVertex(start);
         earliestReached.put(start, null);
         if (inQueue.add(start)) {
            queue.offer(start);
         }
      }

      while (!queue.isEmpty()) {
         EntityNode cur = queue.poll();
         inQueue.remove(cur);
         BigDecimal earliestStart = earliestReached.get(cur);

         Set<EventEdge> outgoing = this.input.outgoingEdgesOf(cur);
         for (EventEdge out : outgoing) {
            BigDecimal edgeStart = out.getStartTime();
            if (poiTime != null && edgeStart != null && edgeStart.compareTo(poiTime) > 0) {
               continue;
            }
            if (earliestStart != null && edgeStart != null && edgeStart.compareTo(earliestStart) < 0) {
               continue;
            }

            EntityNode target = out.getSink();
            res.addVertex(target);
            if (!res.containsEdge(out)) {
               res.addEdge(cur, target, out);
            }

            if (!earliestReached.containsKey(target)) {
               earliestReached.put(target, edgeStart);
               if (inQueue.add(target)) {
                  queue.offer(target);
               }
            } else {
               BigDecimal prev = earliestReached.get(target);
               if (prev != null && edgeStart != null && edgeStart.compareTo(prev) < 0) {
                  earliestReached.put(target, edgeStart);
                  if (inQueue.add(target)) {
                     queue.offer(target);
                  }
               }
            }
         }
      }
      return res;
   }
}
