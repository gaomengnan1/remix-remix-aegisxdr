import * as THREE from 'three';
import type {
  KnownAttackPathNodeType,
  SanitizedAttackGraph,
  SanitizedAttackLink,
  SanitizedAttackNode,
} from '../../../utils/attackPathBuilder';

export interface PositionedAttackNode extends SanitizedAttackNode {
  layer: number;
  lane: number;
  position: THREE.Vector3;
}

export interface RoutedAttackEdge extends SanitizedAttackLink {
  sourceNode: PositionedAttackNode;
  targetNode: PositionedAttackNode;
  waypoints: THREE.Vector3[];
  curve: THREE.CurvePath<THREE.Vector3>;
  midpoint: THREE.Vector3;
}

export interface AttackPathLayoutResult {
  nodes: PositionedAttackNode[];
  edges: RoutedAttackEdge[];
  bounds: {
    minX: number;
    maxX: number;
    minZ: number;
    maxZ: number;
    center: THREE.Vector3;
    spanX: number;
    spanZ: number;
  };
}

const TYPE_SEMANTIC_RANK: Record<KnownAttackPathNodeType | '未知类型', number> = {
  攻击者: 0,
  互联网: 1,
  边界防火墙: 2,
  区域: 3,
  IP: 4,
  未知类型: 4,
  端口: 5,
  漏洞: 6,
};

function buildRoundedPolylineCurve(points: THREE.Vector3[], cornerRadius = 0.36): THREE.CurvePath<THREE.Vector3> {
  const path = new THREE.CurvePath<THREE.Vector3>();
  if (points.length < 2) return path;
  if (points.length === 2) {
    path.add(new THREE.LineCurve3(points[0].clone(), points[1].clone()));
    return path;
  }

  let cursor = points[0].clone();
  for (let i = 1; i < points.length - 1; i++) {
    const prev = points[i - 1];
    const curr = points[i];
    const next = points[i + 1];

    const vIn = curr.clone().sub(prev);
    const vOut = next.clone().sub(curr);
    const lenIn = vIn.length();
    const lenOut = vOut.length();

    if (lenIn < 0.001 || lenOut < 0.001) continue;

    const dirIn = vIn.clone().normalize();
    const dirOut = vOut.clone().normalize();

    // 若两段近乎共线，则无需圆角过渡
    if (dirIn.dot(dirOut) > 0.995) {
      path.add(new THREE.LineCurve3(cursor, curr.clone()));
      cursor = curr.clone();
      continue;
    }

    const r = Math.min(cornerRadius, lenIn * 0.42, lenOut * 0.42);
    const pBefore = curr.clone().addScaledVector(dirIn, -r);
    const pAfter = curr.clone().addScaledVector(dirOut, r);

    if (cursor.distanceTo(pBefore) > 0.002) {
      path.add(new THREE.LineCurve3(cursor, pBefore));
    }
    path.add(new THREE.QuadraticBezierCurve3(pBefore, curr.clone(), pAfter));
    cursor = pAfter;
  }

  const last = points[points.length - 1];
  if (cursor.distanceTo(last) > 0.002) {
    path.add(new THREE.LineCurve3(cursor, last.clone()));
  }

  return path;
}

/**
 * 计算左到右（LR）分层有向图布局与三维折线路由。
 * 支持分支、跳层避让、跨 IP 横向跳板以及有环安全兜底。
 */
export function computeAttackPathLRLayout(graph: SanitizedAttackGraph): AttackPathLayoutResult {
  if (graph.nodes.length === 0) {
    return {
      nodes: [],
      edges: [],
      bounds: {
        minX: -2,
        maxX: 2,
        minZ: -2,
        maxZ: 2,
        center: new THREE.Vector3(0, 0.5, 0),
        spanX: 4,
        spanZ: 4,
      },
    };
  }

  const nodeById = new Map<string, SanitizedAttackNode>();
  const outgoing = new Map<string, string[]>();
  const incoming = new Map<string, string[]>();

  for (const n of graph.nodes) {
    nodeById.set(n.id, n);
    outgoing.set(n.id, []);
    incoming.set(n.id, []);
  }

  for (const l of graph.links) {
    outgoing.get(l.source)?.push(l.target);
    incoming.get(l.target)?.push(l.source);
  }

  // 1. 最长路径拓扑层级分配（防环）
  const layerMap = new Map<string, number>();
  const visiting = new Set<string>();

  const computeDepth = (id: string): number => {
    const cached = layerMap.get(id);
    if (cached !== undefined) return cached;
    if (visiting.has(id)) return 0;

    visiting.add(id);
    const preds = incoming.get(id) ?? [];
    let best = 0;
    for (const p of preds) {
      best = Math.max(best, computeDepth(p) + 1);
    }
    visiting.delete(id);

    // 孤立或无入边节点按语义阶段给与轻微引导，避免全部堆在第 0 列
    if (preds.length === 0) {
      const node = nodeById.get(id);
      if (node && (outgoing.get(id)?.length ?? 0) === 0) {
        best = TYPE_SEMANTIC_RANK[node.nodeType] ?? 0;
      }
    }

    layerMap.set(id, best);
    return best;
  };

  for (const n of graph.nodes) {
    computeDepth(n.id);
  }

  // 2. 按层分组并用重心法（Barycenter）多次扫描减小交叉
  let maxLayer = 0;
  const layers = new Map<number, SanitizedAttackNode[]>();
  for (const n of graph.nodes) {
    const lyr = layerMap.get(n.id) ?? 0;
    maxLayer = Math.max(maxLayer, lyr);
    if (!layers.has(lyr)) layers.set(lyr, []);
    layers.get(lyr)!.push(n);
  }

  const orderIndex = new Map<string, number>();
  for (let lyr = 0; lyr <= maxLayer; lyr++) {
    const bucket = layers.get(lyr) ?? [];
    bucket.sort((a, b) => {
      const ra = TYPE_SEMANTIC_RANK[a.nodeType] ?? 99;
      const rb = TYPE_SEMANTIC_RANK[b.nodeType] ?? 99;
      if (ra !== rb) return ra - rb;
      if (a.isTargetIp !== b.isTargetIp) return a.isTargetIp ? -1 : 1;
      return a.id.localeCompare(b.id);
    });
    bucket.forEach((n, idx) => orderIndex.set(n.id, idx));
  }

  for (let sweep = 0; sweep < 4; sweep++) {
    // Forward sweep
    for (let lyr = 1; lyr <= maxLayer; lyr++) {
      const bucket = layers.get(lyr);
      if (!bucket || bucket.length <= 1) continue;
      bucket.sort((a, b) => {
        const predsA = incoming.get(a.id) ?? [];
        const predsB = incoming.get(b.id) ?? [];
        const avgA =
          predsA.length > 0
            ? predsA.reduce((acc, pid) => acc + (orderIndex.get(pid) ?? 0), 0) / predsA.length
            : orderIndex.get(a.id) ?? 0;
        const avgB =
          predsB.length > 0
            ? predsB.reduce((acc, pid) => acc + (orderIndex.get(pid) ?? 0), 0) / predsB.length
            : orderIndex.get(b.id) ?? 0;
        if (Math.abs(avgA - avgB) > 0.01) return avgA - avgB;
        return (orderIndex.get(a.id) ?? 0) - (orderIndex.get(b.id) ?? 0);
      });
      bucket.forEach((n, idx) => orderIndex.set(n.id, idx));
    }

    // Backward sweep
    for (let lyr = maxLayer - 1; lyr >= 0; lyr--) {
      const bucket = layers.get(lyr);
      if (!bucket || bucket.length <= 1) continue;
      bucket.sort((a, b) => {
        const succA = outgoing.get(a.id) ?? [];
        const succB = outgoing.get(b.id) ?? [];
        const avgA =
          succA.length > 0
            ? succA.reduce((acc, sid) => acc + (orderIndex.get(sid) ?? 0), 0) / succA.length
            : orderIndex.get(a.id) ?? 0;
        const avgB =
          succB.length > 0
            ? succB.reduce((acc, sid) => acc + (orderIndex.get(sid) ?? 0), 0) / succB.length
            : orderIndex.get(b.id) ?? 0;
        if (Math.abs(avgA - avgB) > 0.01) return avgA - avgB;
        return (orderIndex.get(a.id) ?? 0) - (orderIndex.get(b.id) ?? 0);
      });
      bucket.forEach((n, idx) => orderIndex.set(n.id, idx));
    }
  }

  // 3. 映射三维舞台坐标 (LR: -X -> +X, 分支: Z)
  const layerSpacingX = 4.15;
  const laneSpacingZ = 3.15;
  const positionedMap = new Map<string, PositionedAttackNode>();
  const positionedNodes: PositionedAttackNode[] = [];

  for (let lyr = 0; lyr <= maxLayer; lyr++) {
    const bucket = layers.get(lyr) ?? [];
    const x = (lyr - maxLayer / 2) * layerSpacingX;
    const count = bucket.length;

    bucket.forEach((node, idx) => {
      const z = (idx - (count - 1) / 2) * laneSpacingZ;
      const positioned: PositionedAttackNode = {
        ...node,
        layer: lyr,
        lane: idx,
        position: new THREE.Vector3(x, 0, z),
      };
      positionedMap.set(node.id, positioned);
      positionedNodes.push(positioned);
    });
  }

  // 4. 构造三维折线（polyline）并从底座边缘平滑引出
  const edgeBaseY = 0.14;
  const edgeExitOffsetX = 0.85;
  const sourcePortCounter = new Map<string, number>();
  const targetPortCounter = new Map<string, number>();
  const sourceTotals = new Map<string, number>();
  const targetTotals = new Map<string, number>();

  for (const l of graph.links) {
    sourceTotals.set(l.source, (sourceTotals.get(l.source) ?? 0) + 1);
    targetTotals.set(l.target, (targetTotals.get(l.target) ?? 0) + 1);
  }

  const routedEdges: RoutedAttackEdge[] = [];

  for (const link of graph.links) {
    const src = positionedMap.get(link.source);
    const dst = positionedMap.get(link.target);
    if (!src || !dst) continue;

    const srcIdx = sourcePortCounter.get(src.id) ?? 0;
    sourcePortCounter.set(src.id, srcIdx + 1);
    const dstIdx = targetPortCounter.get(dst.id) ?? 0;
    targetPortCounter.set(dst.id, dstIdx + 1);

    const srcTotal = sourceTotals.get(src.id) ?? 1;
    const dstTotal = targetTotals.get(dst.id) ?? 1;

    const srcFanZ = (srcIdx - (srcTotal - 1) / 2) * 0.26;
    const dstFanZ = (dstIdx - (dstTotal - 1) / 2) * 0.26;

    const forward = dst.position.x >= src.position.x;
    const startX = src.position.x + (forward ? edgeExitOffsetX : -edgeExitOffsetX);
    const endX = dst.position.x + (forward ? -edgeExitOffsetX : edgeExitOffsetX);
    const startZ = src.position.z + srcFanZ;
    const endZ = dst.position.z + dstFanZ;

    const start = new THREE.Vector3(startX, edgeBaseY, startZ);
    const end = new THREE.Vector3(endX, edgeBaseY, endZ);

    const layerSpan = Math.abs(dst.layer - src.layer);
    const waypoints: THREE.Vector3[] = [start];

    const hasObstacleInBetween =
      layerSpan > 1 &&
      positionedNodes.some(
        (n) =>
          n.id !== src.id &&
          n.id !== dst.id &&
          n.position.x > Math.min(src.position.x, dst.position.x) + 0.5 &&
          n.position.x < Math.max(src.position.x, dst.position.x) - 0.5 &&
          Math.abs(n.position.z - (startZ + endZ) * 0.5) < 1.35
      );

    if (hasObstacleInBetween) {
      const detourZ =
        (startZ + endZ) * 0.5 >= 0
          ? Math.max(startZ, endZ) + 1.85
          : Math.min(startZ, endZ) - 1.85;
      const leadX = startX + (forward ? 0.85 : -0.85);
      const tailX = endX + (forward ? -0.85 : 0.85);
      waypoints.push(
        new THREE.Vector3(leadX, edgeBaseY, startZ),
        new THREE.Vector3(leadX, edgeBaseY, detourZ),
        new THREE.Vector3(tailX, edgeBaseY, detourZ),
        new THREE.Vector3(tailX, edgeBaseY, endZ)
      );
    } else if (Math.abs(startZ - endZ) > 0.08 || !forward) {
      const fanOffset = (srcIdx - (srcTotal - 1) / 2) * 0.3;
      const midX = (startX + endX) * 0.5 + (forward ? fanOffset : 0);
      waypoints.push(
        new THREE.Vector3(midX, edgeBaseY, startZ),
        new THREE.Vector3(midX, edgeBaseY, endZ)
      );
    }

    waypoints.push(end);

    const curve = buildRoundedPolylineCurve(waypoints, 0.42);
    const midpoint = curve.getPointAt(0.5);

    routedEdges.push({
      ...link,
      sourceNode: src,
      targetNode: dst,
      waypoints,
      curve,
      midpoint,
    });
  }

  // 5. 计算紧凑包围盒（贴合底座与前方铭牌边界，让主体图标在视野中更大更清晰）
  let minX = Infinity;
  let maxX = -Infinity;
  let minZ = Infinity;
  let maxZ = -Infinity;
  for (const n of positionedNodes) {
    minX = Math.min(minX, n.position.x - 1.45);
    maxX = Math.max(maxX, n.position.x + 1.45);
    minZ = Math.min(minZ, n.position.z - 1.35);
    maxZ = Math.max(maxZ, n.position.z + 1.85);
  }
  for (const e of routedEdges) {
    for (const pt of e.waypoints) {
      minZ = Math.min(minZ, pt.z - 0.65);
      maxZ = Math.max(maxZ, pt.z + 0.65);
    }
  }

  return {
    nodes: positionedNodes,
    edges: routedEdges,
    bounds: {
      minX,
      maxX,
      minZ,
      maxZ,
      center: new THREE.Vector3((minX + maxX) * 0.5, 0.5, (minZ + maxZ) * 0.5),
      spanX: Math.max(8, maxX - minX),
      spanZ: Math.max(5, maxZ - minZ),
    },
  };
}
