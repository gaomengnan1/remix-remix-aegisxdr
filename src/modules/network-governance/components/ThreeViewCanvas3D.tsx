import React, { useEffect, useRef } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import {
  AssetPort,
  DrillLevel,
  NetworkAsset,
  NetworkSubnet,
  NetworkZone,
} from '../types/topology';
import {
  CameraGoal,
  EnrichedRealRelation,
  ExposureQueryResult,
  IndirectAccessPath,
  IndirectDirectionFilter,
  IndirectLayoutStyle,
  IpTrafficDirectionFilter,
  PolicyReachableEdge,
  PortShieldVisualState,
  RelationDecision,
  ThreeViewSelectedEntity,
  ViewKey,
} from '../types/threeView';
import { View1ComputedModel, getCriticalVulns } from '../engine/threeViewEngine';
import { buildParticleGeodesicSphere } from './clusterSphereBuilder';
import {
  AggregationMode,
  computeClusterScenePlan,
} from '../engine/clusterLayoutEngine';

export interface ThreeViewCanvasProps {
  activeView: ViewKey;
  zones: NetworkZone[];
  subnets: NetworkSubnet[];
  assets: NetworkAsset[];
  worldRadius: number;
  drillLevel: DrillLevel;
  activeZoneId: string | null;
  activeSubnetId: string | null;
  activeIpId: string | null;
  activePortId: string | null;
  selectedEntity: ThreeViewSelectedEntity;
  cameraGoal: CameraGoal | null;
  // View 1
  view1Model: View1ComputedModel;
  // View 2
  view2VisibleRelations: EnrichedRealRelation[];
  relationDecisions: Record<string, RelationDecision>;
  exposureQuery: ExposureQueryResult | null;
  // View 3
  view3Edges: PolicyReachableEdge[];
  shieldMap: Map<string, PortShieldVisualState>;
  isSimulatingDrafts: boolean;
  // Adaptive cluster aggregation toggle ('auto' = geodesic particle spheres at L1/L2, 'expanded' = full flat cloud)
  aggregationMode?: AggregationMode;
  // L4 IP Spotlight traffic filter & indirect multi-hop paths
  ipTrafficFilter?: IpTrafficDirectionFilter;
  onChangeIpTrafficFilter?: (f: IpTrafficDirectionFilter) => void;
  indirectDirectionFilter?: IndirectDirectionFilter;
  onChangeIndirectDirectionFilter?: (f: IndirectDirectionFilter) => void;
  indirectLayoutStyle?: IndirectLayoutStyle;
  indirectPaths?: IndirectAccessPath[];
  selectedIndirectPathId?: string | null;
  onSelectIndirectPath?: (pathId: string | null) => void;
  ipTrafficCounts?: { inbound: number; outbound: number; indirect: number };
  // Callbacks
  onSelectEntity: (entity: ThreeViewSelectedEntity) => void;
  onDrillZone: (zoneId: string) => void;
  onDrillSubnet: (subnetId: string) => void;
  onDrillIp: (assetId: string) => void;
  onDrillPort: (assetId: string, portId: string) => void;
  onFocusView1Ip: (assetId: string | null) => void;
  onPortContextMenu: (payload: {
    x: number;
    y: number;
    asset: NetworkAsset;
    port: AssetPort;
  }) => void;
  onBackgroundClick: () => void;
}

type PickTarget =
  | { type: 'zone'; id: string }
  | { type: 'subnet'; id: string }
  | { type: 'ip'; id: string }
  | { type: 'port'; id: string; assetId: string }
  | { type: 'v1_pair'; id: string }
  | { type: 'v2_relation'; id: string }
  | { type: 'v3_edge'; id: string }
  | { type: 'indirect_edge'; id: string; pathId: string };

interface LabelAnchor {
  id: string;
  worldPos: THREE.Vector3;
  html: string;
  priority: number;
  maxWidth?: number;
  target: PickTarget;
  kind: 'zone' | 'subnet' | 'ip' | 'port' | 'edge';
  borderColor?: string;
  glowShadow?: string;
  /** Cluster-mode metadata for instant hover spotlight isolation */
  clusterId?: string;
  trunkEndpoints?: [string, string];
  hoverOnly?: boolean;
  isMultiline?: boolean;
  /** L3 subnet hover spotlight key ('ip:...' or 'ext:...') */
  subnetHoverKey?: string;
  /** Non-interactive ring guide badge */
  isPassiveBadge?: boolean;
}

interface FlowParticle {
  curve: THREE.QuadraticBezierCurve3;
  sprite: THREE.Sprite;
  progress: number;
  speed: number;
  targetShieldMat?: THREE.ShaderMaterial;
  hitT?: number;
  hitLocalDir?: THREE.Vector3;
  crossed?: boolean;
}

interface ShieldAnimEntry {
  material: THREE.ShaderMaterial;
  impactAge: number;
  impactDuration: number;
  active: boolean;
}

interface DynamicBundle {
  pickables: THREE.Object3D[];
  instancedPickMesh: THREE.InstancedMesh | null;
  instancedAssetIds: string[];
  nebulaMaterials: THREE.ShaderMaterial[];
  rotatingObjects: Array<{ obj: THREE.Object3D; speedY: number }>;
  pulseRings: Array<{ mesh: THREE.Object3D; baseScale: number; phase: number }>;
  flows: FlowParticle[];
  shieldAnims: Map<THREE.ShaderMaterial, ShieldAnimEntry>;
  labels: LabelAnchor[];
  portMap: Map<string, { asset: NetworkAsset; port: AssetPort }>;
  isClusterMode: boolean;
  clusterDimHandlers: Map<string, (factor: number) => void>;
  clusterTrunkRefs: Array<{
    fromId: string;
    toId: string;
    setDim: (factor: number) => void;
  }>;
  denseAssetMeta: Map<string, { ip: string; hostname: string; portCount: number; colorHex: string; pos: THREE.Vector3 }>;
  subnetEdgeRefs: Array<{
    fromKey: string;
    toKey: string;
    setDim: (factor: number) => void;
  }>;
  edgeHoverMeta: Map<string, { html: string; borderColor: string }>;
  ipHoverMeta: Map<string, { html: string; borderColor: string; pos: THREE.Vector3 }>;
  edgeOpacityRefs: Map<
    string,
    { mat: THREE.LineBasicMaterial | THREE.LineDashedMaterial; baseOp: number }
  >;
}

// =========================================================================
// DETERMINISTIC RNG & PROCEDURAL TEXTURES
// =========================================================================
function seededRandom(seed: number): () => number {
  let s = (Math.floor(seed) % 2147483647 + 2147483647) % 2147483647;
  if (s <= 0) s = 1;
  return () => {
    s = (s * 16807) % 2147483647;
    return (s - 1) / 2147483646;
  };
}

let cachedGlowTex: THREE.CanvasTexture | null = null;
function getGlowTexture(): THREE.CanvasTexture {
  if (cachedGlowTex) return cachedGlowTex;
  const size = 128;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d')!;
  const half = size / 2;
  const grad = ctx.createRadialGradient(half, half, 0, half, half, half);
  grad.addColorStop(0, 'rgba(255,255,255,1.0)');
  grad.addColorStop(0.18, 'rgba(255,255,255,0.72)');
  grad.addColorStop(0.42, 'rgba(255,255,255,0.24)');
  grad.addColorStop(0.74, 'rgba(255,255,255,0.05)');
  grad.addColorStop(1, 'rgba(255,255,255,0.0)');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, size, size);
  cachedGlowTex = new THREE.CanvasTexture(canvas);
  cachedGlowTex.needsUpdate = true;
  return cachedGlowTex;
}

let cachedParticleTex: THREE.CanvasTexture | null = null;
function getParticleTexture(): THREE.CanvasTexture {
  if (cachedParticleTex) return cachedParticleTex;
  const size = 64;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d')!;
  const half = size / 2;
  const grad = ctx.createRadialGradient(half, half, 0, half, half, half);
  grad.addColorStop(0, 'rgba(255,255,255,1.0)');
  grad.addColorStop(0.35, 'rgba(255,255,255,0.88)');
  grad.addColorStop(0.68, 'rgba(255,255,255,0.24)');
  grad.addColorStop(1, 'rgba(255,255,255,0.0)');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, size, size);
  cachedParticleTex = new THREE.CanvasTexture(canvas);
  cachedParticleTex.needsUpdate = true;
  return cachedParticleTex;
}

// =========================================================================
// PRESERVED VERBATIM: 3-LAYER VOLUMETRIC SPHERICAL PARTICLE SHADER
// =========================================================================
function createVolumetricNebulaLayer(
  seed: number,
  radius: number,
  count: number,
  baseColor: THREE.Color,
  basePointSize: number,
  opacity: number,
  mode: 'volume' | 'halo' = 'volume'
): { points: THREE.Points; material: THREE.ShaderMaterial } {
  const rng = seededRandom(seed);
  const pos = new Float32Array(count * 3);
  const col = new Float32Array(count * 3);
  const sizes = new Float32Array(count);
  const alphas = new Float32Array(count);
  const phases = new Float32Array(count);

  const isWarm = baseColor.r >= baseColor.b;
  const isRoseRed = baseColor.r > 0.85 && baseColor.g < 0.55;
  const hotCoreTint = isRoseRed
    ? new THREE.Color(0xfff1f2)
    : isWarm
    ? new THREE.Color(0xfffbeb)
    : new THREE.Color(0xeef2ff);
  const deepEdgeTint = isRoseRed
    ? new THREE.Color(0xe11d48)
    : isWarm
    ? new THREE.Color(0xd97706)
    : new THREE.Color(0x6366f1);

  for (let i = 0; i < count; i++) {
    const theta = rng() * Math.PI * 2;
    const u = rng() * 2 - 1;
    const phi = Math.acos(u);

    let rNorm: number;
    if (mode === 'volume') {
      rNorm = Math.pow(rng(), 0.62);
    } else {
      rNorm = 0.78 + Math.pow(rng(), 0.85) * 0.6;
    }
    const r = radius * rNorm;
    pos[i * 3] = Math.sin(phi) * Math.cos(theta) * r;
    pos[i * 3 + 1] = Math.cos(phi) * r;
    pos[i * 3 + 2] = Math.sin(phi) * Math.sin(theta) * r;

    const c = baseColor.clone();
    if (mode === 'volume') {
      const centerGlow = Math.pow(1.0 - rNorm, 1.75);
      c.lerp(hotCoreTint, centerGlow * 0.62 + Math.pow(rng(), 3.2) * 0.34);
      if (rNorm > 0.68 && rng() < 0.45) {
        c.lerp(deepEdgeTint, 0.25 + rng() * 0.22);
      }
    } else {
      c.lerp(hotCoreTint, Math.pow(rng(), 2.1) * 0.45);
      if (rng() < 0.35) {
        c.lerp(deepEdgeTint, 0.28);
      }
    }
    col[i * 3] = c.r;
    col[i * 3 + 1] = c.g;
    col[i * 3 + 2] = c.b;

    const sizeRoll = rng();
    const sizeFactor =
      mode === 'halo'
        ? sizeRoll < 0.52
          ? 0.48 + rng() * 0.32
          : sizeRoll < 0.84
          ? 0.88 + rng() * 0.42
          : 1.42 + rng() * 0.58
        : sizeRoll < 0.6
        ? 0.38 + rng() * 0.3
        : sizeRoll < 0.9
        ? 0.74 + rng() * 0.38
        : 1.2 + rng() * 0.52;
    sizes[i] = basePointSize * sizeFactor;

    const radialAlpha =
      mode === 'volume'
        ? 0.44 + (1.0 - rNorm) * 0.56
        : Math.max(0.22, 1.0 - (rNorm - 0.78) * 1.15);
    alphas[i] = (0.34 + Math.pow(rng(), 0.75) * 0.66) * radialAlpha;
    phases[i] = rng() * Math.PI * 2;
  }

  const geo = new THREE.BufferGeometry();
  geo.setAttribute('position', new THREE.BufferAttribute(pos, 3));
  geo.setAttribute('color', new THREE.BufferAttribute(col, 3));
  geo.setAttribute('aSize', new THREE.BufferAttribute(sizes, 1));
  geo.setAttribute('aAlpha', new THREE.BufferAttribute(alphas, 1));
  geo.setAttribute('aPhase', new THREE.BufferAttribute(phases, 1));

  const mat = new THREE.ShaderMaterial({
    uniforms: {
      uTime: { value: 0 },
      uOpacity: { value: opacity },
      uRadius: { value: Math.max(radius, 0.05) },
      uPixelRatio: { value: Math.min(window.devicePixelRatio || 1, 2) },
    },
    vertexShader: `
      attribute float aSize;
      attribute float aAlpha;
      attribute float aPhase;
      varying vec3 vColor;
      varying float vAlpha;
      uniform float uTime;
      uniform float uRadius;
      uniform float uPixelRatio;
      void main() {
        vec4 centerMv = modelViewMatrix * vec4(0.0, 0.0, 0.0, 1.0);
        vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
        float relZ = clamp((mvPos.z - centerMv.z) / (uRadius * 1.35), -1.0, 1.0);
        float depthCue = 0.68 + 0.32 * (relZ * 0.5 + 0.5);
        float twinkle = 0.88 + 0.12 * sin(uTime * 1.9 + aPhase);
        vColor = color * (0.98 + 0.28 * (relZ * 0.5 + 0.5));
        vAlpha = aAlpha * depthCue * twinkle;
        float dist = max(1.0, -mvPos.z);
        gl_PointSize = clamp((aSize * 265.0 * uPixelRatio) / dist, 2.2, 16.0);
        gl_Position = projectionMatrix * mvPos;
      }
    `,
    fragmentShader: `
      uniform float uOpacity;
      varying vec3 vColor;
      varying float vAlpha;
      void main() {
        vec2 uv = gl_PointCoord - vec2(0.5);
        float d = length(uv);
        if (d > 0.5) discard;
        float disc = 1.0 - smoothstep(0.18, 0.45, d);
        float halo = exp(-d * d * 11.5) * 0.72;
        float intensity = clamp(disc * 0.98 + halo, 0.0, 1.0);
        gl_FragColor = vec4(vColor * 1.15, intensity * vAlpha * uOpacity);
      }
    `,
    vertexColors: true,
    transparent: true,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });

  return { points: new THREE.Points(geo, mat), material: mat };
}

// =========================================================================
// GEOMETRIC RING HELPERS (LIGHTWEIGHT PEDESTAL & ZONE/SUBNET ORBITS)
// =========================================================================
function createBasePedestalRing(
  radius: number,
  thickness: number,
  color: THREE.ColorRepresentation,
  opacity: number
): THREE.Mesh {
  const inner = Math.max(0.02, radius - thickness * 0.5);
  const outer = radius + thickness * 0.5;
  const geo = new THREE.RingGeometry(inner, outer, 64);
  geo.rotateX(-Math.PI / 2);
  const mat = new THREE.MeshBasicMaterial({
    color,
    transparent: true,
    opacity,
    side: THREE.DoubleSide,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
  return new THREE.Mesh(geo, mat);
}

function createHairlineCircle(
  radius: number,
  segments: number,
  color: THREE.ColorRepresentation,
  opacity: number
): THREE.LineLoop {
  const pts: THREE.Vector3[] = [];
  for (let i = 0; i < segments; i++) {
    const a = (i / segments) * Math.PI * 2;
    pts.push(new THREE.Vector3(Math.cos(a) * radius, 0, Math.sin(a) * radius));
  }
  const geo = new THREE.BufferGeometry().setFromPoints(pts);
  const mat = new THREE.LineBasicMaterial({
    color,
    transparent: true,
    opacity,
    depthWrite: false,
  });
  return new THREE.LineLoop(geo, mat);
}

function createDashedCircle(
  radius: number,
  segments: number,
  color: THREE.ColorRepresentation,
  opacity: number,
  dashSize = 0.26,
  gapSize = 0.2
): THREE.Line {
  const pts: THREE.Vector3[] = [];
  for (let i = 0; i <= segments; i++) {
    const a = (i / segments) * Math.PI * 2;
    pts.push(new THREE.Vector3(Math.cos(a) * radius, 0, Math.sin(a) * radius));
  }
  const geo = new THREE.BufferGeometry().setFromPoints(pts);
  const mat = new THREE.LineDashedMaterial({
    color,
    transparent: true,
    opacity,
    dashSize,
    gapSize,
    depthWrite: false,
  });
  const line = new THREE.Line(geo, mat);
  line.computeLineDistances();
  return line;
}

// =========================================================================
// PRESERVED VERBATIM: TEAL-CYAN OPTICAL THIN-FILM FRESNEL PORT SHIELD
// Supports 'enforced' (official teal-cyan), 'simulated' (draft_add preview),
// and 'removing' (draft_delete preview outline).
// =========================================================================
function buildPortShieldGroup(
  shield: PortShieldVisualState,
  portEntityRadius: number,
  dimmed: boolean
): {
  group: THREE.Group;
  material: THREE.ShaderMaterial;
  radius: number;
  yOffset: number;
} {
  const group = new THREE.Group();
  const isEnforced = shield.mode === 'enforced';
  const isSimulated = shield.mode === 'simulated';
  const isRemoving = shield.mode === 'removing';
  const isHealthy = shield.health === 'healthy';

  let tintHex = 0x0d9488;
  let rimHex = 0x2dd4bf;
  let topHiHex = 0xccfbf1;

  if (isEnforced && !isHealthy) {
    tintHex = shield.health === 'agent_offline' ? 0xf59e0b : 0xf43f5e;
    rimHex = shield.health === 'agent_offline' ? 0xfde68a : 0xfecdd3;
    topHiHex = rimHex;
  } else if (isSimulated) {
    tintHex = 0x0284c7;
    rimHex = 0x67e8f9;
    topHiHex = 0xe0f2fe;
  } else if (isRemoving) {
    tintHex = 0xb45309;
    rimHex = 0xfbbf24;
    topHiHex = 0xfef3c7;
  }

  const opacityFactor = (dimmed ? 0.42 : 1.0) * (isRemoving ? 0.48 : isSimulated ? 0.72 : 1.0);
  const domeRadius = portEntityRadius * 1.42;
  const domeYOffset = -portEntityRadius * 0.06;

  const domeMat = new THREE.ShaderMaterial({
    uniforms: {
      uTint: { value: new THREE.Color(tintHex) },
      uRim: { value: new THREE.Color(rimHex) },
      uTopHighlight: { value: new THREE.Color(topHiHex) },
      uBaseAlpha: { value: (isHealthy && isEnforced ? 0.008 : 0.014) * opacityFactor },
      uRimAlpha: { value: (isEnforced ? (isHealthy ? 0.68 : 0.52) : 0.56) * opacityFactor },
      uTopAlpha: { value: (isEnforced && isHealthy ? 0.72 : isSimulated ? 0.48 : 0.18) * opacityFactor },
      uImpactDir: { value: new THREE.Vector3(0, 1, 0) },
      uImpactColor: { value: new THREE.Color(0x34d399) },
      uImpactProgress: { value: 0.0 },
      uImpactStrength: { value: 0.0 },
    },
    vertexShader: `
      varying vec3 vNormalView;
      varying vec3 vViewDir;
      varying vec3 vLocalDir;
      void main() {
        vLocalDir = normalize(position);
        vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
        vNormalView = normalize(normalMatrix * normal);
        vViewDir = normalize(-mvPos.xyz);
        gl_Position = projectionMatrix * mvPos;
      }
    `,
    fragmentShader: `
      uniform vec3 uTint;
      uniform vec3 uRim;
      uniform vec3 uTopHighlight;
      uniform float uBaseAlpha;
      uniform float uRimAlpha;
      uniform float uTopAlpha;
      uniform vec3 uImpactDir;
      uniform vec3 uImpactColor;
      uniform float uImpactProgress;
      uniform float uImpactStrength;
      varying vec3 vNormalView;
      varying vec3 vViewDir;
      varying vec3 vLocalDir;
      void main() {
        float ndotv = clamp(abs(dot(vNormalView, vViewDir)), 0.0, 1.0);
        float fresnelBase = 1.0 - ndotv;

        float softFresnel = pow(fresnelBase, 2.7) * 0.42;
        float crispRim = smoothstep(0.24, 0.015, ndotv) * 0.78;

        // View-space curved glossy specular crescent along the upper-left glass rim
        vec3 keyDir = normalize(vec3(-0.46, 0.78, 0.42));
        float keyDot = clamp(dot(vNormalView, keyDir), 0.0, 1.0);
        float crescentBand = smoothstep(0.32, 0.72, fresnelBase) * (1.0 - smoothstep(0.92, 1.0, fresnelBase));
        float topArc = pow(keyDot, 5.5) * crescentBand * uTopAlpha;
        float topHotStreak = pow(keyDot, 16.0) * smoothstep(0.55, 0.88, fresnelBase) * uTopAlpha * 0.85;

        // Subtle soft caustic reflection at the very bottom rim
        vec3 bounceDir = normalize(vec3(0.08, -0.92, 0.38));
        float bottomBounce = pow(clamp(dot(vNormalView, bounceDir), 0.0, 1.0), 4.5) * pow(fresnelBase, 1.8) * uTopAlpha * 0.36;

        vec3 col = mix(uTint, uRim, clamp(crispRim * 0.82 + softFresnel * 0.55 + bottomBounce * 0.8, 0.0, 1.0));
        col = mix(col, uTopHighlight, clamp(topArc * 0.85 + topHotStreak * 1.15, 0.0, 0.92));
        float alpha = uBaseAlpha + (softFresnel + crispRim) * uRimAlpha + topArc * 0.48 + topHotStreak * 0.52 + bottomBounce * 0.32;

        // Event-triggered localized emerald allow pass-through glow (zero when idle)
        if (uImpactStrength > 0.002) {
          float ang = acos(clamp(dot(vLocalDir, normalize(uImpactDir)), -1.0, 1.0));
          float glow = exp(-ang * ang * 11.5) * uImpactStrength;
          col = mix(col, uImpactColor, clamp(glow * 0.9, 0.0, 0.85));
          alpha += glow * 0.3;
        }

        gl_FragColor = vec4(col, clamp(alpha, 0.0, 0.92));
      }
    `,
    transparent: true,
    depthWrite: false,
    side: THREE.FrontSide,
    blending: THREE.NormalBlending,
  });

  const domeMesh = new THREE.Mesh(new THREE.SphereGeometry(domeRadius, 48, 48), domeMat);
  domeMesh.position.y = domeYOffset;
  domeMesh.renderOrder = 6;
  group.add(domeMesh);

  // For simulated preview or removing preview, add a subtle dashed equator indicator to distinguish from official enforced shield
  if (isSimulated || isRemoving) {
    const dash = createDashedCircle(
      domeRadius * 1.06,
      56,
      isSimulated ? 0x67e8f9 : 0xfbbf24,
      dimmed ? 0.3 : 0.72,
      0.14,
      0.12
    );
    dash.position.y = domeYOffset;
    group.add(dash);
  }

  return { group, material: domeMat, radius: domeRadius, yOffset: domeYOffset };
}

function findCurveSphereHit(
  curve: THREE.QuadraticBezierCurve3,
  center: THREE.Vector3,
  radius: number
): { t: number; point: THREE.Vector3; localDir: THREE.Vector3 } | null {
  const steps = 40;
  let prevD = curve.getPoint(0).distanceTo(center) - radius;
  for (let i = 1; i <= steps; i++) {
    const t = i / steps;
    const p = curve.getPoint(t);
    const d = p.distanceTo(center) - radius;
    if (prevD > 0 && d <= 0) {
      let lo = (i - 1) / steps;
      let hi = t;
      for (let k = 0; k < 6; k++) {
        const mid = (lo + hi) * 0.5;
        if (curve.getPoint(mid).distanceTo(center) - radius > 0) lo = mid;
        else hi = mid;
      }
      const hitPt = curve.getPoint((lo + hi) * 0.5);
      const localDir = hitPt.clone().sub(center).normalize();
      return { t: (lo + hi) * 0.5, point: hitPt, localDir };
    }
    prevD = d;
  }
  return null;
}

function createDashedArc(
  radius: number,
  startAngle: number,
  endAngle: number,
  segments: number,
  colorHex: number,
  opacity: number,
  dashSize = 0.55,
  gapSize = 0.42
): THREE.Line {
  const pts: THREE.Vector3[] = [];
  for (let i = 0; i <= segments; i++) {
    const a = startAngle + (i / segments) * (endAngle - startAngle);
    pts.push(new THREE.Vector3(Math.cos(a) * radius, 0, Math.sin(a) * radius));
  }
  const geo = new THREE.BufferGeometry().setFromPoints(pts);
  const mat = new THREE.LineDashedMaterial({
    color: colorHex,
    transparent: true,
    opacity,
    dashSize,
    gapSize,
    depthWrite: false,
  });
  const line = new THREE.Line(geo, mat);
  line.computeLineDistances();
  return line;
}

function createCurveArrowhead(
  curve: THREE.QuadraticBezierCurve3,
  t: number,
  colorHex: number,
  opacity: number,
  scale = 1.0
): THREE.Mesh {
  const pt = curve.getPoint(t);
  const tangent = curve.getTangent(t).normalize();
  const geo = new THREE.ConeGeometry(0.19 * scale, 0.58 * scale, 8);
  const mat = new THREE.MeshBasicMaterial({
    color: colorHex,
    transparent: true,
    opacity,
    depthWrite: false,
  });
  const cone = new THREE.Mesh(geo, mat);
  cone.position.copy(pt);
  const up = new THREE.Vector3(0, 1, 0);
  cone.quaternion.setFromUnitVectors(up, tangent);
  return cone;
}

function getSemanticIpColor(asset: NetworkAsset, activeView: ViewKey, isAnomalousHost: boolean): string {
  const critCount = getCriticalVulns(asset).length;
  if (activeView === 'view1') {
    if (critCount >= 2) return '#FB7185'; // coral red: multi-critical vuln (严重风险)
    if (critCount === 1) return '#F59E0B'; // amber gold: single critical vuln (高危风险)
    return '#818CF8'; // cool indigo-violet: non-critical background asset (普通资产)
  }
  if (isAnomalousHost) return '#F59E0B';
  if (critCount >= 2) return '#FB7185'; // coral red: 严重风险（≥2 个关键漏洞）
  if (critCount === 1) return '#F59E0B'; // amber gold: 高危风险（1 个关键漏洞）
  if (asset.weakPasswords.length > 0 || asset.ports.some((pt) => pt.isHighRisk)) {
    return '#A78BFA'; // luminous violet: 中低关注 / 弱口令或高危端口
  }
  return '#818CF8'; // calm blue-violet: 普通正常资产
}

function getSemanticPortColor(
  port: AssetPort,
  asset: NetworkAsset,
  isAnomalous: boolean
): string {
  if (isAnomalous) return '#F59E0B';
  const hasCrit = asset.vulnerabilities.some(
    (v) => v.severity === 'critical' && v.portId === port.id
  );
  if (hasCrit) return '#FB923C';
  if (port.isHighRisk) return '#F59E0B';
  return '#818CF8';
}

function disposeObjectTree(root: THREE.Object3D) {
  root.traverse((obj) => {
    const anyObj = obj as THREE.Mesh & THREE.Points & THREE.Line & THREE.Sprite;
    if (anyObj.geometry) {
      anyObj.geometry.dispose();
    }
    if (anyObj.material) {
      const mats = Array.isArray(anyObj.material) ? anyObj.material : [anyObj.material];
      for (const m of mats) {
        // Do NOT dispose shared cached glow/particle textures
        m.dispose();
      }
    }
  });
  while (root.children.length > 0) {
    root.remove(root.children[0]);
  }
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// =========================================================================
// MAIN 3D CANVAS COMPONENT
// =========================================================================
export const ThreeViewCanvas3D: React.FC<ThreeViewCanvasProps> = (props) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const labelLayerRef = useRef<HTMLDivElement>(null);
  const propsRef = useRef<ThreeViewCanvasProps>(props);
  propsRef.current = props;

  const sceneRef = useRef<THREE.Scene | null>(null);
  const cameraRef = useRef<THREE.PerspectiveCamera | null>(null);
  const controlsRef = useRef<OrbitControls | null>(null);
  const dynamicGroupRef = useRef<THREE.Group | null>(null);
  const bundleRef = useRef<DynamicBundle>({
    pickables: [],
    instancedPickMesh: null,
    instancedAssetIds: [],
    nebulaMaterials: [],
    rotatingObjects: [],
    pulseRings: [],
    flows: [],
    shieldAnims: new Map(),
    labels: [],
    portMap: new Map(),
    isClusterMode: false,
    clusterDimHandlers: new Map(),
    clusterTrunkRefs: [],
    denseAssetMeta: new Map(),
    subnetEdgeRefs: [],
    edgeHoverMeta: new Map(),
    ipHoverMeta: new Map(),
    edgeOpacityRefs: new Map(),
  });
  const hoveredClusterIdRef = useRef<string | null>(null);
  const hoveredSubnetKeyRef = useRef<string | null>(null);
  const hoveredDenseIpIdRef = useRef<string | null>(null);
  const hoveredRoleIpIdRef = useRef<string | null>(null);
  const hoveredEdgeRef = useRef<{ key: string; x: number; y: number } | null>(null);
  const hoverTooltipElRef = useRef<HTMLDivElement | null>(null);
  const camAnimRef = useRef<{
    active: boolean;
    targetPos: THREE.Vector3;
    targetLook: THREE.Vector3;
  }>({
    active: false,
    targetPos: new THREE.Vector3(0, 26, 40),
    targetLook: new THREE.Vector3(0, 0, 0),
  });
  const labelElPoolRef = useRef<Map<string, HTMLButtonElement>>(new Map());

  // 1. Mount Three.js renderer, scene, OrbitControls, starfield, pointer events, animation loop
  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const width = container.clientWidth || window.innerWidth;
    const height = container.clientHeight || window.innerHeight;

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x070614);
    scene.fog = new THREE.FogExp2(0x070614, 0.0018);
    sceneRef.current = scene;

    const camera = new THREE.PerspectiveCamera(46, width / height, 0.2, 600);
    camera.position.set(0, 28, 42);
    cameraRef.current = camera;

    const renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: false,
      powerPreference: 'high-performance',
    });
    const gl = renderer.getContext();
    let isSoftwareGl = false;
    try {
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      const rendererStr = dbg ? String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL)) : '';
      isSoftwareGl = /swiftshader|llvmpipe|software|angle.*basic/i.test(rendererStr);
    } catch {
      isSoftwareGl = false;
    }

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, isSoftwareGl ? 1 : 2));
    renderer.setSize(width, height);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.24;
    container.appendChild(renderer.domElement);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.075;
    controls.maxPolarAngle = Math.PI * 0.485;
    controls.minDistance = 4.2;
    controls.maxDistance = 320;
    controls.target.set(0, 0, 0);
    controlsRef.current = controls;

    // Cancel camera tween if user manually interacts
    const onControlStart = () => {
      camAnimRef.current.active = false;
    };
    controls.addEventListener('start', onControlStart);

    // Subtle deep-space ambient starfield (very faint so it never competes with real assets)
    const starCount = 520;
    const sRng = seededRandom(9001);
    const sPos = new Float32Array(starCount * 3);
    const sCol = new Float32Array(starCount * 3);
    for (let i = 0; i < starCount; i++) {
      const r = 95 + sRng() * 165;
      const th = sRng() * Math.PI * 2;
      const ph = Math.acos(sRng() * 1.4 - 0.5);
      sPos[i * 3] = Math.sin(ph) * Math.cos(th) * r;
      sPos[i * 3 + 1] = Math.cos(ph) * r * 0.65 - 12;
      sPos[i * 3 + 2] = Math.sin(ph) * Math.sin(th) * r;
      const tint = sRng() > 0.7 ? 0xa5b4fc : 0x64748b;
      const c = new THREE.Color(tint);
      sCol[i * 3] = c.r;
      sCol[i * 3 + 1] = c.g;
      sCol[i * 3 + 2] = c.b;
    }
    const starGeo = new THREE.BufferGeometry();
    starGeo.setAttribute('position', new THREE.BufferAttribute(sPos, 3));
    starGeo.setAttribute('color', new THREE.BufferAttribute(sCol, 3));
    const starMat = new THREE.PointsMaterial({
      size: 0.65,
      map: getParticleTexture(),
      vertexColors: true,
      transparent: true,
      opacity: 0.22,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    scene.add(new THREE.Points(starGeo, starMat));

    // Dynamic topology group
    const dynamicGroup = new THREE.Group();
    scene.add(dynamicGroup);
    dynamicGroupRef.current = dynamicGroup;

    // Raycasting
    const raycaster = new THREE.Raycaster();
    raycaster.params.Line = { threshold: 0.55 };
    const pointer = new THREE.Vector2();
    let downX = 0;
    let downY = 0;

    const pickAt = (clientX: number, clientY: number): PickTarget | null => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);

      const b = bundleRef.current;
      const rank = (t: PickTarget['type']) =>
        t === 'port'
          ? 0
          : t === 'ip'
          ? 1
          : t === 'v1_pair' || t === 'v2_relation' || t === 'v3_edge' || t === 'indirect_edge'
          ? 2
          : t === 'subnet'
          ? 3
          : 4;

      let best: PickTarget | null = null;
      let bestRank = 99;
      let bestDist = Infinity;

      const hits = raycaster.intersectObjects(b.pickables, false);
      for (const h of hits) {
        const t = h.object.userData.pickTarget as PickTarget | undefined;
        if (!t) continue;
        const r = rank(t.type);
        if (r < bestRank || (r === bestRank && h.distance < bestDist)) {
          bestRank = r;
          bestDist = h.distance;
          best = t;
        }
      }

      // Always test instanced outer-ring IP dots as rank-1 ('ip') so criss-crossing lines (rank 2) NEVER steal clicks from active IP dots!
      if (b.instancedPickMesh && bestRank >= 1) {
        const iHits = raycaster.intersectObject(b.instancedPickMesh, false);
        if (iHits.length > 0 && iHits[0].instanceId !== undefined) {
          const aid = b.instancedAssetIds[iHits[0].instanceId];
          if (aid && (1 < bestRank || iHits[0].distance < bestDist)) {
            best = { type: 'ip', id: aid };
            bestRank = 1;
            bestDist = iHits[0].distance;
          }
        }
      }
      return best;
    };

    const handlePickAction = (target: PickTarget) => {
      const p = propsRef.current;
      if (target.type === 'zone') {
        p.onDrillZone(target.id);
      } else if (target.type === 'subnet') {
        p.onDrillSubnet(target.id);
      } else if (target.type === 'ip') {
        p.onDrillIp(target.id);
        if (p.activeView === 'view1') {
          p.onFocusView1Ip(target.id);
        }
      } else if (target.type === 'port') {
        p.onDrillPort(target.assetId, target.id);
      } else if (target.type === 'v1_pair') {
        p.onSelectEntity({ type: 'v1_pair', id: target.id });
      } else if (target.type === 'v2_relation') {
        p.onSelectEntity({ type: 'v2_relation', id: target.id });
      } else if (target.type === 'v3_edge') {
        p.onSelectEntity({ type: 'v3_edge', id: target.id });
      } else if (target.type === 'indirect_edge') {
        p.onSelectIndirectPath?.(
          p.selectedIndirectPathId === target.pathId ? null : target.pathId
        );
      }
    };

    const onPointerDown = (e: PointerEvent) => {
      downX = e.clientX;
      downY = e.clientY;
    };

    const onPointerUp = (e: PointerEvent) => {
      if (e.button !== 0) return;
      const dist = Math.hypot(e.clientX - downX, e.clientY - downY);
      if (dist > 6) return;
      const target = pickAt(e.clientX, e.clientY);
      if (target) handlePickAction(target);
      else propsRef.current.onBackgroundClick();
    };

    const onDblClick = (e: MouseEvent) => {
      const target = pickAt(e.clientX, e.clientY);
      if (target) handlePickAction(target);
    };

    const onContextMenu = (e: MouseEvent) => {
      const target = pickAt(e.clientX, e.clientY);
      if (target && target.type === 'port') {
        e.preventDefault();
        const entry = bundleRef.current.portMap.get(target.id);
        if (entry) {
          propsRef.current.onPortContextMenu({
            x: e.clientX,
            y: e.clientY,
            asset: entry.asset,
            port: entry.port,
          });
        }
      }
    };

    const applyClusterHover = (nextClusterId: string | null) => {
      if (hoveredClusterIdRef.current === nextClusterId) return;
      hoveredClusterIdRef.current = nextClusterId;
      const b = bundleRef.current;
      if (!b.isClusterMode) return;

      if (!nextClusterId) {
        b.clusterDimHandlers.forEach((fn) => fn(1.0));
        b.clusterTrunkRefs.forEach((tr) => tr.setDim(1.0));
        return;
      }

      const connectedIds = new Set<string>([nextClusterId]);
      for (const tr of b.clusterTrunkRefs) {
        const hit = tr.fromId === nextClusterId || tr.toId === nextClusterId;
        if (hit) {
          connectedIds.add(tr.fromId);
          connectedIds.add(tr.toId);
        }
        tr.setDim(hit ? 1.45 : 0.08);
      }
      b.clusterDimHandlers.forEach((fn, cid) => {
        if (cid === nextClusterId) fn(1.18);
        else if (connectedIds.has(cid)) fn(0.95);
        else fn(0.14);
      });
    };

    const pickClusterIdAt = (clientX: number, clientY: number): string | null => {
      const b = bundleRef.current;
      if (!b.isClusterMode) return null;
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(b.pickables, false);
      for (const h of hits) {
        const cid = h.object.userData.clusterId as string | undefined;
        if (cid) return cid;
      }
      return null;
    };

    const applySubnetHover = (nextKey: string | null) => {
      if (hoveredSubnetKeyRef.current === nextKey) return;
      hoveredSubnetKeyRef.current = nextKey;
      const refs = bundleRef.current.subnetEdgeRefs;
      if (refs.length === 0) return;
      if (!nextKey) {
        for (let i = 0; i < refs.length; i++) refs[i].setDim(1.0);
        return;
      }
      for (let i = 0; i < refs.length; i++) {
        const r = refs[i];
        const hit = r.fromKey === nextKey || r.toKey === nextKey;
        r.setDim(hit ? 2.85 : 0.12);
      }
    };

    const pickSubnetHoverKeyAt = (clientX: number, clientY: number): string | null => {
      const b = bundleRef.current;
      if (b.subnetEdgeRefs.length === 0) return null;
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(b.pickables, false);
      for (const h of hits) {
        const sk = h.object.userData.subnetHoverKey as string | undefined;
        if (sk) return sk;
      }
      return null;
    };

    const applyEdgeHoverHighlight = (nextEdgeKey: string | null) => {
      const refs = bundleRef.current.edgeOpacityRefs;
      if (refs.size === 0) return;
      refs.forEach((entry, k) => {
        if (!nextEdgeKey) {
          entry.mat.opacity = entry.baseOp;
        } else {
          entry.mat.opacity = k === nextEdgeKey ? 0.98 : Math.max(0.16, entry.baseOp * 0.34);
        }
      });
    };

    const onPointerMove = (e: PointerEvent) => {
      if (isSoftwareGl) return;
      if (bundleRef.current.isClusterMode) {
        const cid = pickClusterIdAt(e.clientX, e.clientY);
        applyClusterHover(cid);
        renderer.domElement.style.cursor = cid ? 'pointer' : 'grab';
        return;
      }
      const target = pickAt(e.clientX, e.clientY);
      renderer.domElement.style.cursor = target ? 'pointer' : 'grab';
      if (bundleRef.current.subnetEdgeRefs.length > 0) {
        const sk =
          pickSubnetHoverKeyAt(e.clientX, e.clientY) ??
          (target?.type === 'ip' ? `ip:${target.id}` : null);
        applySubnetHover(sk);
      }
      if (target && target.type === 'ip' && bundleRef.current.denseAssetMeta.has(target.id)) {
        hoveredDenseIpIdRef.current = target.id;
      } else {
        hoveredDenseIpIdRef.current = null;
      }
      if (target && target.type === 'ip' && bundleRef.current.ipHoverMeta.has(target.id)) {
        hoveredRoleIpIdRef.current = target.id;
      } else {
        hoveredRoleIpIdRef.current = null;
      }

      const prevEdgeKey = hoveredEdgeRef.current?.key ?? null;
      if (
        target &&
        (target.type === 'v2_relation' ||
          target.type === 'v3_edge' ||
          target.type === 'indirect_edge')
      ) {
        const eKey = `${target.type}:${target.id}`;
        if (bundleRef.current.edgeHoverMeta.has(eKey)) {
          const rect = renderer.domElement.getBoundingClientRect();
          hoveredEdgeRef.current = {
            key: eKey,
            x: e.clientX - rect.left,
            y: e.clientY - rect.top,
          };
          if (prevEdgeKey !== eKey) applyEdgeHoverHighlight(eKey);
        } else {
          hoveredEdgeRef.current = null;
          if (prevEdgeKey !== null) applyEdgeHoverHighlight(null);
        }
      } else {
        hoveredEdgeRef.current = null;
        if (prevEdgeKey !== null) applyEdgeHoverHighlight(null);
      }
    };

    const onPointerLeave = () => {
      applyClusterHover(null);
      applySubnetHover(null);
      if (hoveredEdgeRef.current) {
        hoveredEdgeRef.current = null;
        applyEdgeHoverHighlight(null);
      }
      hoveredDenseIpIdRef.current = null;
      hoveredRoleIpIdRef.current = null;
    };

    renderer.domElement.addEventListener('pointerdown', onPointerDown);
    renderer.domElement.addEventListener('pointerup', onPointerUp);
    renderer.domElement.addEventListener('dblclick', onDblClick);
    renderer.domElement.addEventListener('contextmenu', onContextMenu);
    renderer.domElement.addEventListener('pointermove', onPointerMove);
    renderer.domElement.addEventListener('pointerleave', onPointerLeave);

    const onResize = () => {
      const w = container.clientWidth || window.innerWidth;
      const h = container.clientHeight || window.innerHeight;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    window.addEventListener('resize', onResize);

    // Label projection helper with lightweight 2D AABB collision avoidance
    const projVec = new THREE.Vector3();
    const updateLabels = () => {
      const layer = labelLayerRef.current;
      if (!layer) return;
      const w = container.clientWidth || window.innerWidth;
      const h = container.clientHeight || window.innerHeight;
      const pool = labelElPoolRef.current;
      const activeIds = new Set<string>();
      const placedBoxes: Array<{ x1: number; y1: number; x2: number; y2: number }> = [];

      const anchors = bundleRef.current.labels;
      const hovCid = hoveredClusterIdRef.current;
      const hovSubKey = hoveredSubnetKeyRef.current;
      const hovConnected = new Set<string>();
      if (hovCid && bundleRef.current.isClusterMode) {
        hovConnected.add(hovCid);
        for (const tr of bundleRef.current.clusterTrunkRefs) {
          if (tr.fromId === hovCid || tr.toId === hovCid) {
            hovConnected.add(tr.fromId);
            hovConnected.add(tr.toId);
          }
        }
      }

      for (let i = 0; i < anchors.length; i++) {
        const a = anchors[i];
        // Hover-only trunk midpoint capsules stay hidden until one of their endpoint spheres/IPs is hovered
        if (a.hoverOnly) {
          const activeKey = bundleRef.current.isClusterMode ? hovCid : hovSubKey;
          if (
            !activeKey ||
            !a.trunkEndpoints ||
            (a.trunkEndpoints[0] !== activeKey && a.trunkEndpoints[1] !== activeKey)
          ) {
            continue;
          }
        }
        projVec.copy(a.worldPos).project(camera);
        if (projVec.z < -1 || projVec.z > 1) continue;
        const sx = (projVec.x * 0.5 + 0.5) * w;
        const sy = (-projVec.y * 0.5 + 0.5) * h;
        if (sx < -60 || sx > w + 60 || sy < 52 || sy > h - 38) continue;

        const estW = a.isPassiveBadge
          ? 86
          : a.isMultiline
          ? 186
          : a.kind === 'edge'
          ? 188
          : a.kind === 'zone'
          ? 168
          : a.kind === 'subnet'
          ? 142
          : a.kind === 'port'
          ? 148
          : 132;
        const estH = a.isPassiveBadge ? 18 : a.isMultiline ? 40 : 24;
        const box = {
          x1: sx - estW * 0.5,
          y1: sy - estH * 0.5,
          x2: sx + estW * 0.5,
          y2: sy + estH * 0.5,
        };

        let overlaps = false;
        if (a.priority < 95 && !a.hoverOnly && !a.isPassiveBadge) {
          for (let j = 0; j < placedBoxes.length; j++) {
            const b = placedBoxes[j];
            if (box.x1 < b.x2 && box.x2 > b.x1 && box.y1 < b.y2 && box.y2 > b.y1) {
              overlaps = true;
              break;
            }
          }
        }
        if (overlaps) continue;
        if (!a.isPassiveBadge) placedBoxes.push(box);
        activeIds.add(a.id);

        let el = pool.get(a.id);
        if (!el) {
          el = document.createElement('button');
          el.type = 'button';
          el.className = a.isPassiveBadge
            ? 'pointer-events-none absolute -translate-x-1/2 -translate-y-1/2 whitespace-nowrap rounded-full px-2 py-0.5 text-[9.5px] font-medium tracking-wider select-none'
            : a.isMultiline
            ? 'pointer-events-auto absolute -translate-x-1/2 -translate-y-1/2 whitespace-nowrap rounded-lg px-3 py-1.5 text-center transition-opacity select-none cursor-pointer'
            : 'pointer-events-auto absolute -translate-x-1/2 -translate-y-1/2 whitespace-nowrap rounded-full px-2.5 py-0.5 text-[11px] font-medium tracking-wide transition-colors select-none cursor-pointer';
          el.style.background = a.isPassiveBadge
            ? 'rgba(10, 11, 24, 0.56)'
            : a.isMultiline
            ? 'rgba(10, 12, 26, 0.84)'
            : 'rgba(12, 11, 28, 0.78)';
          el.style.backdropFilter = a.isPassiveBadge ? 'blur(4px)' : 'blur(8px)';
          el.style.color = '#E2E8F0';
          el.style.boxShadow = a.isPassiveBadge ? 'none' : '0 4px 14px rgba(0,0,0,0.45)';
          if (!a.isPassiveBadge) {
            el.addEventListener('click', (ev) => {
              ev.stopPropagation();
              const tgt = (ev.currentTarget as HTMLButtonElement & { __target?: PickTarget }).__target;
              if (tgt) handlePickAction(tgt);
            });
            el.addEventListener('dblclick', (ev) => {
              ev.stopPropagation();
              const tgt = (ev.currentTarget as HTMLButtonElement & { __target?: PickTarget }).__target;
              if (tgt) handlePickAction(tgt);
            });
            el.addEventListener('mouseenter', (ev) => {
              const cur = ev.currentTarget as HTMLButtonElement & {
                __clusterId?: string;
                __subnetHoverKey?: string;
              };
              if (cur.__clusterId) applyClusterHover(cur.__clusterId);
              if (cur.__subnetHoverKey) applySubnetHover(cur.__subnetHoverKey);
            });
            el.addEventListener('mouseleave', (ev) => {
              const cur = ev.currentTarget as HTMLButtonElement & {
                __clusterId?: string;
                __subnetHoverKey?: string;
              };
              if (cur.__clusterId && hoveredClusterIdRef.current === cur.__clusterId) {
                applyClusterHover(null);
              }
              if (cur.__subnetHoverKey && hoveredSubnetKeyRef.current === cur.__subnetHoverKey) {
                applySubnetHover(null);
              }
            });
            el.addEventListener('contextmenu', (ev) => {
              const tgt = (ev.currentTarget as HTMLButtonElement & { __target?: PickTarget }).__target;
              if (tgt && tgt.type === 'port') {
                ev.preventDefault();
                ev.stopPropagation();
                const entry = bundleRef.current.portMap.get(tgt.id);
                if (entry) {
                  propsRef.current.onPortContextMenu({
                    x: ev.clientX,
                    y: ev.clientY,
                    asset: entry.asset,
                    port: entry.port,
                  });
                }
              }
            });
          }
          layer.appendChild(el);
          pool.set(a.id, el);
        }
        const btnEl = el as HTMLButtonElement & {
          __target?: PickTarget;
          __clusterId?: string;
          __subnetHoverKey?: string;
        };
        btnEl.__target = a.target;
        btnEl.__clusterId = a.clusterId;
        btnEl.__subnetHoverKey = a.subnetHoverKey;
        if (el.innerHTML !== a.html) el.innerHTML = a.html;
        el.style.border = `1px solid ${a.borderColor ?? 'rgba(148,163,184,0.28)'}`;
        el.style.boxShadow = a.isPassiveBadge ? 'none' : a.glowShadow ?? '0 4px 14px rgba(0,0,0,0.45)';
        el.style.transform = `translate3d(${sx.toFixed(1)}px, ${sy.toFixed(1)}px, 0) translate(-50%, -50%)`;
        el.style.display = a.isMultiline ? 'flex' : 'inline-flex';
        el.style.flexDirection = a.isMultiline ? 'column' : 'row';
        el.style.alignItems = 'center';
        el.style.gap = a.isMultiline ? '1px' : '6px';
        el.style.zIndex = String(
          a.isPassiveBadge
            ? 12
            : a.hoverOnly
            ? 45
            : a.clusterId && a.clusterId === hovCid
            ? 44
            : Math.min(40, Math.round(a.priority / 3))
        );
        if (bundleRef.current.isClusterMode && hovCid && a.clusterId) {
          el.style.opacity = hovConnected.has(a.clusterId) ? '1' : '0.16';
        } else {
          el.style.opacity = '1';
        }
      }

      pool.forEach((el, id) => {
        if (!activeIds.has(id)) {
          el.style.display = 'none';
        }
      });

      // Lightweight hover tooltip for hovered edges (L4 direct/indirect), peer IP role info, OR outer-ring normal IP dots
      const tipEl = hoverTooltipElRef.current;
      const hovEdge = hoveredEdgeRef.current;
      const hovRoleIpId = hoveredRoleIpIdRef.current;
      const hovIpId = hoveredDenseIpIdRef.current;
      if (tipEl) {
        const edgeMeta = hovEdge ? bundleRef.current.edgeHoverMeta.get(hovEdge.key) : undefined;
        const roleIpMeta = hovRoleIpId ? bundleRef.current.ipHoverMeta.get(hovRoleIpId) : undefined;
        if (hovEdge && edgeMeta) {
          tipEl.innerHTML = edgeMeta.html;
          tipEl.style.borderColor = edgeMeta.borderColor;
          const clampedX = Math.max(120, Math.min(w - 120, hovEdge.x));
          const clampedY = Math.max(46, hovEdge.y - 16);
          tipEl.style.transform = `translate3d(${clampedX.toFixed(1)}px, ${clampedY.toFixed(1)}px, 0) translate(-50%, -100%)`;
          tipEl.style.display = 'inline-flex';
        } else if (roleIpMeta) {
          projVec.copy(roleIpMeta.pos).project(camera);
          if (projVec.z >= -1 && projVec.z <= 1) {
            const tx = Math.max(120, Math.min(w - 120, (projVec.x * 0.5 + 0.5) * w));
            const ty = Math.max(46, (-projVec.y * 0.5 + 0.5) * h - 22);
            tipEl.innerHTML = roleIpMeta.html;
            tipEl.style.borderColor = roleIpMeta.borderColor;
            tipEl.style.transform = `translate3d(${tx.toFixed(1)}px, ${ty.toFixed(1)}px, 0) translate(-50%, -100%)`;
            tipEl.style.display = 'inline-flex';
          } else {
            tipEl.style.display = 'none';
          }
        } else {
          const meta = hovIpId ? bundleRef.current.denseAssetMeta.get(hovIpId) : undefined;
          if (meta) {
            projVec.copy(meta.pos).project(camera);
            if (projVec.z >= -1 && projVec.z <= 1) {
              const tx = (projVec.x * 0.5 + 0.5) * w;
              const ty = (-projVec.y * 0.5 + 0.5) * h - 18;
              tipEl.innerHTML = `<span style="width:6px;height:6px;border-radius:9999px;background:${meta.colorHex};display:inline-block"></span><span style="font-family:ui-monospace,monospace;font-weight:600;color:#F8FAFC">${escapeHtml(meta.ip)}</span><span style="color:#94A3B8;font-size:10px">${escapeHtml(meta.hostname)} · ${meta.portCount} 端口 · 点击聚焦</span>`;
              tipEl.style.borderColor = 'rgba(129,140,248,0.5)';
              tipEl.style.transform = `translate3d(${tx.toFixed(1)}px, ${ty.toFixed(1)}px, 0) translate(-50%, -100%)`;
              tipEl.style.display = 'inline-flex';
            } else {
              tipEl.style.display = 'none';
            }
          } else {
            tipEl.style.display = 'none';
          }
        }
      }
    };

    // Frame loop with software WebGL fenceSync pacing
    let disposed = false;
    let rafId = 0;
    let lastTime = performance.now();
    let elapsed = 0;
    let labelTick = 0;
    const gl2 = gl instanceof WebGL2RenderingContext ? gl : null;

    const scheduleNext = () => {
      if (disposed) return;
      if (isSoftwareGl && gl2) {
        const sync = gl2.fenceSync(gl2.SYNC_GPU_COMMANDS_COMPLETE, 0);
        gl2.flush();
        const poll = () => {
          if (disposed) {
            if (sync) gl2.deleteSync(sync);
            return;
          }
          if (!sync) {
            rafId = requestAnimationFrame(tick);
            return;
          }
          const st = gl2.clientWaitSync(sync, 0, 0);
          if (st === gl2.ALREADY_SIGNALED || st === gl2.CONDITION_SATISFIED || st === gl2.WAIT_FAILED) {
            gl2.deleteSync(sync);
            rafId = requestAnimationFrame(tick);
          } else {
            setTimeout(poll, 16);
          }
        };
        setTimeout(poll, 16);
      } else {
        rafId = requestAnimationFrame(tick);
      }
    };

    const tick = (now: number) => {
      if (disposed) return;
      const dt = Math.min(0.05, Math.max(0.001, (now - lastTime) / 1000));
      lastTime = now;
      elapsed += dt;

      // Smooth camera transition
      if (camAnimRef.current.active) {
        const alpha = 1 - Math.exp(-5.5 * dt);
        camera.position.lerp(camAnimRef.current.targetPos, alpha);
        controls.target.lerp(camAnimRef.current.targetLook, alpha);
        if (
          camera.position.distanceTo(camAnimRef.current.targetPos) < 0.08 &&
          controls.target.distanceTo(camAnimRef.current.targetLook) < 0.08
        ) {
          camera.position.copy(camAnimRef.current.targetPos);
          controls.target.copy(camAnimRef.current.targetLook);
          camAnimRef.current.active = false;
        }
      }
      controls.update();

      const b = bundleRef.current;

      // Subtle living stardust twinkle in volumetric shaders
      for (let i = 0; i < b.nebulaMaterials.length; i++) {
        b.nebulaMaterials[i].uniforms.uTime.value = elapsed;
      }

      // Ultra-calm slow drift (no wind-wheel spinning)
      for (let i = 0; i < b.rotatingObjects.length; i++) {
        const r = b.rotatingObjects[i];
        r.obj.rotation.y += r.speedY * dt;
      }

      // Gentle beacon pulse for anomalous exposure ports
      for (let i = 0; i < b.pulseRings.length; i++) {
        const pr = b.pulseRings[i];
        const s = pr.baseScale * (1 + 0.1 * Math.sin(elapsed * 2.8 + pr.phase));
        pr.mesh.scale.set(s, 1, s);
      }

      // Allowed green traffic flow particles (View 2 & View 3) + soft green pass-through shield glow
      for (let i = 0; i < b.flows.length; i++) {
        const f = b.flows[i];
        const prev = f.progress;
        f.progress = (f.progress + f.speed * dt) % 1;
        if (f.progress < prev) f.crossed = false;
        const pt = f.curve.getPoint(f.progress);
        f.sprite.position.copy(pt);
        if (
          f.targetShieldMat &&
          f.hitT !== undefined &&
          f.hitLocalDir &&
          !f.crossed &&
          f.progress >= f.hitT
        ) {
          f.crossed = true;
          const anim = b.shieldAnims.get(f.targetShieldMat);
          if (anim) {
            anim.active = true;
            anim.impactAge = 0;
            anim.impactDuration = 0.45;
            f.targetShieldMat.uniforms.uImpactDir.value.copy(f.hitLocalDir);
            f.targetShieldMat.uniforms.uImpactColor.value.setHex(0x34d399);
          }
        }
      }

      // Decay event-triggered shield pass-through glows
      b.shieldAnims.forEach((anim) => {
        if (!anim.active) return;
        anim.impactAge += dt;
        const p = anim.impactAge / anim.impactDuration;
        if (p >= 1) {
          anim.active = false;
          anim.material.uniforms.uImpactStrength.value = 0;
        } else {
          anim.material.uniforms.uImpactProgress.value = p;
          anim.material.uniforms.uImpactStrength.value = Math.sin(p * Math.PI) * 0.85;
        }
      });

      renderer.render(scene, camera);

      labelTick++;
      if (!isSoftwareGl || labelTick % 2 === 0) {
        updateLabels();
      }

      scheduleNext();
    };

    rafId = requestAnimationFrame(tick);

    return () => {
      disposed = true;
      cancelAnimationFrame(rafId);
      window.removeEventListener('resize', onResize);
      controls.removeEventListener('start', onControlStart);
      renderer.domElement.removeEventListener('pointerdown', onPointerDown);
      renderer.domElement.removeEventListener('pointerup', onPointerUp);
      renderer.domElement.removeEventListener('dblclick', onDblClick);
      renderer.domElement.removeEventListener('contextmenu', onContextMenu);
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('pointerleave', onPointerLeave);
      disposeObjectTree(dynamicGroup);
      starGeo.dispose();
      starMat.dispose();
      controls.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
      labelElPoolRef.current.forEach((el) => el.remove());
      labelElPoolRef.current.clear();
    };
  }, []);

  // 2. React to cameraGoal transitions
  useEffect(() => {
    if (!props.cameraGoal) return;
    camAnimRef.current = {
      active: true,
      targetPos: new THREE.Vector3(...props.cameraGoal.position),
      targetLook: new THREE.Vector3(...props.cameraGoal.target),
    };
  }, [props.cameraGoal]);

  // 3. Rebuild dynamic 3D scene when view / data / drill / selection / query changes
  useEffect(() => {
    const dynamicGroup = dynamicGroupRef.current;
    if (!dynamicGroup) return;

    disposeObjectTree(dynamicGroup);
    const labelPool = labelElPoolRef.current;
    labelPool.forEach((el) => el.remove());
    labelPool.clear();

    hoveredClusterIdRef.current = null;
    hoveredSubnetKeyRef.current = null;
    hoveredDenseIpIdRef.current = null;
    hoveredRoleIpIdRef.current = null;
    hoveredEdgeRef.current = null;
    const bundle: DynamicBundle = {
      pickables: [],
      instancedPickMesh: null,
      instancedAssetIds: [],
      nebulaMaterials: [],
      rotatingObjects: [],
      pulseRings: [],
      flows: [],
      shieldAnims: new Map(),
      labels: [],
      portMap: new Map(),
      isClusterMode: false,
      clusterDimHandlers: new Map(),
      clusterTrunkRefs: [],
      denseAssetMeta: new Map(),
      subnetEdgeRefs: [],
      edgeHoverMeta: new Map(),
      ipHoverMeta: new Map(),
      edgeOpacityRefs: new Map(),
    };

    const {
      activeView,
      zones,
      subnets,
      assets,
      worldRadius,
      drillLevel,
      activeZoneId,
      activeSubnetId,
      activeIpId,
      activePortId,
      selectedEntity,
      view1Model,
      view2VisibleRelations,
      relationDecisions,
      exposureQuery,
      view3Edges,
      shieldMap,
      isSimulatingDrafts,
    } = props;

    const glowTex = getGlowTexture();
    const particleTex = getParticleTexture();
    const isLargeScale = assets.length > 60;
    const isSingleZone = zones.length === 1;
    const aggregationMode = props.aggregationMode ?? 'auto';

    // =========================================================================
    // ADAPTIVE PARTICLE-COMPOSED GEODESIC CLUSTER MODE (L1 Zones / L2 Subnets)
    // Leaves L3 Subnet IP view & L4 IP/Port Spotlight Focus 100% untouched!
    // =========================================================================
    const clusterPlan = computeClusterScenePlan({
      aggregationMode,
      activeView,
      drillLevel,
      activeZoneId,
      zones,
      subnets,
      assets,
      view1Model,
      view2VisibleRelations,
      relationDecisions,
      exposureQuery,
      view3Edges,
      shieldMap,
    });

    if (clusterPlan.active) {
      bundle.isClusterMode = true;

      // Prominent outer zone boundary ring + Zone Scope Header Badge for L2 subnet cluster view
      if (clusterPlan.wrapperZone) {
        const wz = clusterPlan.wrapperZone;
        const wzSubCount = clusterPlan.nodes.filter(
          (n) => !n.isExternalAnchor && n.entityType === 'subnet'
        ).length;
        const wRing = createDashedCircle(
          clusterPlan.wrapperRadius,
          108,
          wz.color,
          0.46,
          1.1,
          0.55
        );
        wRing.position.y = -2.2;
        dynamicGroup.add(wRing);

        const wInnerRing = createDashedCircle(
          Math.max(6, clusterPlan.wrapperRadius - 0.55),
          96,
          wz.color,
          0.18,
          0.45,
          0.55
        );
        wInnerRing.position.y = -2.22;
        dynamicGroup.add(wInnerRing);

        bundle.labels.push({
          id: `zone-wrapper-${wz.id}`,
          worldPos: new THREE.Vector3(0, 2.1, -clusterPlan.wrapperRadius * 0.96),
          html: `<span style="width:7px;height:7px;border-radius:9999px;background:${wz.color};display:inline-block;box-shadow:0 0 8px ${wz.color}"></span><span style="font-size:10px;padding:1px 6px;border-radius:9999px;background:${wz.color}28;color:${wz.color};font-weight:700">当前区域</span><span style="color:#F8FAFC;font-weight:700;font-size:11.5px">${escapeHtml(wz.name)}</span><span style="color:#94A3B8;font-size:10px">· 下辖 ${wzSubCount} 个网段（点击网段展开 IP）</span>`,
          priority: 112,
          target: { type: 'zone', id: wz.id },
          kind: 'zone',
          borderColor: `${wz.color}88`,
          glowShadow: `0 0 20px ${wz.color}30, 0 4px 16px rgba(0,0,0,0.58)`,
          isPassiveBadge: true,
        });
      }

      const hasAnomalyFilter = Boolean(
        activeView === 'view2' && exposureQuery && exposureQuery.anomalyPorts.length > 0
      );
      const nodePosMap = new Map<string, THREE.Vector3>();

      clusterPlan.nodes.forEach((cn, idx) => {
        const pos = new THREE.Vector3(...cn.position);
        nodePosMap.set(cn.id, pos);

        const isAnomCluster = cn.anomalyPortCount > 0;
        const dimByAnomaly = hasAnomalyFilter && !isAnomCluster && cn.crossCount === 0;
        const effOpacity = dimByAnomaly ? 0.22 : cn.opacity;

        // Adaptive single-node rule: when a zone/subnet has literally 1 IP, render that real IP particle node directly!
        if (cn.singleAsset) {
          const a = cn.singleAsset;
          const ipGroup = new THREE.Group();
          ipGroup.position.copy(pos);
          dynamicGroup.add(ipGroup);

          const orbHex = getSemanticIpColor(a, activeView, isAnomCluster);
          const semColor = new THREE.Color(orbHex);
          const ipR = 1.95;

          const auraMat = new THREE.SpriteMaterial({
            map: glowTex,
            color: semColor,
            transparent: true,
            opacity: effOpacity * 0.72,
            depthWrite: false,
            blending: THREE.AdditiveBlending,
          });
          const aura = new THREE.Sprite(auraMat);
          aura.scale.set(5.6, 5.6, 1);
          ipGroup.add(aura);

          const heartMat = new THREE.SpriteMaterial({
            map: glowTex,
            color: semColor.clone().lerp(new THREE.Color(0xffffff), 0.74),
            transparent: true,
            opacity: effOpacity * 0.96,
            depthWrite: false,
            blending: THREE.AdditiveBlending,
          });
          const heart = new THREE.Sprite(heartMat);
          heart.scale.set(1.6, 1.6, 1);
          ipGroup.add(heart);

          const vol = createVolumetricNebulaLayer(
            6100 + idx * 41,
            ipR,
            260,
            semColor,
            0.36,
            effOpacity,
            'volume'
          );
          ipGroup.add(vol.points);
          bundle.nebulaMaterials.push(vol.material);
          bundle.rotatingObjects.push({ obj: vol.points, speedY: 0.04 });

          const ring = createBasePedestalRing(1.5, 0.05, semColor, effOpacity * 0.85);
          ring.position.y = -1.25;
          ipGroup.add(ring);

          const proxy = new THREE.Mesh(
            new THREE.SphereGeometry(2.2, 10, 10),
            new THREE.MeshBasicMaterial({ visible: false })
          );
          proxy.userData.pickTarget = { type: 'ip', id: a.id } as PickTarget;
          proxy.userData.clusterId = cn.id;
          ipGroup.add(proxy);
          bundle.pickables.push(proxy);

          bundle.clusterDimHandlers.set(cn.id, (f) => {
            auraMat.opacity = Math.min(1, effOpacity * 0.72 * f);
            heartMat.opacity = Math.min(1, effOpacity * 0.96 * f);
            vol.material.uniforms.uOpacity.value = Math.min(1, effOpacity * f);
          });

          bundle.labels.push({
            id: `cl-${cn.id}`,
            worldPos: new THREE.Vector3(pos.x, pos.y + ipR + 1.25, pos.z),
            html: `<div style="font-size:11.5px;font-weight:700;color:#F8FAFC;font-family:ui-monospace,monospace">${escapeHtml(a.ip)}</div><div style="font-size:10px;color:${orbHex};opacity:0.95">${escapeHtml(cn.name)} · 单 IP 直展</div>`,
            priority: 92,
            target: { type: 'ip', id: a.id },
            kind: 'ip',
            borderColor: `${orbHex}66`,
            glowShadow: `0 0 14px ${orbHex}30, 0 4px 14px rgba(0,0,0,0.55)`,
            clusterId: cn.id,
            isMultiline: true,
          });
          return;
        }

        // Particle-composed geodesic geometric sphere!
        const built = buildParticleGeodesicSphere({
          seed: 3100 + idx * 137 + (cn.isExternalAnchor ? 777 : 0),
          radius: cn.radius,
          colorHex: cn.colorHex,
          opacity: effOpacity,
          detail: cn.isExternalAnchor ? 1 : 2,
          isExternalAnchor: cn.isExternalAnchor,
          hasAnomaly: isAnomCluster,
          internalEdgeCount: cn.internalCount,
          glowTexture: glowTex,
        });
        built.group.position.copy(pos);
        dynamicGroup.add(built.group);

        built.shaderMaterials.forEach((m) => bundle.nebulaMaterials.push(m));
        bundle.rotatingObjects.push({
          obj: built.shellPoints,
          speedY: (cn.isExternalAnchor ? 0.045 : 0.055) * (idx % 2 === 0 ? 1 : -1),
        });
        bundle.rotatingObjects.push({
          obj: built.coreGroup,
          speedY: -0.095 * (idx % 2 === 0 ? 1 : -1),
        });
        bundle.rotatingObjects.push({
          obj: built.orbitRing,
          speedY: 0.14 * (idx % 2 === 0 ? 1 : -1),
        });
        if (built.selfLoopGroup) {
          bundle.rotatingObjects.push({
            obj: built.selfLoopGroup,
            speedY: 0.42,
          });
        }
        if (built.pulseRing) {
          bundle.pulseRings.push({
            mesh: built.pulseRing,
            baseScale: 1,
            phase: idx * 0.85,
          });
        }

        const pickTarget: PickTarget =
          cn.entityType === 'zone'
            ? { type: 'zone', id: cn.entityId }
            : { type: 'subnet', id: cn.entityId };
        built.hitProxy.userData.pickTarget = pickTarget;
        built.hitProxy.userData.clusterId = cn.id;
        bundle.pickables.push(built.hitProxy);
        bundle.clusterDimHandlers.set(cn.id, built.setDimFactor);

        const levelTag = cn.isExternalAnchor
          ? `<span style="font-size:9px;padding:0 5px;border-radius:4px;background:rgba(148,163,184,0.22);color:#CBD5E1;margin-right:5px;font-weight:600">跨区外部</span>`
          : cn.entityType === 'zone'
          ? `<span style="font-size:9px;padding:0 5px;border-radius:4px;background:rgba(129,140,248,0.24);color:#C7D2FE;margin-right:5px;font-weight:700">区域</span>`
          : `<span style="font-size:9px;padding:0 5px;border-radius:4px;background:rgba(45,212,191,0.22);color:#99F6E4;margin-right:5px;font-weight:700">网段</span>`;
        const anomPill =
          isAnomCluster && !cn.isExternalAnchor
            ? `<span style="font-size:9px;padding:0 5px;border-radius:4px;background:rgba(245,158,11,0.28);color:#FDE68A;margin-left:5px;font-weight:700">⚠ 超标 ${cn.anomalyPortCount}</span>`
            : '';
        const primaryTitle =
          cn.entityType === 'subnet' && cn.cidr
            ? `<span style="font-family:ui-monospace,monospace;color:#99F6E4;margin-right:4px">${escapeHtml(cn.cidr)}</span><span>${escapeHtml(cn.name)}</span>`
            : escapeHtml(cn.name);
        const subLineText =
          !cn.isExternalAnchor && cn.entityType === 'zone' && cn.subnetCount
            ? `${cn.subnetCount} 网段 · ${cn.subTitle}`
            : cn.subTitle;

        bundle.labels.push({
          id: `cl-${cn.id}`,
          worldPos: new THREE.Vector3(pos.x, pos.y + cn.radius + 1.05, pos.z),
          html: `<div style="display:flex;align-items:center;justify-content:center;font-size:${cn.isExternalAnchor ? '11px' : '11.5px'};font-weight:700;color:${cn.isQuiet ? '#94A3B8' : '#F8FAFC'};letter-spacing:0.015em">${levelTag}${primaryTitle}${anomPill}</div><div style="font-size:10px;color:${cn.isQuiet ? '#64748B' : cn.colorHex};font-weight:500">${escapeHtml(subLineText)}</div>`,
          priority: cn.isCoreCenter
            ? 104
            : isAnomCluster
            ? 102
            : cn.isExternalAnchor
            ? 84
            : cn.isQuiet
            ? 74
            : 96,
          target: pickTarget,
          kind: cn.entityType,
          borderColor: isAnomCluster
            ? 'rgba(245,158,11,0.75)'
            : cn.isCoreCenter
            ? `${cn.colorHex}88`
            : cn.isExternalAnchor
            ? 'rgba(148,163,184,0.32)'
            : cn.entityType === 'subnet'
            ? 'rgba(45,212,191,0.45)'
            : `${cn.colorHex}55`,
          glowShadow:
            cn.isCoreCenter || isAnomCluster
              ? `0 0 18px ${cn.colorHex}38, 0 4px 16px rgba(0,0,0,0.58)`
              : '0 4px 14px rgba(0,0,0,0.52)',
          clusterId: cn.id,
          isMultiline: true,
        });
      });

      // Render bundled priority-colored trunk arcs + directional comet flow particles (ZERO red lines!)
      clusterPlan.trunks.forEach((tr, tIdx) => {
        const start = nodePosMap.get(tr.fromClusterId);
        const end = nodePosMap.get(tr.toClusterId);
        if (!start || !end) return;

        const dist = start.distanceTo(end);
        const mid = start.clone().lerp(end, 0.5);
        mid.y += Math.max(1.2, Math.min(6.5, dist * 0.14));
        const curve = new THREE.QuadraticBezierCurve3(start, mid, end);
        const col = new THREE.Color(tr.colorHex);

        const weightNorm = Math.min(1, Math.log2(1 + tr.totalCount) / 6);
        const baseLineOp = 0.28 + weightNorm * 0.34;
        const pts = curve.getPoints(36);
        const lineGeo = new THREE.BufferGeometry().setFromPoints(pts);

        let lineObj: THREE.Line;
        let lineMat: THREE.LineBasicMaterial | THREE.LineDashedMaterial;
        if (tr.dashed) {
          lineMat = new THREE.LineDashedMaterial({
            color: col,
            transparent: true,
            opacity: baseLineOp,
            dashSize: 0.85,
            gapSize: 0.45,
            depthWrite: false,
            blending: THREE.AdditiveBlending,
          });
          lineObj = new THREE.Line(lineGeo, lineMat);
          lineObj.computeLineDistances();
        } else {
          lineMat = new THREE.LineBasicMaterial({
            color: col,
            transparent: true,
            opacity: baseLineOp,
            depthWrite: false,
            blending: THREE.AdditiveBlending,
          });
          lineObj = new THREE.Line(lineGeo, lineMat);
        }
        dynamicGroup.add(lineObj);

        // Soft glowing volume ribbon whose thickness reflects aggregated relation volume
        const tubeRadius = 0.035 + weightNorm * 0.095;
        const tubeGeo = new THREE.TubeGeometry(curve, 32, tubeRadius, 6, false);
        const baseTubeOp = 0.09 + weightNorm * 0.14;
        const tubeMat = new THREE.MeshBasicMaterial({
          color: col,
          transparent: true,
          opacity: baseTubeOp,
          depthWrite: false,
          blending: THREE.AdditiveBlending,
        });
        dynamicGroup.add(new THREE.Mesh(tubeGeo, tubeMat));

        // Silky 3-dot comet pulse train traveling along trunk
        const cometMats: Array<{ mat: THREE.SpriteMaterial; base: number }> = [];
        const baseProg = (tIdx * 0.19) % 1;
        const speed = 0.14 + (tIdx % 4) * 0.025;
        const hotDotColor = col.clone().lerp(new THREE.Color(0xffffff), 0.58);
        for (let k = 0; k < 3; k++) {
          const fade = k === 0 ? 1 : k === 1 ? 0.58 : 0.26;
          const baseOp = 0.88 * fade;
          const spMat = new THREE.SpriteMaterial({
            map: particleTex,
            color: k === 0 ? hotDotColor : col,
            transparent: true,
            opacity: baseOp,
            depthWrite: false,
            blending: THREE.AdditiveBlending,
          });
          cometMats.push({ mat: spMat, base: baseOp });
          const sc = (0.48 + weightNorm * 0.34) * (k === 0 ? 1 : k === 1 ? 0.72 : 0.48);
          const sp = new THREE.Sprite(spMat);
          sp.scale.set(sc, sc, 1);
          dynamicGroup.add(sp);
          bundle.flows.push({
            curve,
            sprite: sp,
            progress: (baseProg - k * 0.018 + 1) % 1,
            speed,
          });
        }

        // Subtle return dot when bidirectional traffic exists
        if (tr.directed && tr.reverseCount > 0) {
          const revCurve = new THREE.QuadraticBezierCurve3(end, mid, start);
          const revBaseOp = 0.55;
          const revMat = new THREE.SpriteMaterial({
            map: particleTex,
            color: hotDotColor,
            transparent: true,
            opacity: revBaseOp,
            depthWrite: false,
            blending: THREE.AdditiveBlending,
          });
          cometMats.push({ mat: revMat, base: revBaseOp });
          const rsp = new THREE.Sprite(revMat);
          rsp.scale.set(0.36, 0.36, 1);
          dynamicGroup.add(rsp);
          bundle.flows.push({
            curve: revCurve,
            sprite: rsp,
            progress: (baseProg + 0.5) % 1,
            speed: speed * 0.88,
          });
        }

        bundle.clusterTrunkRefs.push({
          fromId: tr.fromClusterId,
          toId: tr.toClusterId,
          setDim: (f) => {
            lineMat.opacity = Math.min(0.98, baseLineOp * f);
            tubeMat.opacity = Math.min(0.45, baseTubeOp * f);
            for (const cm of cometMats) {
              cm.mat.opacity = Math.min(1, cm.base * f);
            }
          },
        });

        // Hover-revealed midpoint trunk badge showing exact aggregated summary
        const arrow = tr.directed ? (tr.reverseCount > 0 ? '⇄' : '→') : '—';
        const midPt = curve.getPoint(0.5);
        bundle.labels.push({
          id: `trk-${tr.id}`,
          worldPos: midPt,
          html: `<span style="width:6px;height:6px;border-radius:9999px;background:${tr.colorHex};display:inline-block"></span><span style="color:#F1F5F9;font-size:10.5px;font-weight:600">${escapeHtml(tr.fromLabel)} <span style="color:#94A3B8">${arrow}</span> ${escapeHtml(tr.toLabel)}</span><span style="color:${tr.colorHex};font-size:10px;font-weight:600">${escapeHtml(tr.summaryText)}</span>`,
          priority: 108,
          target: {
            type: tr.toClusterId.startsWith('subnet:') ? 'subnet' : 'zone',
            id: tr.toClusterId.replace(/^(zone:|ext-zone:|subnet:)/, ''),
          },
          kind: 'edge',
          borderColor: `${tr.colorHex}88`,
          glowShadow: `0 0 14px ${tr.colorHex}40, 0 4px 12px rgba(0,0,0,0.55)`,
          trunkEndpoints: [tr.fromClusterId, tr.toClusterId],
          hoverOnly: true,
        });
      });

      bundle.labels.sort((a, b) => b.priority - a.priority);
      bundleRef.current = bundle;
      return;
    }

    const assetById = new Map<string, NetworkAsset>();
    const assetByIp = new Map<string, NetworkAsset>();
    assets.forEach((a) => {
      assetById.set(a.id, a);
      assetByIp.set(a.ip, a);
    });

    // Anomalous ports & host IPs for View 2 exposure query
    const anomalyPortIdSet = new Set<string>();
    const anomalyHostIdSet = new Set<string>();
    if (activeView === 'view2' && exposureQuery) {
      exposureQuery.anomalyPorts.forEach((ap) => {
        anomalyPortIdSet.add(ap.portId);
        anomalyHostIdSet.add(ap.assetId);
      });
    }

    // Spotlight Focus mode: keep the cosmos spotless when focused on a single Subnet (L3), IP, or Port (L4)
    const inSpotlightFocus = (drillLevel === 'ip' || drillLevel === 'port') && Boolean(activeIpId);
    const inSubnetSpotlight = drillLevel === 'subnet' && Boolean(activeSubnetId);

    // =========================================================================
    // DENSE SUBNET CONCENTRIC TIERED ORBIT LAYOUT (L3 with > 10 IPs)
    // Separates key/risky/active IPs into a spacious inner core from calm
    // outer-ring normal IP dots so giant pedestal rings NEVER overlap!
    // =========================================================================
    const displayPosMap = new Map<string, [number, number, number]>();
    const getAssetPos = (a: NetworkAsset): [number, number, number] =>
      displayPosMap.get(a.id) ?? a.position;

    const denseSubnetTier1Ids = new Set<string>();
    let isDenseSubnet = false;
    let denseOuterR = 16;
    let denseRiskTotal = 0;
    let denseActiveTotal = 0;
    let denseNormalTotal = 0;

    if (inSubnetSpotlight && activeSubnetId) {
      const subObj = subnets.find((s) => s.id === activeSubnetId);
      const subAssets = assets.filter((a) => a.subnetId === activeSubnetId);
      if (subObj && subAssets.length > 10) {
        isDenseSubnet = true;
        const [cx, cy, cz] = subObj.center;

        // Count active traffic/policy edges touching each IP in this subnet
        const activeEdgeCountByIp = new Map<string, number>();
        if (activeView === 'view2') {
          for (const r of view2VisibleRelations) {
            const dec = relationDecisions[r.id] ?? r.initialDecision;
            if (dec === 'denied') continue;
            activeEdgeCountByIp.set(r.srcIp, (activeEdgeCountByIp.get(r.srcIp) ?? 0) + 1);
            activeEdgeCountByIp.set(r.dstIp, (activeEdgeCountByIp.get(r.dstIp) ?? 0) + 1);
          }
        } else if (activeView === 'view3') {
          for (const e of view3Edges) {
            if (e.deltaTag === 'removed') continue;
            activeEdgeCountByIp.set(e.srcIp, (activeEdgeCountByIp.get(e.srcIp) ?? 0) + 1);
            activeEdgeCountByIp.set(e.dstIp, (activeEdgeCountByIp.get(e.dstIp) ?? 0) + 1);
          }
        }

        // Strict 3-tier partition from center outward:
        // Tier 1 (最中心): 高风险 IP（超标端口 / 关键漏洞），按风险值降序
        // Tier 2 (中环):   活跃访问 IP（无关键漏洞，但有真实访问 / 策略可达 / 护罩），按连接数+风险值降序
        // Tier 3 (外环):   普通静默 IP（无关键漏洞且无访问），均匀排布为可悬停/点击的星点
        const highRiskAssets: NetworkAsset[] = [];
        const activeOnlyAssets: NetworkAsset[] = [];
        const quietAssets: NetworkAsset[] = [];

        for (const a of subAssets) {
          const crit = getCriticalVulns(a).length;
          const isAnom = anomalyHostIdSet.has(a.id);
          const edgeCnt = activeEdgeCountByIp.get(a.ip) ?? 0;
          const hasShield =
            activeView === 'view3' &&
            a.ports.some((pt) => shieldMap.get(pt.id)?.mode === 'enforced');

          if (isAnom || crit > 0) {
            highRiskAssets.push(a);
          } else if (activeView !== 'view1' && (edgeCnt > 0 || hasShield)) {
            activeOnlyAssets.push(a);
          } else {
            quietAssets.push(a);
          }
        }

        const riskSortScore = (a: NetworkAsset) =>
          (anomalyHostIdSet.has(a.id) ? 10000 : 0) +
          getCriticalVulns(a).length * 500 +
          (a.rawRiskScore ?? 0) * 5 +
          (activeEdgeCountByIp.get(a.ip) ?? 0);
        highRiskAssets.sort((x, y) => riskSortScore(y) - riskSortScore(x));
        activeOnlyAssets.sort(
          (x, y) =>
            (activeEdgeCountByIp.get(y.ip) ?? 0) * 30 +
            (y.rawRiskScore ?? 0) -
            ((activeEdgeCountByIp.get(x.ip) ?? 0) * 30 + (x.rawRiskScore ?? 0))
        );
        quietAssets.sort((x, y) => (y.rawRiskScore ?? 0) - (x.rawRiskScore ?? 0));

        const heroRisk = highRiskAssets.slice(0, 10);
        const heroActive = activeOnlyAssets.slice(0, 12);
        const overflowActivePool = [
          ...highRiskAssets.slice(10),
          ...activeOnlyAssets.slice(12),
        ];
        heroRisk.forEach((a) => denseSubnetTier1Ids.add(a.id));
        heroActive.forEach((a) => denseSubnetTier1Ids.add(a.id));
        denseRiskTotal = highRiskAssets.length;
        denseActiveTotal = activeOnlyAssets.length;
        denseNormalTotal = quietAssets.length;

        // Place Tier 1: 高风险核心 (highest risk strictly at center!)
        let cursorR = 0;
        if (heroRisk.length === 1) {
          displayPosMap.set(heroRisk[0].id, [cx, cy + 0.45, cz]);
          cursorR = 4.8;
        } else if (heroRisk.length >= 2 && heroRisk.length <= 6) {
          const r = 3.6 + heroRisk.length * 0.48;
          heroRisk.forEach((a, i) => {
            const ang = (i / heroRisk.length) * Math.PI * 2 - Math.PI * 0.5;
            displayPosMap.set(a.id, [
              cx + Math.cos(ang) * r,
              cy + 0.35 + (i === 0 ? 0.25 : 0),
              cz + Math.sin(ang) * r,
            ]);
          });
          cursorR = r + 3.0;
        } else if (heroRisk.length > 6) {
          // Put #1 highest-risk IP dead-center, surround with remaining high-risk IPs
          displayPosMap.set(heroRisk[0].id, [cx, cy + 0.55, cz]);
          const rest = heroRisk.slice(1);
          const r = 6.4;
          rest.forEach((a, i) => {
            const ang = (i / rest.length) * Math.PI * 2 - Math.PI * 0.5;
            displayPosMap.set(a.id, [cx + Math.cos(ang) * r, cy + 0.25, cz + Math.sin(ang) * r]);
          });
          cursorR = r + 3.1;
        } else {
          cursorR = 2.8;
        }

        if (heroRisk.length > 0) {
          const riskGuide = createDashedCircle(cursorR, 72, 0xf59e0b, 0.3, 0.55, 0.48);
          riskGuide.position.set(cx, -0.86, cz);
          dynamicGroup.add(riskGuide);
          bundle.labels.push({
            id: `ring-risk-${subObj.id}`,
            worldPos: new THREE.Vector3(cx - cursorR * 0.72, -0.5, cz + cursorR * 0.72),
            html: `<span style="color:#FBBF24">● 高风险核心 · ${denseRiskTotal}</span>`,
            priority: 30,
            target: { type: 'subnet', id: subObj.id },
            kind: 'subnet',
            borderColor: 'rgba(245,158,11,0.32)',
            isPassiveBadge: true,
          });
        }

        // Place Tier 2: 活跃访问区 (hero volumetric orbs + compact star-dot rings for overflow active/risk IPs)
        const placeConcentricStarRings = (
          pool: NetworkAsset[],
          startR: number,
          trackColor: number,
          trackOpacity: number
        ): number => {
          let placed = 0;
          let ringIdx = 0;
          let lastR = startR;
          while (placed < pool.length) {
            const r = startR + ringIdx * 2.45;
            const capacity = Math.max(16, Math.floor((2 * Math.PI * r) / 2.25));
            const take = Math.min(capacity, pool.length - placed);
            const phase = ringIdx * 0.42;
            for (let i = 0; i < take; i++) {
              const a = pool[placed + i];
              const ang = (i / take) * Math.PI * 2 + phase;
              const yOff = Math.sin(ang * 3 + ringIdx) * 0.22;
              displayPosMap.set(a.id, [cx + Math.cos(ang) * r, cy + yOff, cz + Math.sin(ang) * r]);
            }
            const track = createHairlineCircle(r, 84, trackColor, trackOpacity);
            track.position.set(cx, -0.91, cz);
            dynamicGroup.add(track);
            placed += take;
            lastR = r;
            ringIdx++;
          }
          return lastR;
        };

        if (heroActive.length > 0 || overflowActivePool.length > 0) {
          if (heroActive.length > 0) {
            const activeR = cursorR + 3.6;
            heroActive.forEach((a, i) => {
              const ang = (i / heroActive.length) * Math.PI * 2 - Math.PI * 0.25;
              displayPosMap.set(a.id, [
                cx + Math.cos(ang) * activeR,
                cy + 0.12 * Math.sin(i * 1.7),
                cz + Math.sin(ang) * activeR,
              ]);
            });
            cursorR = activeR + 3.0;
          }

          if (overflowActivePool.length > 0) {
            const lastActiveStarR = placeConcentricStarRings(
              overflowActivePool,
              cursorR + 2.2,
              0x34d399,
              0.16
            );
            cursorR = lastActiveStarR + 2.1;
          }

          const activeGuide = createDashedCircle(cursorR, 84, 0x34d399, 0.26, 0.6, 0.52);
          activeGuide.position.set(cx, -0.89, cz);
          dynamicGroup.add(activeGuide);
          const extraRiskCount = Math.max(0, highRiskAssets.length - heroRisk.length);
          const activeBandText =
            denseActiveTotal > 0
              ? `● 活跃访问 · ${denseActiveTotal}${extraRiskCount > 0 ? ` (+${extraRiskCount} 高风险)` : ''}`
              : `● 其余高风险 · ${extraRiskCount}`;
          bundle.labels.push({
            id: `ring-active-${subObj.id}`,
            worldPos: new THREE.Vector3(cx - cursorR * 0.72, -0.5, cz + cursorR * 0.72),
            html: `<span style="color:#6EE7B7">${activeBandText}</span>`,
            priority: 29,
            target: { type: 'subnet', id: subObj.id },
            kind: 'subnet',
            borderColor: 'rgba(52,211,153,0.32)',
            isPassiveBadge: true,
          });
        }

        // Place Tier 3: 普通静默外环 (ONLY rendered when quietAssets.length > 0!)
        if (quietAssets.length > 0) {
          const lastQuietR = placeConcentricStarRings(
            quietAssets,
            cursorR + 2.5,
            0x475569,
            0.14
          );
          denseOuterR = lastQuietR + 2.1;
          bundle.labels.push({
            id: `ring-quiet-${subObj.id}`,
            worldPos: new THREE.Vector3(cx - denseOuterR * 0.72, -0.5, cz + denseOuterR * 0.72),
            html: `<span style="color:#94A3B8">● 普通静默 · ${denseNormalTotal}</span>`,
            priority: 28,
            target: { type: 'subnet', id: subObj.id },
            kind: 'subnet',
            borderColor: 'rgba(148,163,184,0.24)',
            isPassiveBadge: true,
          });
        } else {
          denseOuterR = cursorR + 1.6;
        }
      }
    }

    // Subtle global floor ring (hidden during Spotlight Focus or Subnet Focus)
    if (!inSpotlightFocus && !inSubnetSpotlight) {
      const outerFloor = createHairlineCircle(worldRadius * 1.06, 96, 0x334155, 0.14);
      outerFloor.position.y = -1.2;
      dynamicGroup.add(outerFloor);
    }

    // Compute dynamic zone & subnet visual radii from asset distribution
    const subnetRadiusMap = new Map<string, number>();
    subnets.forEach((sub) => {
      const subAssets = assets.filter((a) => a.subnetId === sub.id);
      let maxD = 3.2;
      for (const a of subAssets) {
        const d = Math.hypot(a.position[0] - sub.center[0], a.position[2] - sub.center[2]);
        if (d + 1.6 > maxD) maxD = d + 1.6;
      }
      subnetRadiusMap.set(sub.id, Math.min(maxD, isLargeScale ? 18 : 9.5));
    });

    const zoneRadiusMap = new Map<string, number>();
    zones.forEach((z) => {
      const zSubs = subnets.filter((s) => s.zoneId === z.id);
      let maxD = 8.5;
      for (const s of zSubs) {
        const sr = subnetRadiusMap.get(s.id) ?? 4;
        const d = Math.hypot(s.center[0] - z.center[0], s.center[2] - z.center[2]) + sr + 1.5;
        if (d > maxD) maxD = d;
      }
      zoneRadiusMap.set(z.id, maxD);
    });

    // Draw Zone rings & labels (suppressed in IP/Port & Subnet Spotlight Focus for clean dark backdrop)
    if (!inSpotlightFocus && !inSubnetSpotlight) zones.forEach((zone) => {
      const zr = zoneRadiusMap.get(zone.id) ?? 10;
      const isFocusedZone =
        drillLevel === 'global' || activeZoneId === zone.id || isSingleZone;
      const zRing = createHairlineCircle(
        zr,
        72,
        zone.color,
        isFocusedZone ? 0.22 : 0.07
      );
      zRing.position.set(zone.center[0], -1.05, zone.center[2]);
      dynamicGroup.add(zRing);

      // Direct single-click ground disc for Zone when viewing global overview
      if (drillLevel === 'global' && !isSingleZone) {
        const zDiscGeo = new THREE.CircleGeometry(zr, 32);
        zDiscGeo.rotateX(-Math.PI / 2);
        const zDisc = new THREE.Mesh(zDiscGeo, new THREE.MeshBasicMaterial({ visible: false }));
        zDisc.position.set(zone.center[0], -1.06, zone.center[2]);
        zDisc.userData.pickTarget = { type: 'zone', id: zone.id } as PickTarget;
        dynamicGroup.add(zDisc);
        bundle.pickables.push(zDisc);
      }

      if ((drillLevel === 'global' && !isSingleZone) || (drillLevel === 'zone' && activeZoneId === zone.id)) {
        const zAssets = assets.filter((a) => a.zoneId === zone.id);
        const zCrit = view1Model.zoneCritCount.get(zone.id) ?? 0;
        const badgeText =
          activeView === 'view1'
            ? `${zAssets.length} IP · ${zCrit} 关键漏洞`
            : `${zAssets.length} IP`;
        bundle.labels.push({
          id: `zone-${zone.id}`,
          worldPos: new THREE.Vector3(zone.center[0], 2.2, zone.center[2] - zr * 0.42),
          html: `<span style="width:7px;height:7px;border-radius:9999px;background:${zone.color};display:inline-block"></span><span style="font-weight:600;color:#F1F5F9">${escapeHtml(zone.name)}</span><span style="color:#94A3B8;font-size:10px">${badgeText}</span>`,
          priority: drillLevel === 'global' ? 88 : 65,
          target: { type: 'zone', id: zone.id },
          kind: 'zone',
          borderColor: `${zone.color}55`,
        });
      }
    });

    // Draw Subnet rings & labels (suppressed in IP/Port Spotlight; in Subnet Spotlight ONLY draw the active subnet ring)
    if (!inSpotlightFocus) subnets.forEach((sub) => {
      if (inSubnetSpotlight && sub.id !== activeSubnetId) return;
      const sr =
        isDenseSubnet && sub.id === activeSubnetId
          ? denseOuterR
          : subnetRadiusMap.get(sub.id) ?? 4.2;
      const isFocusedSub =
        activeSubnetId === sub.id ||
        (drillLevel === 'zone' && sub.zoneId === activeZoneId) ||
        (drillLevel === 'global' && (isSingleZone || !isLargeScale));
      const sRing = createDashedCircle(
        sr,
        72,
        0x64748b,
        isFocusedSub ? 0.22 : 0.05,
        0.55,
        0.48
      );
      sRing.position.set(sub.center[0], -0.95, sub.center[2]);
      dynamicGroup.add(sRing);

      // Direct single-click ground disc for Subnet when inside a Zone
      if (
        (drillLevel === 'zone' && sub.zoneId === activeZoneId) ||
        (drillLevel === 'global' && isSingleZone)
      ) {
        const sDiscGeo = new THREE.CircleGeometry(sr, 28);
        sDiscGeo.rotateX(-Math.PI / 2);
        const sDisc = new THREE.Mesh(sDiscGeo, new THREE.MeshBasicMaterial({ visible: false }));
        sDisc.position.set(sub.center[0], -0.96, sub.center[2]);
        sDisc.userData.pickTarget = { type: 'subnet', id: sub.id } as PickTarget;
        dynamicGroup.add(sDisc);
        bundle.pickables.push(sDisc);
      }

      const showSubLabel =
        (drillLevel === 'zone' && sub.zoneId === activeZoneId) ||
        (drillLevel === 'global' && isSingleZone) ||
        (drillLevel === 'subnet' && activeSubnetId === sub.id);
      if (showSubLabel) {
        const sAssets = assets.filter((a) => a.subnetId === sub.id);
        const sCrit = view1Model.subnetCritCount.get(sub.id) ?? 0;
        const meta =
          isDenseSubnet && sub.id === activeSubnetId
            ? `${sAssets.length} IP · 高风险 ${denseRiskTotal}${denseActiveTotal > 0 ? ` · 活跃 ${denseActiveTotal}` : ''}${denseNormalTotal > 0 ? ` · 静默 ${denseNormalTotal}` : ''}`
            : activeView === 'view1'
            ? `${sAssets.length} IP · ${sCrit} 关键`
            : `${sAssets.length} IP`;
        bundle.labels.push({
          id: `sub-${sub.id}`,
          worldPos: new THREE.Vector3(
            sub.center[0],
            isDenseSubnet && sub.id === activeSubnetId ? 1.8 : 1.6,
            sub.center[2] - sr * (isDenseSubnet && sub.id === activeSubnetId ? 0.92 : 0.55)
          ),
          html: `<span style="color:#CBD5E1;font-weight:600">${escapeHtml(sub.cidr)}</span><span style="color:#94A3B8;font-size:10px">${meta}</span>`,
          priority: drillLevel === 'subnet' ? 70 : 78,
          target: { type: 'subnet', id: sub.id },
          kind: 'subnet',
          borderColor: 'rgba(129,140,248,0.34)',
        });
      }
    });

    // Strict edge-selection isolation: when a specific line is selected, ONLY highlight its 2 endpoint IPs & that line
    const selectedEdgeEndpointIds = new Set<string>();
    const hasSelectedEdge =
      selectedEntity?.type === 'v1_pair' ||
      selectedEntity?.type === 'v2_relation' ||
      selectedEntity?.type === 'v3_edge';
    if (selectedEntity?.type === 'v1_pair') {
      const pr = view1Model.focusPairs.find((x) => x.pairKey === selectedEntity.id);
      if (pr) {
        selectedEdgeEndpointIds.add(pr.assetA.id);
        selectedEdgeEndpointIds.add(pr.assetB.id);
      }
    } else if (selectedEntity?.type === 'v2_relation') {
      const rel = view2VisibleRelations.find((x) => x.id === selectedEntity.id);
      if (rel) {
        const sa = assetByIp.get(rel.srcIp);
        const da = assetByIp.get(rel.dstIp);
        if (sa) selectedEdgeEndpointIds.add(sa.id);
        if (da) selectedEdgeEndpointIds.add(da.id);
      }
    } else if (selectedEntity?.type === 'v3_edge') {
      const ed = view3Edges.find((x) => x.id === selectedEntity.id);
      if (ed) {
        const sa = assetByIp.get(ed.srcIp);
        const da = assetByIp.get(ed.dstIp);
        if (sa) selectedEdgeEndpointIds.add(sa.id);
        if (da) selectedEdgeEndpointIds.add(da.id);
      }
    }

    // Focused IP / Port peer collection governed by ipTrafficFilter:
    // - Port focus: strictly inbound sources targeting that port
    // - IP focus: 'inbound' (default) | 'outbound' | 'both' | 'indirect' (2~3 hop jump chains)
    const ipTrafficFilter: IpTrafficDirectionFilter = props.ipTrafficFilter ?? 'inbound';
    const indirectDirFilter: IndirectDirectionFilter = props.indirectDirectionFilter ?? 'all';
    const layoutStyle: IndirectLayoutStyle = props.indirectLayoutStyle ?? 'radial_clean';
    const isIndirectSpotlight =
      drillLevel === 'ip' &&
      !hasSelectedEdge &&
      (activeView === 'view2' || activeView === 'view3') &&
      ipTrafficFilter === 'indirect';
    const allIndirectPaths = props.indirectPaths ?? [];
    const dirFilteredIndirectPaths =
      indirectDirFilter === 'all'
        ? allIndirectPaths
        : allIndirectPaths.filter((p) => p.direction === indirectDirFilter);
    const activeIndirectPaths: IndirectAccessPath[] = isIndirectSpotlight
      ? props.selectedIndirectPathId
        ? allIndirectPaths.filter((p) => p.id === props.selectedIndirectPathId)
        : dirFilteredIndirectPaths.slice(0, 10)
      : [];

    const activeDstAsset = activeIpId ? assetById.get(activeIpId) ?? null : null;
    const inboundSrcAssetIdSet = new Set<string>();
    const directInboundOnlySet = new Set<string>();
    const outboundDstAssetIdSet = new Set<string>();
    const indirectPivotAssetIdSet = new Set<string>();
    const indirectRemoteAssetIdSet = new Set<string>();
    const indirectNodeRoleMap = new Map<
      string,
      '入站跳板' | '出站跳板' | '双向跳板' | '间接入站源' | '间接出站目的'
    >();
    const indirectPivotDirSetMap = new Map<string, Set<'in' | 'out'>>();
    const indirectRemoteToPivotMap = new Map<string, string>();

    if (activeDstAsset && isIndirectSpotlight) {
      for (const path of activeIndirectPaths) {
        const pivotIp =
          path.direction === 'inbound_indirect'
            ? path.nodeIps[path.nodeIps.length - 2]
            : path.nodeIps[1];
        const pivotA = pivotIp ? assetByIp.get(pivotIp) : undefined;
        if (pivotA && pivotA.id !== activeDstAsset.id) {
          indirectPivotAssetIdSet.add(pivotA.id);
          inboundSrcAssetIdSet.add(pivotA.id);
          const dirSet = indirectPivotDirSetMap.get(pivotA.id) ?? new Set<'in' | 'out'>();
          dirSet.add(path.direction === 'inbound_indirect' ? 'in' : 'out');
          indirectPivotDirSetMap.set(pivotA.id, dirSet);
          indirectNodeRoleMap.set(
            pivotA.id,
            dirSet.size > 1
              ? '双向跳板'
              : dirSet.has('in')
              ? '入站跳板'
              : '出站跳板'
          );
        }
        path.nodeIps.forEach((nip, nIdx) => {
          if (nip === activeDstAsset.ip) return;
          const na = assetByIp.get(nip);
          if (!na || na.id === activeDstAsset.id) return;
          if (pivotA && na.id === pivotA.id) return;
          indirectRemoteAssetIdSet.add(na.id);
          inboundSrcAssetIdSet.add(na.id);
          if (!indirectNodeRoleMap.has(na.id)) {
            const isEndpoint =
              (path.direction === 'inbound_indirect' && nIdx === 0) ||
              (path.direction === 'outbound_indirect' && nIdx === path.nodeIps.length - 1);
            indirectNodeRoleMap.set(
              na.id,
              !isEndpoint
                ? path.direction === 'inbound_indirect'
                  ? '入站跳板'
                  : '出站跳板'
                : path.direction === 'inbound_indirect'
                ? '间接入站源'
                : '间接出站目的'
            );
          }
          if (pivotA && !indirectRemoteToPivotMap.has(na.id)) {
            indirectRemoteToPivotMap.set(na.id, pivotA.id);
          }
        });
      }
    } else if (activeDstAsset && activeView === 'view2') {
      for (const r of view2VisibleRelations) {
        const dec = relationDecisions[r.id] ?? r.initialDecision;
        if (dec === 'denied') continue;
        if (drillLevel === 'port' && activePortId) {
          if (r.dstPortId !== activePortId) continue;
          const sa = assetByIp.get(r.srcIp);
          if (sa && sa.id !== activeDstAsset.id) {
            inboundSrcAssetIdSet.add(sa.id);
            directInboundOnlySet.add(sa.id);
          }
        } else {
          if (
            (ipTrafficFilter === 'inbound' || ipTrafficFilter === 'both') &&
            r.dstIp === activeDstAsset.ip
          ) {
            const sa = assetByIp.get(r.srcIp);
            if (sa && sa.id !== activeDstAsset.id) {
              inboundSrcAssetIdSet.add(sa.id);
              directInboundOnlySet.add(sa.id);
            }
          }
          if (
            (ipTrafficFilter === 'outbound' || ipTrafficFilter === 'both') &&
            r.srcIp === activeDstAsset.ip
          ) {
            const da = assetByIp.get(r.dstIp);
            if (da && da.id !== activeDstAsset.id) {
              inboundSrcAssetIdSet.add(da.id);
              outboundDstAssetIdSet.add(da.id);
            }
          }
        }
      }
    } else if (activeDstAsset && activeView === 'view3') {
      for (const e of view3Edges) {
        if (drillLevel === 'port' && activePortId) {
          if (e.dstPortId !== activePortId) continue;
          const sa = assetByIp.get(e.srcIp);
          if (sa && sa.id !== activeDstAsset.id) {
            inboundSrcAssetIdSet.add(sa.id);
            directInboundOnlySet.add(sa.id);
          }
        } else {
          if (
            (ipTrafficFilter === 'inbound' || ipTrafficFilter === 'both') &&
            e.dstIp === activeDstAsset.ip
          ) {
            const sa = assetByIp.get(e.srcIp);
            if (sa && sa.id !== activeDstAsset.id) {
              inboundSrcAssetIdSet.add(sa.id);
              directInboundOnlySet.add(sa.id);
            }
          }
          if (
            (ipTrafficFilter === 'outbound' || ipTrafficFilter === 'both') &&
            e.srcIp === activeDstAsset.ip
          ) {
            const da = assetByIp.get(e.dstIp);
            if (da && da.id !== activeDstAsset.id) {
              inboundSrcAssetIdSet.add(da.id);
              outboundDstAssetIdSet.add(da.id);
            }
          }
        }
      }
    }

    // Also collect source IPs of anomalous ports when Exposure Query is active
    const anomalySrcIdSet = new Set<string>();
    if (activeView === 'view2' && exposureQuery && exposureQuery.anomalyPorts.length > 0) {
      for (const r of view2VisibleRelations) {
        if (!anomalyPortIdSet.has(r.dstPortId)) continue;
        const sa = assetByIp.get(r.srcIp);
        if (sa) anomalySrcIdSet.add(sa.id);
      }
    }

    // Decide which IPs get full 3-layer volumetric particle entities vs batched starfield cloud
    const heroAssetIds = new Set<string>();
    if (inSpotlightFocus && activeIpId) {
      // Pure Spotlight Isolation: ONLY destination IP + its directly connected peers/sources (zero stray neighboring rings!)
      heroAssetIds.add(activeIpId);
      if (hasSelectedEdge) {
        selectedEdgeEndpointIds.forEach((id) => heroAssetIds.add(id));
      } else if (activeView === 'view1') {
        view1Model.focusPairs.slice(0, 36).forEach((pr) => {
          heroAssetIds.add(pr.assetA.id);
          heroAssetIds.add(pr.assetB.id);
        });
      } else {
        inboundSrcAssetIdSet.forEach((id) => {
          if (heroAssetIds.size < 48) heroAssetIds.add(id);
        });
      }
    } else if (inSubnetSpotlight && activeSubnetId) {
      // Strict Subnet Spotlight Isolation:
      // - Dense subnet (>10 IPs): ONLY Tier 1 key/risky/active IPs (<=14) get full volumetric particle rings;
      //   all normal IPs render as crisp, evenly-spaced, clickable concentric outer-ring star dots!
      // - Sparse subnet (<=10 IPs): all IPs in the subnet get full volumetric particle nodes.
      if (isDenseSubnet) {
        denseSubnetTier1Ids.forEach((id) => heroAssetIds.add(id));
      } else {
        assets
          .filter((a) => a.subnetId === activeSubnetId)
          .forEach((a) => heroAssetIds.add(a.id));
      }
    } else if (!isLargeScale) {
      assets.forEach((a) => heroAssetIds.add(a.id));
    } else {
      if (activeIpId) heroAssetIds.add(activeIpId);
      if (selectedEntity?.type === 'ip') heroAssetIds.add(selectedEntity.id);
      if (selectedEntity?.type === 'port') heroAssetIds.add(selectedEntity.assetId);
      inboundSrcAssetIdSet.forEach((id) => {
        if (heroAssetIds.size < 42) heroAssetIds.add(id);
      });

      if (activeView === 'view1') {
        if (view1Model.focusAsset) {
          heroAssetIds.add(view1Model.focusAsset.id);
          view1Model.focusPairs.slice(0, 24).forEach((pr) => {
            heroAssetIds.add(pr.assetA.id);
            heroAssetIds.add(pr.assetB.id);
          });
        } else {
          view1Model.critAssets.slice(0, 20).forEach((a) => heroAssetIds.add(a.id));
        }
      } else if (activeView === 'view2') {
        anomalyHostIdSet.forEach((id) => {
          if (heroAssetIds.size < 36) heroAssetIds.add(id);
        });
        view2VisibleRelations.slice(0, 18).forEach((r) => {
          const sa = assetByIp.get(r.srcIp);
          const da = assetByIp.get(r.dstIp);
          if (sa && heroAssetIds.size < 42) heroAssetIds.add(sa.id);
          if (da && heroAssetIds.size < 42) heroAssetIds.add(da.id);
        });
      } else {
        view3Edges.slice(0, 18).forEach((e) => {
          const sa = assetByIp.get(e.srcIp);
          const da = assetByIp.get(e.dstIp);
          if (sa && heroAssetIds.size < 42) heroAssetIds.add(sa.id);
          if (da && heroAssetIds.size < 42) heroAssetIds.add(da.id);
        });
      }
    }

    // =========================================================================
    // L4 COMPACT EGO-GRAPH RE-LAYOUT (IP / Port Spotlight Focus)
    // Pulls distant cross-subnet/cross-zone peer IPs into a balanced, port-aligned
    // concentric orbit around the focused IP so ports, arcs & labels stay crisp.
    // Clicking any peer IP seamlessly shifts spotlight focus to that peer IP.
    // =========================================================================
    const spotlightPortAngleMap = new Map<string, number>();
    let spotlightPortOrbitR = 4.6;
    if (inSpotlightFocus && activeDstAsset) {
      const [cx, cy, cz] = activeDstAsset.position;
      displayPosMap.set(activeDstAsset.id, [cx, cy, cz]);

      const ports = activeDstAsset.ports;
      const pLen = ports.length;
      spotlightPortOrbitR = Math.max(4.6, Math.min(6.8, 3.8 + pLen * 0.44));
      ports.forEach((pt, pIdx) => {
        let ang: number;
        if (pLen === 1) {
          ang = -Math.PI * 0.14;
        } else if (pLen === 2) {
          ang = pIdx === 0 ? -Math.PI * 0.24 : Math.PI * 0.76;
        } else {
          ang = (pIdx / pLen) * Math.PI * 2 - Math.PI * 0.28;
        }
        spotlightPortAngleMap.set(pt.id, ang);
      });

      const peerAssets = assets.filter(
        (a) => a.id !== activeDstAsset.id && heroAssetIds.has(a.id)
      );
      if (peerAssets.length > 0 && isIndirectSpotlight) {
        const pivotList = peerAssets.filter((a) => indirectPivotAssetIdSet.has(a.id));
        const remoteList = peerAssets.filter((a) => !indirectPivotAssetIdSet.has(a.id));
        const pivotAngleMap = new Map<string, number>();

        if (layoutStyle === 'split_lr') {
          // =================================================================
          // STYLE B: LEFT-RIGHT HEMISPHERE SPLIT LAYOUT
          // Left (-X): Inbound indirect sources (outer) → Inbound pivots (inner) → Center Host
          // Right (+X): Center Host → Outbound pivots (inner) → Outbound indirect targets (outer)
          // =================================================================
          const rPivot = 11.2;
          const rRemote = 18.8;

          const inPivots = pivotList.filter((a) => indirectNodeRoleMap.get(a.id) === '入站跳板');
          const outPivots = pivotList.filter((a) => indirectNodeRoleMap.get(a.id) === '出站跳板');
          const biPivots = pivotList.filter((a) => indirectNodeRoleMap.get(a.id) === '双向跳板');

          const spreadArc = (
            list: NetworkAsset[],
            centerAng: number,
            maxSpan: number,
            radius: number,
            yAmp: number
          ) => {
            const span = Math.min(maxSpan, Math.max(0.45, (list.length - 1) * 0.42));
            list.forEach((item, idx) => {
              const ang =
                list.length === 1
                  ? centerAng
                  : centerAng - span * 0.5 + (idx / (list.length - 1)) * span;
              pivotAngleMap.set(item.id, ang);
              displayPosMap.set(item.id, [
                cx + Math.cos(ang) * radius,
                cy + yAmp * Math.sin(idx * 1.5),
                cz + Math.sin(ang) * radius,
              ]);
            });
          };

          // Left hemisphere = around PI (180°); Right hemisphere = around 0 (0°)
          spreadArc(inPivots, Math.PI, Math.PI * 0.68, rPivot, 0.16);
          spreadArc(outPivots, 0, Math.PI * 0.68, rPivot, 0.16);
          biPivots.forEach((bp, idx) => {
            const ang = idx % 2 === 0 ? -Math.PI * 0.5 : Math.PI * 0.5;
            pivotAngleMap.set(bp.id, ang);
            displayPosMap.set(bp.id, [
              cx + Math.cos(ang) * rPivot,
              cy + 0.18,
              cz + Math.sin(ang) * rPivot,
            ]);
          });

          const inRemotes = remoteList.filter((a) => indirectNodeRoleMap.get(a.id) === '间接入站源');
          const outRemotes = remoteList.filter((a) => indirectNodeRoleMap.get(a.id) !== '间接入站源');

          const placeSideRemotes = (
            list: NetworkAsset[],
            centerAng: number,
            maxSpan: number
          ) => {
            if (list.length === 0) return;
            // Sort by parent pivot angle so lines do not cross
            const sorted = [...list].sort((a, b) => {
              const pa = pivotAngleMap.get(indirectRemoteToPivotMap.get(a.id) ?? '') ?? centerAng;
              const pb = pivotAngleMap.get(indirectRemoteToPivotMap.get(b.id) ?? '') ?? centerAng;
              return pa - pb;
            });
            const span = Math.min(maxSpan, Math.max(0.42, (sorted.length - 1) * 0.32));
            sorted.forEach((rm, idx) => {
              const ang =
                sorted.length === 1
                  ? centerAng
                  : centerAng - span * 0.5 + (idx / (sorted.length - 1)) * span;
              displayPosMap.set(rm.id, [
                cx + Math.cos(ang) * rRemote,
                cy - 0.14 * Math.cos(idx * 1.4),
                cz + Math.sin(ang) * rRemote,
              ]);
            });
          };

          placeSideRemotes(inRemotes, Math.PI, Math.PI * 0.78);
          placeSideRemotes(outRemotes, 0, Math.PI * 0.78);

          // Left (inbound) subtle arcs + far-left region header
          const leftInArc = createDashedArc(rPivot, Math.PI * 0.62, Math.PI * 1.38, 42, 0x10b981, 0.24, 0.45, 0.4);
          leftInArc.position.set(cx, cy - 0.85, cz);
          dynamicGroup.add(leftInArc);
          const leftOutArc = createDashedArc(rRemote, Math.PI * 0.58, Math.PI * 1.42, 54, 0xf59e0b, 0.2, 0.55, 0.45);
          leftOutArc.position.set(cx, cy - 0.88, cz);
          dynamicGroup.add(leftOutArc);

          // Right (outbound) subtle arcs + far-right region header
          const rightInArc = createDashedArc(rPivot, -Math.PI * 0.38, Math.PI * 0.38, 42, 0x38bdf8, 0.24, 0.45, 0.4);
          rightInArc.position.set(cx, cy - 0.85, cz);
          dynamicGroup.add(rightInArc);
          const rightOutArc = createDashedArc(rRemote, -Math.PI * 0.42, Math.PI * 0.42, 54, 0xa78bfa, 0.2, 0.55, 0.45);
          rightOutArc.position.set(cx, cy - 0.88, cz);
          dynamicGroup.add(rightOutArc);

          // Subtle far-edge directional headers (never collide with nodes!)
          bundle.labels.push({
            id: 'split-lr-left-title',
            worldPos: new THREE.Vector3(cx - rRemote * 0.86, cy + 2.6, cz - rRemote * 0.62),
            html: `<span style="width:6px;height:6px;border-radius:9999px;background:#F59E0B;display:inline-block"></span><span style="font-size:10.5px;font-weight:600;color:#FDE68A">间接入站来源 →</span><span style="font-size:9.5px;color:#94A3B8">${inRemotes.length} 源</span>`,
            priority: 86,
            target: { type: 'ip', id: activeDstAsset.id },
            kind: 'edge',
            borderColor: 'rgba(245,158,11,0.38)',
            isPassiveBadge: true,
          });
          bundle.labels.push({
            id: 'split-lr-right-title',
            worldPos: new THREE.Vector3(cx + rRemote * 0.86, cy + 2.6, cz - rRemote * 0.62),
            html: `<span style="font-size:10.5px;font-weight:600;color:#DDD6FE">→ 间接出站目标</span><span style="font-size:9.5px;color:#94A3B8">${outRemotes.length} 目</span><span style="width:6px;height:6px;border-radius:9999px;background:#A78BFA;display:inline-block"></span>`,
            priority: 86,
            target: { type: 'ip', id: activeDstAsset.id },
            kind: 'edge',
            borderColor: 'rgba(167,139,250,0.38)',
            isPassiveBadge: true,
          });
        } else {
          // =================================================================
          // STYLE A: 360° RADIAL CLEAN CONCENTRIC RINGS (Outward pure-IP labels)
          // =================================================================
          const rPivot = 10.8;
          const rRemote = 18.2;

          pivotList.forEach((pv, pIdx) => {
            const ang = (pIdx / Math.max(1, pivotList.length)) * Math.PI * 2 - Math.PI * 0.25;
            pivotAngleMap.set(pv.id, ang);
            displayPosMap.set(pv.id, [
              cx + Math.cos(ang) * rPivot,
              cy + 0.15 * Math.sin(pIdx * 1.6),
              cz + Math.sin(ang) * rPivot,
            ]);
          });

          // Group remote indirect nodes around their connecting pivot angle so multi-hop chains fan out cleanly
          const byPivot = new Map<string, NetworkAsset[]>();
          remoteList.forEach((rm) => {
            const pKey = indirectRemoteToPivotMap.get(rm.id) ?? '__none__';
            const list = byPivot.get(pKey) ?? [];
            list.push(rm);
            byPivot.set(pKey, list);
          });
          let orphanIdx = 0;
          byPivot.forEach((group, pKey) => {
            const baseAng =
              pivotAngleMap.get(pKey) ??
              (orphanIdx++ / Math.max(1, remoteList.length)) * Math.PI * 2 + 0.3;
            const step = Math.min(0.46, (Math.PI * 0.9) / Math.max(1, group.length));
            group.forEach((rm, gIdx) => {
              const ang = baseAng + (gIdx - (group.length - 1) * 0.5) * step;
              displayPosMap.set(rm.id, [
                cx + Math.cos(ang) * rRemote,
                cy - 0.15 * Math.cos(gIdx * 1.4),
                cz + Math.sin(ang) * rRemote,
              ]);
            });
          });

          const pvRing = createDashedCircle(rPivot, 84, 0x38bdf8, 0.24, 0.48, 0.42);
          pvRing.position.set(cx, cy - 0.85, cz);
          dynamicGroup.add(pvRing);
          if (remoteList.length > 0) {
            const rmRing = createDashedCircle(rRemote, 96, 0xa78bfa, 0.18, 0.55, 0.45);
            rmRing.position.set(cx, cy - 0.88, cz);
            dynamicGroup.add(rmRing);
          }
        }
      } else if (
        peerAssets.length > 0 &&
        layoutStyle === 'split_lr' &&
        ipTrafficFilter === 'both' &&
        (activeView === 'view2' || activeView === 'view3')
      ) {
        // STYLE B also supports '入+出' direct mode: Inbound on Left (-X), Outbound on Right (+X)
        const inPeers = peerAssets.filter(
          (a) => directInboundOnlySet.has(a.id) && !outboundDstAssetIdSet.has(a.id)
        );
        const outPeers = peerAssets.filter(
          (a) => outboundDstAssetIdSet.has(a.id) && !directInboundOnlySet.has(a.id)
        );
        const biPeers = peerAssets.filter(
          (a) => directInboundOnlySet.has(a.id) && outboundDstAssetIdSet.has(a.id)
        );
        const rSide = Math.max(12.6, Math.min(17.2, 11.4 + Math.max(inPeers.length, outPeers.length) * 0.72));
        const placeDirectSide = (list: NetworkAsset[], centerAng: number) => {
          const span = Math.min(Math.PI * 0.78, Math.max(0.45, (list.length - 1) * 0.36));
          list.forEach((p, idx) => {
            const ang =
              list.length === 1
                ? centerAng
                : centerAng - span * 0.5 + (idx / (list.length - 1)) * span;
            displayPosMap.set(p.id, [
              cx + Math.cos(ang) * rSide,
              cy + 0.15 * Math.sin(idx * 1.5),
              cz + Math.sin(ang) * rSide,
            ]);
          });
        };
        placeDirectSide(inPeers, Math.PI);
        placeDirectSide(outPeers, 0);
        biPeers.forEach((p, idx) => {
          const ang = idx % 2 === 0 ? -Math.PI * 0.5 : Math.PI * 0.5;
          displayPosMap.set(p.id, [cx + Math.cos(ang) * rSide, cy + 0.15, cz + Math.sin(ang) * rSide]);
        });
        const lArc = createDashedArc(rSide, Math.PI * 0.58, Math.PI * 1.42, 48, 0x10b981, 0.24, 0.5, 0.42);
        lArc.position.set(cx, cy - 0.85, cz);
        dynamicGroup.add(lArc);
        const rArc = createDashedArc(rSide, -Math.PI * 0.42, Math.PI * 0.42, 48, 0x38bdf8, 0.24, 0.5, 0.42);
        rArc.position.set(cx, cy - 0.85, cz);
        dynamicGroup.add(rArc);
        bundle.labels.push({
          id: 'split-lr-direct-left',
          worldPos: new THREE.Vector3(cx - rSide * 0.84, cy + 2.2, cz - rSide * 0.62),
          html: `<span style="width:6px;height:6px;border-radius:9999px;background:#34D399;display:inline-block"></span><span style="font-size:10.5px;font-weight:600;color:#A7F3D0">入站来源 →</span><span style="font-size:9.5px;color:#94A3B8">${inPeers.length + biPeers.length}</span>`,
          priority: 86,
          target: { type: 'ip', id: activeDstAsset.id },
          kind: 'edge',
          borderColor: 'rgba(16,185,129,0.4)',
          isPassiveBadge: true,
        });
        bundle.labels.push({
          id: 'split-lr-direct-right',
          worldPos: new THREE.Vector3(cx + rSide * 0.84, cy + 2.2, cz - rSide * 0.62),
          html: `<span style="font-size:10.5px;font-weight:600;color:#BAE6FD">→ 出站目标</span><span style="font-size:9.5px;color:#94A3B8">${outPeers.length + biPeers.length}</span><span style="width:6px;height:6px;border-radius:9999px;background:#38BDF8;display:inline-block"></span>`,
          priority: 86,
          target: { type: 'ip', id: activeDstAsset.id },
          kind: 'edge',
          borderColor: 'rgba(56,189,248,0.4)',
          isPassiveBadge: true,
        });
      } else if (peerAssets.length > 0) {
        const normAngle = (a: number) => {
          let x = a;
          while (x <= -Math.PI) x += Math.PI * 2;
          while (x > Math.PI) x -= Math.PI * 2;
          return x;
        };

        type PeerItem = {
          asset: NetworkAsset;
          groupKey: string;
          baseAng: number;
          ang: number;
        };
        const items: PeerItem[] = peerAssets.map((peer) => {
          const hitPortIds: string[] = [];
          if (activeView === 'view2') {
            for (const r of view2VisibleRelations) {
              const dec = relationDecisions[r.id] ?? r.initialDecision;
              if (dec === 'denied') continue;
              if (r.srcIp !== peer.ip || r.dstIp !== activeDstAsset.ip) continue;
              if (drillLevel === 'port' && activePortId && r.dstPortId !== activePortId) continue;
              if (spotlightPortAngleMap.has(r.dstPortId)) hitPortIds.push(r.dstPortId);
            }
          } else if (activeView === 'view3') {
            for (const e of view3Edges) {
              if (e.srcIp !== peer.ip || e.dstIp !== activeDstAsset.ip) continue;
              if (drillLevel === 'port' && activePortId && e.dstPortId !== activePortId) continue;
              if (e.dstPortId && spotlightPortAngleMap.has(e.dstPortId)) {
                hitPortIds.push(e.dstPortId);
              }
            }
          }

          let baseAng: number;
          let groupKey: string;
          if (hitPortIds.length > 0) {
            const uniqueIds = Array.from(new Set(hitPortIds)).sort();
            let sumS = 0;
            let sumC = 0;
            for (const pid of uniqueIds) {
              const pa = spotlightPortAngleMap.get(pid) ?? 0;
              sumS += Math.sin(pa);
              sumC += Math.cos(pa);
            }
            baseAng =
              Math.hypot(sumS, sumC) > 1e-3
                ? Math.atan2(sumS, sumC)
                : spotlightPortAngleMap.get(uniqueIds[0]) ?? 0;
            groupKey = uniqueIds.join('|');
          } else {
            const dx = peer.position[0] - cx;
            const dz = peer.position[2] - cz;
            baseAng = Math.hypot(dx, dz) > 1e-3 ? Math.atan2(dz, dx) : 0;
            groupKey = `dir:${peer.id}`;
          }
          return { asset: peer, groupKey, baseAng: normAngle(baseAng), ang: normAngle(baseAng) };
        });

        // Symmetrically fan out peers that access the exact same port(s)
        const byGroup = new Map<string, PeerItem[]>();
        items.forEach((it) => {
          const list = byGroup.get(it.groupKey) ?? [];
          list.push(it);
          byGroup.set(it.groupKey, list);
        });
        byGroup.forEach((group) => {
          if (group.length <= 1) return;
          group.sort((a, b) => a.asset.ip.localeCompare(b.asset.ip));
          const nearVertical = Math.abs(Math.sin(group[0].baseAng)) > 0.55;
          const minFanStep = nearVertical && items.length <= 4 ? 0.96 : 0.62;
          const step = Math.min(minFanStep, (Math.PI * 1.28) / group.length);
          group.forEach((it, idx) => {
            it.ang = normAngle(it.baseAng + (idx - (group.length - 1) * 0.5) * step);
          });
        });

        items.sort((a, b) => a.ang - b.ang);

        if (items.length <= 12) {
          const rPeer =
            items.length === 1
              ? 10.2
              : Math.max(12.2, Math.min(18.2, 10.6 + items.length * 0.68));

          if (items.length >= 2) {
            const minGap = Math.min(0.68, (Math.PI * 1.78) / Math.max(items.length, 3));
            for (let iter = 0; iter < 14; iter++) {
              for (let i = 0; i < items.length; i++) {
                const j = (i + 1) % items.length;
                let diff = items[j].ang - items[i].ang;
                if (j === 0) diff += Math.PI * 2;
                if (diff < minGap) {
                  const push = (minGap - diff) * 0.5;
                  items[i].ang -= push;
                  items[j].ang += push;
                }
              }
            }
          }

          items.forEach((it, idx) => {
            let a = normAngle(it.ang);
            // Keep sparse peers (<= 4) out of the steep top/bottom dead-zones so nodes & labels never hide behind HUD bars
            if (items.length <= 4) {
              if (Math.sin(a) > 0.62) {
                const targetLim = Math.asin(0.62); // ~38 deg below horizontal
                a = Math.cos(a) >= 0 ? targetLim : Math.PI - targetLim;
              } else if (Math.sin(a) < -0.74) {
                const targetLim = -Math.asin(0.74);
                a = Math.cos(a) >= 0 ? targetLim : -Math.PI - targetLim;
              }
            } else if (items.length <= 6 && Math.abs(Math.cos(a)) < 0.2) {
              // Avoid stacking directly behind/in front of the center IP label
              a = normAngle(a + (Math.cos(a) >= 0 ? 0.24 : -0.24));
            }
            displayPosMap.set(it.asset.id, [
              cx + Math.cos(a) * rPeer,
              cy + 0.16 * Math.sin(idx * 1.9),
              cz + Math.sin(a) * rPeer,
            ]);
          });

          if (items.length >= 2) {
            const peerRing = createDashedCircle(rPeer, 84, 0x64748b, 0.12, 0.44, 0.44);
            peerRing.position.set(cx, cy - 0.85, cz);
            dynamicGroup.add(peerRing);
          }
        } else {
          const innerItems: PeerItem[] = [];
          const outerItems: PeerItem[] = [];
          items.forEach((it, idx) => {
            if (idx % 2 === 0) innerItems.push(it);
            else outerItems.push(it);
          });
          const rInner = 14.4;
          const rOuter = 20.6;
          innerItems.forEach((it, idx) => {
            const a = (idx / innerItems.length) * Math.PI * 2 - Math.PI * 0.2;
            displayPosMap.set(it.asset.id, [
              cx + Math.cos(a) * rInner,
              cy + 0.14 * Math.sin(idx * 1.7),
              cz + Math.sin(a) * rInner,
            ]);
          });
          const stagger = Math.PI / Math.max(1, outerItems.length);
          outerItems.forEach((it, idx) => {
            const a = (idx / outerItems.length) * Math.PI * 2 - Math.PI * 0.2 + stagger;
            displayPosMap.set(it.asset.id, [
              cx + Math.cos(a) * rOuter,
              cy - 0.12 * Math.sin(idx * 1.5),
              cz + Math.sin(a) * rOuter,
            ]);
          });
          const innerRing = createDashedCircle(rInner, 84, 0x64748b, 0.1, 0.44, 0.44);
          innerRing.position.set(cx, cy - 0.85, cz);
          dynamicGroup.add(innerRing);
          const outerRing = createDashedCircle(rOuter, 96, 0x64748b, 0.08, 0.48, 0.48);
          outerRing.position.set(cx, cy - 0.88, cz);
          dynamicGroup.add(outerRing);
        }
      }
    }

    // Batched background cloud for non-hero IPs at 500–3000 scale (completely hidden in IP/Port focus; restricted to active subnet in Subnet focus!)
    const bgAssets = inSpotlightFocus
      ? []
      : inSubnetSpotlight && activeSubnetId
      ? assets.filter((a) => a.subnetId === activeSubnetId && !heroAssetIds.has(a.id))
      : assets.filter((a) => !heroAssetIds.has(a.id));
    if (bgAssets.length > 0) {
      const count = bgAssets.length;
      const corePos = new Float32Array(count * 3);
      const coreCol = new Float32Array(count * 3);
      const auraPos = new Float32Array(count * 3);
      const auraCol = new Float32Array(count * 3);

      const hitGeo = new THREE.SphereGeometry(0.95, 6, 6);
      const hitMat = new THREE.MeshBasicMaterial({ visible: false });
      const instMesh = new THREE.InstancedMesh(hitGeo, hitMat, count);
      instMesh.frustumCulled = false;
      const dummy = new THREE.Object3D();
      const white = new THREE.Color(0xffffff);
      const dimBg = new THREE.Color(0x16142e);

      for (let i = 0; i < count; i++) {
        const a = bgAssets[i];
        bundle.instancedAssetIds.push(a.id);
        const [x, y, z] = getAssetPos(a);
        corePos[i * 3] = x;
        corePos[i * 3 + 1] = y;
        corePos[i * 3 + 2] = z;
        auraPos[i * 3] = x;
        auraPos[i * 3 + 1] = y;
        auraPos[i * 3 + 2] = z;

        const inScope =
          drillLevel === 'global' ||
          (drillLevel === 'zone' && a.zoneId === activeZoneId) ||
          (drillLevel === 'subnet' && a.subnetId === activeSubnetId);
        const hex = getSemanticIpColor(a, activeView, anomalyHostIdSet.has(a.id));
        if (isDenseSubnet) {
          bundle.denseAssetMeta.set(a.id, {
            ip: a.ip,
            hostname: a.hostname,
            portCount: a.ports.length,
            colorHex: hex,
            pos: new THREE.Vector3(x, y, z),
          });
        }
        const baseC = new THREE.Color(hex);
        const cCore = isDenseSubnet
          ? baseC.clone().lerp(white, 0.34)
          : inScope
          ? baseC.clone().lerp(white, 0.25)
          : baseC.clone().lerp(dimBg, 0.72);
        const cAura = isDenseSubnet
          ? baseC.clone().multiplyScalar(0.62)
          : inScope
          ? baseC.clone().multiplyScalar(0.75)
          : baseC.clone().lerp(dimBg, 0.85);

        coreCol[i * 3] = cCore.r;
        coreCol[i * 3 + 1] = cCore.g;
        coreCol[i * 3 + 2] = cCore.b;
        auraCol[i * 3] = cAura.r;
        auraCol[i * 3 + 1] = cAura.g;
        auraCol[i * 3 + 2] = cAura.b;

        dummy.position.set(x, y, z);
        dummy.scale.setScalar(isDenseSubnet ? 1.45 : inScope ? 1 : 0.2);
        dummy.updateMatrix();
        instMesh.setMatrixAt(i, dummy.matrix);
      }
      instMesh.instanceMatrix.needsUpdate = true;
      instMesh.computeBoundingBox();
      instMesh.computeBoundingSphere();
      dynamicGroup.add(instMesh);
      bundle.instancedPickMesh = instMesh;

      const cGeo = new THREE.BufferGeometry();
      cGeo.setAttribute('position', new THREE.BufferAttribute(corePos, 3));
      cGeo.setAttribute('color', new THREE.BufferAttribute(coreCol, 3));
      dynamicGroup.add(
        new THREE.Points(
          cGeo,
          new THREE.PointsMaterial({
            size: isDenseSubnet ? 0.88 : drillLevel === 'subnet' ? 0.58 : 0.92,
            map: particleTex,
            vertexColors: true,
            transparent: true,
            opacity: isDenseSubnet ? 0.9 : drillLevel === 'ip' || drillLevel === 'port' ? 0.28 : 0.86,
            depthWrite: false,
            blending: THREE.AdditiveBlending,
          })
        )
      );

      const aGeo = new THREE.BufferGeometry();
      aGeo.setAttribute('position', new THREE.BufferAttribute(auraPos, 3));
      aGeo.setAttribute('color', new THREE.BufferAttribute(auraCol, 3));
      dynamicGroup.add(
        new THREE.Points(
          aGeo,
          new THREE.PointsMaterial({
            size: isDenseSubnet ? 1.85 : drillLevel === 'subnet' ? 1.5 : 2.3,
            map: glowTex,
            vertexColors: true,
            transparent: true,
            opacity: isDenseSubnet ? 0.26 : drillLevel === 'ip' || drillLevel === 'port' ? 0.1 : 0.34,
            depthWrite: false,
            blending: THREE.AdditiveBlending,
          })
        )
      );
    }

    // Track expanded L4 port world positions & shield materials for precise edge anchoring
    const portWorldPosMap = new Map<string, THREE.Vector3>();
    const portShieldMetaMap = new Map<
      string,
      { center: THREE.Vector3; radius: number; material: THREE.ShaderMaterial }
    >();

    // Render Hero Full-Detail Single-IP 3D Volumetric Particle Entities (EXACT preserved style!)
    assets.forEach((asset, aIdx) => {
      if (!heroAssetIds.has(asset.id)) return;
      const [ax, ay, az] = getAssetPos(asset);
      const isSelected =
        (selectedEntity?.type === 'ip' && selectedEntity.id === asset.id) ||
        activeIpId === asset.id ||
        (activeView === 'view1' && view1Model.focusAsset?.id === asset.id);
      const isView1Peer = activeView === 'view1' && view1Model.focusPeerIdSet.has(asset.id);
      const isInboundSrc = inboundSrcAssetIdSet.has(asset.id);
      const isActiveDst = activeView !== 'view1' && activeIpId === asset.id;
      const isAnomalousHost = anomalyHostIdSet.has(asset.id);
      const critCount = getCriticalVulns(asset).length;

      const isSelectedEdgeEnd = selectedEdgeEndpointIds.has(asset.id);
      const isAnomSrc = anomalySrcIdSet.has(asset.id);
      const hasAnomalyFilter = Boolean(
        activeView === 'view2' && exposureQuery && exposureQuery.anomalyPorts.length > 0
      );

      const inFocusScope =
        drillLevel === 'global' ||
        (drillLevel === 'zone' && asset.zoneId === activeZoneId) ||
        (drillLevel === 'subnet' && asset.subnetId === activeSubnetId) ||
        isSelected ||
        isView1Peer ||
        isInboundSrc ||
        isSelectedEdgeEnd ||
        isAnomalousHost ||
        isAnomSrc;

      // Strict visual isolation: when highlighting a line, a focused IP, subnet, or exposure query, aggressively dim all unrelated nodes
      let baseOpacity = inFocusScope ? 0.94 : 0.16;
      if (hasSelectedEdge) {
        baseOpacity = isSelectedEdgeEnd ? 1.0 : 0.12;
      } else if (inSubnetSpotlight) {
        baseOpacity = asset.subnetId === activeSubnetId ? 0.96 : 0.0;
      } else if (activeDstAsset && activeView !== 'view1') {
        baseOpacity = isActiveDst ? 1.0 : isInboundSrc ? 0.8 : 0.13;
      } else if (activeView === 'view1' && view1Model.focusAsset) {
        baseOpacity = isSelected ? 1.0 : isView1Peer ? 0.8 : 0.14;
      } else if (hasAnomalyFilter) {
        baseOpacity = isAnomalousHost ? 1.0 : isAnomSrc ? 0.85 : 0.14;
      } else if (activeView === 'view1' && !view1Model.focusAsset && critCount === 0) {
        baseOpacity = inFocusScope ? 0.35 : 0.15;
      }
      if (isSelected && !hasSelectedEdge) baseOpacity = 1.0;

      const nodeGroup = new THREE.Group();
      nodeGroup.position.set(ax, ay, az);
      dynamicGroup.add(nodeGroup);

      const orbHex = getSemanticIpColor(asset, activeView, isAnomalousHost);
      const semanticColor = new THREE.Color(orbHex);
      const coreScale = isSelected
        ? inSpotlightFocus
          ? 1.34
          : 1.22
        : inSpotlightFocus
        ? 1.14
        : inFocusScope
        ? 1.02
        : 0.72;
      const ipEntityRadius = 1.24 * coreScale;
      const isWarmAsset = semanticColor.r >= semanticColor.b;
      const midCoreTint = semanticColor
        .clone()
        .lerp(new THREE.Color(isWarmAsset ? 0xfef3c7 : 0xe0e7ff), 0.54);
      const heartTint = semanticColor
        .clone()
        .lerp(new THREE.Color(isWarmAsset ? 0xfffbeb : 0xf5f7ff), 0.78);

      // Layer 1A: Wide atmospheric radial nebula aura
      const outerGlow = new THREE.Sprite(
        new THREE.SpriteMaterial({
          map: glowTex,
          color: semanticColor,
          transparent: true,
          opacity: Math.min(1, baseOpacity * (isSelected ? 0.76 : 0.6)),
          depthWrite: false,
          blending: THREE.AdditiveBlending,
        })
      );
      outerGlow.scale.set(3.55 * coreScale, 3.55 * coreScale, 1);
      nodeGroup.add(outerGlow);

      // Layer 1B: Luminous soft energy core (non-solid)
      const midCore = new THREE.Sprite(
        new THREE.SpriteMaterial({
          map: glowTex,
          color: midCoreTint,
          transparent: true,
          opacity: Math.min(1, baseOpacity * (isSelected ? 0.96 : 0.84)),
          depthWrite: false,
          blending: THREE.AdditiveBlending,
        })
      );
      midCore.scale.set(1.72 * coreScale, 1.72 * coreScale, 1);
      nodeGroup.add(midCore);

      // Layer 1C: Tight soft radiant focal heart (never a solid white ball)
      const starCore = new THREE.Sprite(
        new THREE.SpriteMaterial({
          map: glowTex,
          color: heartTint,
          transparent: true,
          opacity: Math.min(1, baseOpacity * (isSelected ? 1.0 : 0.92)),
          depthWrite: false,
          blending: THREE.AdditiveBlending,
        })
      );
      starCore.scale.set(0.78 * coreScale, 0.78 * coreScale, 1);
      nodeGroup.add(starCore);

      // Layer 2: Dense 3D spherical interior particle volume
      const ipVolCount = isSelected
        ? 360
        : isLargeScale
        ? 185
        : inFocusScope
        ? 250
        : 105;
      const ipVol = createVolumetricNebulaLayer(
        4000 + aIdx * 37,
        ipEntityRadius,
        ipVolCount,
        semanticColor,
        isSelected ? 0.32 : 0.28,
        Math.min(1, baseOpacity * (isSelected ? 1.0 : 0.98)),
        'volume'
      );
      nodeGroup.add(ipVol.points);
      bundle.nebulaMaterials.push(ipVol.material);
      bundle.rotatingObjects.push({
        obj: ipVol.points,
        speedY: 0.032 * (aIdx % 2 === 0 ? 1 : -1),
      });

      // Layer 3: Outer drifting bokeh halo pearls
      const ipHaloCount = isSelected ? 74 : isLargeScale ? 34 : inFocusScope ? 50 : 20;
      const ipHalo = createVolumetricNebulaLayer(
        4700 + aIdx * 53,
        ipEntityRadius,
        ipHaloCount,
        semanticColor,
        isSelected ? 0.37 : 0.33,
        Math.min(1, baseOpacity * (isSelected ? 1.0 : 0.92)),
        'halo'
      );
      nodeGroup.add(ipHalo.points);
      bundle.nebulaMaterials.push(ipHalo.material);
      bundle.rotatingObjects.push({
        obj: ipHalo.points,
        speedY: -0.022 * (aIdx % 2 === 0 ? 1 : -1),
      });

      // Role-tinted bottom locating ring when acting as an L4 peer (fuses role into the node itself!)
      const indirectRoleForNode = isIndirectSpotlight ? indirectNodeRoleMap.get(asset.id) : undefined;
      const isDirectOutboundPeer =
        inSpotlightFocus &&
        !isSelected &&
        outboundDstAssetIdSet.has(asset.id) &&
        (ipTrafficFilter === 'outbound' || ipTrafficFilter === 'both');
      const roleRingColor = indirectRoleForNode
        ? new THREE.Color(
            indirectRoleForNode === '出站跳板'
              ? 0x38bdf8
              : indirectRoleForNode === '入站跳板'
              ? 0x10b981
              : indirectRoleForNode === '双向跳板'
              ? 0x818cf8
              : indirectRoleForNode === '间接入站源'
              ? 0xf59e0b
              : 0xa78bfa
          )
        : isDirectOutboundPeer
        ? new THREE.Color(0x38bdf8)
        : semanticColor;

      const softBand = createBasePedestalRing(
        0.88 * coreScale,
        0.14 * coreScale,
        roleRingColor,
        isSelected ? 0.18 : indirectRoleForNode || isDirectOutboundPeer ? 0.18 : inFocusScope ? 0.11 : 0.03
      );
      softBand.position.y = -0.78 * coreScale;
      nodeGroup.add(softBand);

      const baseHalo = createBasePedestalRing(
        0.88 * coreScale,
        isSelected ? 0.032 : indirectRoleForNode || isDirectOutboundPeer ? 0.032 : 0.024,
        roleRingColor,
        isSelected ? 0.94 : indirectRoleForNode || isDirectOutboundPeer ? 0.92 : inFocusScope ? 0.76 : 0.26
      );
      baseHalo.position.y = -0.78 * coreScale;
      nodeGroup.add(baseHalo);

      // View 2 Exposure Anomaly beacon ring on host IP (when not drilled into its ports yet)
      if (isAnomalousHost && activeIpId !== asset.id) {
        const beacon = createBasePedestalRing(1.22 * coreScale, 0.04, 0xf59e0b, 0.75);
        beacon.position.y = -0.76 * coreScale;
        nodeGroup.add(beacon);
        bundle.pulseRings.push({ mesh: beacon, baseScale: 1, phase: aIdx * 0.7 });
      }

      // Click hit sphere proxy
      const ipProxy = new THREE.Mesh(
        new THREE.SphereGeometry(1.32 * coreScale, 10, 10),
        new THREE.MeshBasicMaterial({ visible: false })
      );
      ipProxy.userData.pickTarget = { type: 'ip', id: asset.id } as PickTarget;
      if (inSubnetSpotlight) {
        ipProxy.userData.subnetHoverKey = `ip:${asset.id}`;
      }
      nodeGroup.add(ipProxy);
      bundle.pickables.push(ipProxy);

      // Register hover tooltip with full Chinese identity for L4 peer IPs so floating pills stay pure-IP & ultra-clean
      if (inSpotlightFocus && !isSelected && (indirectRoleForNode || isDirectOutboundPeer || isInboundSrc)) {
        const roleText = indirectRoleForNode
          ? indirectRoleForNode
          : isDirectOutboundPeer && directInboundOnlySet.has(asset.id)
          ? '入站 + 出站'
          : isDirectOutboundPeer
          ? '直连出站目的'
          : '直连入站源';
        const roleCss =
          indirectRoleForNode === '间接入站源'
            ? { bg: 'rgba(245,158,11,0.25)', fg: '#FDE68A', border: 'rgba(245,158,11,0.68)' }
            : indirectRoleForNode === '间接出站目的'
            ? { bg: 'rgba(167,139,250,0.25)', fg: '#DDD6FE', border: 'rgba(167,139,250,0.68)' }
            : indirectRoleForNode === '入站跳板'
            ? { bg: 'rgba(16,185,129,0.25)', fg: '#6EE7B7', border: 'rgba(16,185,129,0.65)' }
            : indirectRoleForNode === '出站跳板' || isDirectOutboundPeer
            ? { bg: 'rgba(56,189,248,0.25)', fg: '#7DD3FC', border: 'rgba(56,189,248,0.65)' }
            : { bg: 'rgba(99,102,241,0.25)', fg: '#C7D2FE', border: 'rgba(129,140,248,0.6)' };
        bundle.ipHoverMeta.set(asset.id, {
          pos: new THREE.Vector3(ax, ay + 1.4 * coreScale, az),
          borderColor: roleCss.border,
          html: `<span style="width:6px;height:6px;border-radius:9999px;background:${orbHex};display:inline-block"></span><span style="font-family:ui-monospace,monospace;font-weight:600;color:#F8FAFC">${escapeHtml(asset.ip)}</span><span style="background:${roleCss.bg};color:${roleCss.fg};border-radius:9999px;padding:0 6px;font-size:9.5px;font-weight:600">${roleText}</span><span style="color:#94A3B8;font-size:10px">${escapeHtml(asset.hostname)} · 点击聚焦</span>`,
        });
      }

      // Hide unrelated IP labels whenever an edge, IP, subnet, View 1 focus, or exposure query is highlighted
      const showIpLabel = hasSelectedEdge
        ? isSelectedEdgeEnd
        : inSubnetSpotlight
        ? asset.subnetId === activeSubnetId
        : activeDstAsset && activeView !== 'view1'
        ? isActiveDst || isInboundSrc
        : hasAnomalyFilter
        ? isAnomalousHost || isAnomSrc
        : activeView === 'view1' && view1Model.focusAsset
        ? isSelected || isView1Peer
        : isSelected ||
          isView1Peer ||
          isInboundSrc ||
          isAnomalousHost ||
          (!isLargeScale && inFocusScope);

      if (showIpLabel) {
        const countBadge =
          critCount > 0
            ? `<span style="background:rgba(245,158,11,0.22);color:#FCD34D;border-radius:6px;padding:0 5px;font-size:10px;font-weight:700">${critCount}</span>`
            : '';
        const anomBadge = isAnomalousHost
          ? `<span style="background:rgba(245,158,11,0.28);color:#FDE68A;border-radius:6px;padding:0 4px;font-size:9px">超标</span>`
          : '';
        const shieldedCount =
          activeView === 'view3'
            ? asset.ports.filter((pt) => shieldMap.get(pt.id)?.mode === 'enforced').length
            : 0;
        const shieldBadge =
          shieldedCount > 0
            ? `<span style="color:#2DD4BF;font-size:10px">🛡${shieldedCount}</span>`
            : '';

        // Radially outward label placement for L4 peer IPs so pure-IP pills never block inner arcs!
        let labelX = ax;
        let labelY = ay + 1.56 * coreScale;
        let labelZ = az;
        if (inSpotlightFocus && activeDstAsset && !isSelected) {
          const [cx, , cz] = activeDstAsset.position;
          const dx = ax - cx;
          const dz = az - cz;
          const d = Math.hypot(dx, dz);
          if (d > 0.5) {
            const push = indirectRemoteAssetIdSet.has(asset.id) ? 2.35 : 1.75;
            labelX = ax + (dx / d) * push;
            labelZ = az + (dz / d) * push;
            labelY = ay + 1.05 * coreScale;
          }
        }

        const roleBorderCss = indirectRoleForNode
          ? indirectRoleForNode === '间接入站源'
            ? 'rgba(245,158,11,0.68)'
            : indirectRoleForNode === '间接出站目的'
            ? 'rgba(167,139,250,0.68)'
            : indirectRoleForNode === '入站跳板'
            ? 'rgba(16,185,129,0.65)'
            : indirectRoleForNode === '出站跳板'
            ? 'rgba(56,189,248,0.65)'
            : 'rgba(129,140,248,0.68)'
          : isDirectOutboundPeer
          ? 'rgba(56,189,248,0.62)'
          : isSelected
          ? `${orbHex}dd`
          : isInboundSrc
          ? 'rgba(148,163,184,0.45)'
          : isAnomalousHost
          ? 'rgba(245,158,11,0.65)'
          : 'rgba(148,163,184,0.26)';

        const isGlowingFocus = isSelected && (inSpotlightFocus || activeView === 'view1');
        bundle.labels.push({
          id: `ip-${asset.id}`,
          worldPos: new THREE.Vector3(labelX, labelY, labelZ),
          html: `<span style="width:6px;height:6px;border-radius:9999px;background:${orbHex};display:inline-block"></span><span style="font-family:ui-monospace,monospace;font-size:11px;font-weight:${isSelected || isInboundSrc ? '600' : '500'};color:${isSelected || isInboundSrc ? '#FFFFFF' : '#E2E8F0'}">${escapeHtml(asset.ip)}</span>${countBadge}${anomBadge}${shieldBadge}`,
          priority: isSelected
            ? 106
            : isInboundSrc
            ? 98
            : isAnomalousHost
            ? 94
            : inSubnetSpotlight
            ? 90 + Math.min(3, critCount)
            : isView1Peer
            ? 82
            : critCount > 0
            ? 68
            : 42,
          target: { type: 'ip', id: asset.id },
          kind: 'ip',
          borderColor: roleBorderCss,
          glowShadow: isGlowingFocus
            ? `0 0 18px ${orbHex}66, 0 0 6px ${orbHex}44, 0 4px 14px rgba(0,0,0,0.5)`
            : undefined,
          subnetHoverKey: inSubnetSpotlight ? `ip:${asset.id}` : undefined,
        });
      }

      // =====================================================================
      // L4 PORT EXPANSION: Orbiting 3D Volumetric Port Entities + Port Shield
      // =====================================================================
      if (activeIpId === asset.id && asset.ports.length > 0) {
        const orbitR = inSpotlightFocus
          ? spotlightPortOrbitR
          : Math.max(3.9, Math.min(5.8, 3.3 + asset.ports.length * 0.35));
        const orbitLine = createDashedCircle(orbitR, 64, 0x64748b, 0.24, 0.24, 0.26);
        orbitLine.position.y = -0.3;
        nodeGroup.add(orbitLine);

        asset.ports.forEach((port, pIdx) => {
          const ang =
            spotlightPortAngleMap.get(port.id) ??
            (pIdx / asset.ports.length) * Math.PI * 2 - Math.PI * 0.35;
          const px = Math.cos(ang) * orbitR;
          const py = 0.08 * Math.sin(pIdx * 1.7);
          const pz = Math.sin(ang) * orbitR;
          const worldPt = new THREE.Vector3(ax + px, ay + py, az + pz);
          portWorldPosMap.set(port.id, worldPt);
          bundle.portMap.set(port.id, { asset, port });

          // Subtle radial tether line from IP center to port
          const tGeo = new THREE.BufferGeometry().setFromPoints([
            new THREE.Vector3(0, 0, 0),
            new THREE.Vector3(px, py, pz),
          ]);
          const tMat = new THREE.LineBasicMaterial({
            color: 0x64748b,
            transparent: true,
            opacity: 0.26,
            depthWrite: false,
          });
          nodeGroup.add(new THREE.Line(tGeo, tMat));

          const portGroup = new THREE.Group();
          portGroup.position.set(px, py, pz);
          nodeGroup.add(portGroup);

          const isPortSelected =
            (selectedEntity?.type === 'port' && selectedEntity.id === port.id) ||
            activePortId === port.id;
          const isPortAnom = anomalyPortIdSet.has(port.id);
          const pHex = getSemanticPortColor(port, asset, isPortAnom);
          const pColor = new THREE.Color(pHex);
          const pScale = isPortSelected ? 1.38 : 1.16;
          const pRadius = 0.56 * pScale; // ~44% of IP entity radius
          const pDimmed = drillLevel === 'port' && activePortId !== port.id;
          const pOpacity = pDimmed ? 0.14 : 1.0;

          // Port Layer 1: Soft radial glow sprites (NO solid sphere)
          const pWarm = pColor.r >= pColor.b;
          const pAura = new THREE.Sprite(
            new THREE.SpriteMaterial({
              map: glowTex,
              color: pColor,
              transparent: true,
              opacity: pOpacity * 0.68,
              depthWrite: false,
              blending: THREE.AdditiveBlending,
            })
          );
          pAura.scale.set(1.85 * pScale, 1.85 * pScale, 1);
          portGroup.add(pAura);

          const pHeart = new THREE.Sprite(
            new THREE.SpriteMaterial({
              map: glowTex,
              color: pColor.clone().lerp(new THREE.Color(pWarm ? 0xfffbeb : 0xeef2ff), 0.74),
              transparent: true,
              opacity: pOpacity * 0.98,
              depthWrite: false,
              blending: THREE.AdditiveBlending,
            })
          );
          pHeart.scale.set(0.62 * pScale, 0.62 * pScale, 1);
          portGroup.add(pHeart);

          // Port Layer 2: Independent dense 3D volumetric particle cloud (keeps port's own risk color!)
          const pVol = createVolumetricNebulaLayer(
            9000 + aIdx * 97 + pIdx * 19,
            pRadius,
            isPortSelected ? 145 : 110,
            pColor,
            0.22 * pScale,
            pOpacity * 1.0,
            'volume'
          );
          portGroup.add(pVol.points);
          bundle.nebulaMaterials.push(pVol.material);
          bundle.rotatingObjects.push({
            obj: pVol.points,
            speedY: 0.04 * (pIdx % 2 === 0 ? 1 : -1),
          });

          // Port Layer 3: Outer halo pearls
          const pHalo = createVolumetricNebulaLayer(
            9800 + aIdx * 101 + pIdx * 23,
            pRadius,
            isPortSelected ? 34 : 24,
            pColor,
            0.25 * pScale,
            pOpacity * 0.95,
            'halo'
          );
          portGroup.add(pHalo.points);
          bundle.nebulaMaterials.push(pHalo.material);

          // Port lightweight bottom locating ring (keeps port's own risk color)
          const pRing = createBasePedestalRing(
            0.44 * pScale,
            isPortSelected ? 0.028 : 0.022,
            pColor,
            pOpacity * (isPortSelected ? 0.96 : 0.84)
          );
          pRing.position.y = -0.38 * pScale;
          portGroup.add(pRing);

          // View 2 Exposure Anomaly pulsing beacon around anomalous port
          if (isPortAnom) {
            const pBeacon = createBasePedestalRing(0.76 * pScale, 0.032, 0xf59e0b, 0.85);
            pBeacon.position.y = -0.37 * pScale;
            portGroup.add(pBeacon);
            bundle.pulseRings.push({ mesh: pBeacon, baseScale: 1, phase: pIdx * 0.9 });
          }

          // Port Shield (STRICTLY ONLY in View 3; View 1 & View 2 NEVER display port shields!)
          const shield = activeView === 'view3' ? shieldMap.get(port.id) : undefined;
          if (shield) {
            const built = buildPortShieldGroup(shield, pRadius, pDimmed);
            portGroup.add(built.group);
            bundle.shieldAnims.set(built.material, {
              material: built.material,
              impactAge: 0,
              impactDuration: 0.45,
              active: false,
            });
            portShieldMetaMap.set(port.id, {
              center: new THREE.Vector3(
                worldPt.x,
                worldPt.y + built.yOffset,
                worldPt.z
              ),
              radius: built.radius,
              material: built.material,
            });
          }

          // Port pick proxy
          const pProxy = new THREE.Mesh(
            new THREE.SphereGeometry(pRadius * 1.48, 10, 10),
            new THREE.MeshBasicMaterial({ visible: false })
          );
          pProxy.userData.pickTarget = {
            type: 'port',
            id: port.id,
            assetId: asset.id,
          } as PickTarget;
          portGroup.add(pProxy);
          bundle.pickables.push(pProxy);

          // Port capsule label
          const pCrit = asset.vulnerabilities.filter(
            (v) => v.severity === 'critical' && v.portId === port.id
          ).length;
          const shieldIcon =
            shield?.mode === 'enforced'
              ? '<span style="color:#2DD4BF">🛡</span>'
              : shield?.mode === 'simulated'
              ? '<span style="color:#67E8F9">◌</span>'
              : shield?.mode === 'removing'
              ? '<span style="color:#FBBF24">✕</span>'
              : '';
          const anomTag = isPortAnom
            ? '<span style="background:rgba(245,158,11,0.28);color:#FDE68A;border-radius:4px;padding:0 4px;font-size:9px">超标</span>'
            : '';
          const critTag =
            pCrit > 0
              ? `<span style="background:rgba(245,158,11,0.22);color:#FCD34D;border-radius:4px;padding:0 4px;font-size:9px;font-weight:700">${pCrit}</span>`
              : '';

          // Hide non-focused port labels when drilled into a specific port so hierarchy stays crisp
          if (!pDimmed) {
            bundle.labels.push({
              id: `port-${port.id}`,
              worldPos: new THREE.Vector3(worldPt.x, worldPt.y + 0.92 * pScale, worldPt.z),
              html: `${shieldIcon}<span style="font-family:ui-monospace,monospace;font-size:10.5px;color:#F1F5F9">${port.port} · ${escapeHtml(port.service)}</span>${critTag}${anomTag}`,
              priority: isPortSelected ? 105 : isPortAnom ? 99 : 94,
              target: { type: 'port', id: port.id, assetId: asset.id },
              kind: 'port',
              borderColor:
                isPortSelected
                  ? 'rgba(45,212,191,0.85)'
                  : isPortAnom
                  ? 'rgba(245,158,11,0.75)'
                  : shield?.mode === 'enforced'
                  ? 'rgba(45,212,191,0.45)'
                  : 'rgba(148,163,184,0.28)',
              glowShadow: isPortSelected
                ? '0 0 16px rgba(45,212,191,0.42), 0 4px 12px rgba(0,0,0,0.5)'
                : undefined,
            });
          }
        });
      }
    });

    // Helper to build elevated quadratic arc between two 3D points
    const buildArc = (start: THREE.Vector3, end: THREE.Vector3, liftScale = 0.22) => {
      const dist = start.distanceTo(end);
      const mid = start.clone().lerp(end, 0.5);
      mid.y += Math.max(0.8, Math.min(11, dist * liftScale));
      return new THREE.QuadraticBezierCurve3(start, mid, end);
    };

    // =====================================================================
    // VIEW-SPECIFIC EDGES (STRICTLY ZERO RED LINES ON MAIN TOPOLOGY!)
    // =====================================================================
    if (activeView === 'view1') {
      // ONLY draw undirected association arcs for the currently focused critical-vuln IP
      // In Subnet Spotlight, restrict strictly to intra-subnet pairs so zero stray lines shoot off-screen
      const pairs = view1Model.focusPairs
        .filter((pr) =>
          inSubnetSpotlight && activeSubnetId
            ? pr.assetA.subnetId === activeSubnetId && pr.assetB.subnetId === activeSubnetId
            : true
        )
        .slice(0, 60);
      pairs.forEach((pair) => {
        const start = new THREE.Vector3(...getAssetPos(pair.assetA));
        const end = new THREE.Vector3(...getAssetPos(pair.assetB));
        const curve = buildArc(start, end, 0.24);
        const pts = curve.getPoints(32);
        const isSel = selectedEntity?.type === 'v1_pair' && selectedEntity.id === pair.pairKey;
        const dimOther = selectedEntity?.type === 'v1_pair' && !isSel;
        if (dimOther) return;
        const geo = new THREE.BufferGeometry().setFromPoints(pts);

        const baseOp = isSel ? 0.96 : inSubnetSpotlight ? 0.28 : 0.72;
        let lineMat: THREE.LineBasicMaterial | THREE.LineDashedMaterial;
        let line: THREE.Line;
        if (pair.oneWayRestricted) {
          lineMat = new THREE.LineDashedMaterial({
            color: isSel ? 0xfde68a : 0xc4b5fd,
            transparent: true,
            opacity: baseOp,
            dashSize: 0.6,
            gapSize: 0.35,
            depthWrite: false,
          });
          line = new THREE.Line(geo, lineMat);
          line.computeLineDistances();
        } else {
          lineMat = new THREE.LineBasicMaterial({
            color: isSel ? 0xfde68a : 0xa5b4fc,
            transparent: true,
            opacity: baseOp,
            depthWrite: false,
          });
          line = new THREE.Line(geo, lineMat);
        }
        line.userData.pickTarget = { type: 'v1_pair', id: pair.pairKey } as PickTarget;
        dynamicGroup.add(line);
        bundle.pickables.push(line);

        if (inSubnetSpotlight) {
          bundle.subnetEdgeRefs.push({
            fromKey: `ip:${pair.assetA.id}`,
            toKey: `ip:${pair.assetB.id}`,
            setDim: (f) => {
              lineMat.opacity = Math.min(0.95, baseOp * f);
            },
          });
        }
      });
    } else if (isIndirectSpotlight && activeDstAsset) {
      // Multi-hop Indirect Access Paths:
      // - 1-hop edges directly touching the focused host keep their ORIGINAL direct SOLID style:
      //     * Direct Outbound (本机 → 跳板): sky-blue SOLID (#38BDF8)
      //     * Direct Inbound  (跳板 → 本机): emerald (#10B981) or slate (#94A3B8) SOLID
      // - 2~3-hop indirect extensions beyond the pivot use DASHED lines:
      //     * Indirect Inbound  (间接入站源 → 跳板): amber DASHED (#F59E0B)
      //     * Indirect Outbound (跳板 → 间接出站目的): violet DASHED (#A78BFA)
      const drawnEdgeKeys = new Set<string>();
      const hopNums = ['①', '②', '③'];
      activeIndirectPaths.forEach((path, pIdx) => {
        const isInDir = path.direction === 'inbound_indirect';
        const isSingleSel = Boolean(props.selectedIndirectPathId === path.id);
        path.edges.forEach((ed, hopIdx) => {
          const dedupe = `${ed.srcIp}->${ed.dstIp}:${ed.dstPort ?? '*'}`;
          if (drawnEdgeKeys.has(dedupe)) return;
          drawnEdgeKeys.add(dedupe);
          const srcA = assetByIp.get(ed.srcIp);
          const dstA = assetByIp.get(ed.dstIp);
          if (!srcA || !dstA) return;

          const isDirectOutboundHop = ed.srcIp === activeDstAsset.ip;
          const isDirectInboundHop = ed.dstIp === activeDstAsset.ip;
          const isDirectHop = isDirectOutboundHop || isDirectInboundHop;
          const isDirectInboundPending =
            isDirectInboundHop && activeView === 'view2' && ed.decision === 'pending';

          const start = new THREE.Vector3(...getAssetPos(srcA));
          const end =
            isDirectInboundHop && ed.dstPortId && portWorldPosMap.has(ed.dstPortId)
              ? portWorldPosMap.get(ed.dstPortId)!.clone()
              : new THREE.Vector3(...getAssetPos(dstA));
          const curve = buildArc(start, end, isDirectHop ? 0.16 : 0.2);
          const geo = new THREE.BufferGeometry().setFromPoints(curve.getPoints(32));

          const edgeColorHex = isDirectOutboundHop
            ? 0x38bdf8
            : isDirectInboundHop
            ? isDirectInboundPending
              ? 0x94a3b8
              : 0x10b981
            : isInDir
            ? 0xf59e0b
            : 0xa78bfa;
          const dotColorCss = isDirectOutboundHop
            ? '#38BDF8'
            : isDirectInboundHop
            ? isDirectInboundPending
              ? '#94A3B8'
              : '#34D399'
            : isInDir
            ? '#FBBF24'
            : '#C4B5FD';

          let line: THREE.Line;
          let lineMat: THREE.LineBasicMaterial | THREE.LineDashedMaterial;
          const baseOp = isDirectHop
            ? isSingleSel
              ? 0.94
              : 0.78
            : isSingleSel
            ? 0.94
            : 0.72;
          if (isDirectHop) {
            lineMat = new THREE.LineBasicMaterial({
              color: edgeColorHex,
              transparent: true,
              opacity: baseOp,
              depthWrite: false,
            });
            line = new THREE.Line(geo, lineMat);
          } else {
            lineMat = new THREE.LineDashedMaterial({
              color: edgeColorHex,
              transparent: true,
              opacity: baseOp,
              dashSize: 0.65,
              gapSize: 0.28,
              depthWrite: false,
            });
            line = new THREE.Line(geo, lineMat);
            line.computeLineDistances();
          }
          const indEdgeId = `${path.id}::${hopIdx}::${dedupe}`;
          line.userData.pickTarget = {
            type: 'indirect_edge',
            id: indEdgeId,
            pathId: path.id,
          } as PickTarget;
          dynamicGroup.add(line);
          bundle.pickables.push(line);

          // Crisp 3D directional arrowhead fused directly onto the arc (zero text clutter!)
          const arrowMesh = createCurveArrowhead(
            curve,
            0.58,
            edgeColorHex,
            isSingleSel ? 0.96 : 0.88,
            isSingleSel ? 1.15 : 0.95
          );
          dynamicGroup.add(arrowMesh);

          const hopLabel = hopNums[hopIdx] ?? `${hopIdx + 1}`;
          const portTag = ed.dstPort ? `:${ed.dstPort}` : '';
          const kindPill = isDirectOutboundHop
            ? '<span style="background:rgba(56,189,248,0.22);color:#7DD3FC;border-radius:9999px;padding:0 5px;font-size:9px;font-weight:600">直连出站</span>'
            : isDirectInboundHop
            ? isDirectInboundPending
              ? '<span style="background:rgba(148,163,184,0.22);color:#CBD5E1;border-radius:9999px;padding:0 5px;font-size:9px;font-weight:600">直连入站</span>'
              : '<span style="background:rgba(16,185,129,0.22);color:#6EE7B7;border-radius:9999px;padding:0 5px;font-size:9px;font-weight:600">直连入站</span>'
            : isInDir
            ? '<span style="background:rgba(245,158,11,0.24);color:#FDE68A;border-radius:9999px;padding:0 5px;font-size:9px;font-weight:600">间接入站</span>'
            : '<span style="background:rgba(167,139,250,0.24);color:#DDD6FE;border-radius:9999px;padding:0 5px;font-size:9px;font-weight:600">间接出站</span>';
          const srcDisplay = isDirectOutboundHop ? '本机' : escapeHtml(ed.srcIp);
          const dstDisplay = isDirectInboundHop
            ? `本机${portTag}`
            : `${escapeHtml(ed.dstIp)}${portTag}`;
          const edgeBorderCss = isDirectOutboundHop
            ? 'rgba(56,189,248,0.65)'
            : isDirectInboundHop
            ? isDirectInboundPending
              ? 'rgba(148,163,184,0.55)'
              : 'rgba(16,185,129,0.62)'
            : isInDir
            ? 'rgba(245,158,11,0.68)'
            : 'rgba(167,139,250,0.68)';
          const edgeHtml = `<span style="width:5px;height:5px;border-radius:9999px;background:${dotColorCss};display:inline-block"></span><span style="color:${dotColorCss};font-weight:700;font-size:10px">${hopLabel}</span><span style="font-family:ui-monospace,monospace;font-size:10px;color:#F1F5F9">${srcDisplay} → ${dstDisplay}</span>${kindPill}`;

          const hoverKey = `indirect_edge:${indEdgeId}`;
          bundle.edgeHoverMeta.set(hoverKey, {
            html: `${edgeHtml}<span style="color:#64748B;font-size:9.5px;margin-left:2px">点击高亮该链路</span>`,
            borderColor: edgeBorderCss,
          });
          bundle.edgeOpacityRefs.set(hoverKey, { mat: lineMat, baseOp });

          // Flowing hop comet dots showing exact traversal direction
          const trainLen = isSingleSel ? 3 : 2;
          for (let k = 0; k < trainLen; k++) {
            const fade = k === 0 ? 1 : k === 1 ? 0.6 : 0.34;
            const dMat = new THREE.SpriteMaterial({
              map: glowTex,
              color: edgeColorHex,
              transparent: true,
              opacity: 0.92 * fade,
              depthWrite: false,
              blending: THREE.AdditiveBlending,
            });
            const dot = new THREE.Sprite(dMat);
            const sc = (isSingleSel ? 0.44 : 0.34) * (k === 0 ? 1 : 0.72);
            dot.scale.set(sc, sc, 1);
            dynamicGroup.add(dot);
            bundle.flows.push({
              curve,
              sprite: dot,
              progress: ((pIdx * 0.19 + hopIdx * 0.28) - k * 0.055 + 1) % 1,
              speed: 0.24,
            });
          }

          // Keep canvas clean: only pin on-line labels when a SINGLE indirect path is explicitly selected
          if (isSingleSel) {
            const midPt = curve.getPoint(0.5);
            bundle.labels.push({
              id: `ind-edge-${path.id}-${hopIdx}`,
              worldPos: midPt,
              html: edgeHtml,
              priority: 105,
              target: { type: 'indirect_edge', id: indEdgeId, pathId: path.id },
              kind: 'edge',
              borderColor: edgeBorderCss,
              glowShadow: `0 0 12px ${dotColorCss}30, 0 4px 10px rgba(0,0,0,0.5)`,
            });
          }
        });
      });
    } else if (activeView === 'view2') {
      // Real deduplicated traffic: pending = gray, allowed = green, outbound = sky-blue, denied/ALL-blocked = HIDDEN
      // 选中单条连线时，其余连线全部隐藏不干扰视线
      const cap = inSubnetSpotlight ? 220 : isLargeScale ? 120 : 160;
      const toDraw = view2VisibleRelations.filter((r) => {
        if (selectedEntity?.type === 'v2_relation') {
          return r.id === selectedEntity.id;
        }
        if (drillLevel === 'port' && activePortId) return r.dstPortId === activePortId;
        if (drillLevel === 'ip' && activeIpId) {
          const act = assetById.get(activeIpId);
          if (!act) return true;
          if (ipTrafficFilter === 'outbound') return r.srcIp === act.ip;
          if (ipTrafficFilter === 'both') return r.dstIp === act.ip || r.srcIp === act.ip;
          return r.dstIp === act.ip;
        }
        if (inSubnetSpotlight && activeSubnetId) {
          const sa = assetByIp.get(r.srcIp);
          const da = assetByIp.get(r.dstIp);
          return Boolean(sa && da && sa.subnetId === activeSubnetId && da.subnetId === activeSubnetId);
        }
        if (exposureQuery && exposureQuery.anomalyPorts.length > 0) {
          return anomalyPortIdSet.has(r.dstPortId);
        }
        return true;
      });

      toDraw.slice(0, cap).forEach((rel, idx) => {
        const srcA = assetByIp.get(rel.srcIp);
        const dstA = assetByIp.get(rel.dstIp);
        if (!srcA || !dstA) return;
        const isOutboundFromFocus = Boolean(
          drillLevel === 'ip' &&
            activeDstAsset &&
            rel.srcIp === activeDstAsset.ip &&
            rel.dstIp !== activeDstAsset.ip
        );
        const start = new THREE.Vector3(...getAssetPos(srcA));
        const portPos = !isOutboundFromFocus ? portWorldPosMap.get(rel.dstPortId) : undefined;
        const end = portPos ? portPos.clone() : new THREE.Vector3(...getAssetPos(dstA));

        const decision = relationDecisions[rel.id] ?? rel.initialDecision;
        if (decision === 'denied') return; // Hard guard: never render denied lines

        const isAllowed = decision === 'allowed';
        const isAnom = anomalyPortIdSet.has(rel.dstPortId);
        const isSel = selectedEntity?.type === 'v2_relation' && selectedEntity.id === rel.id;

        const curve = buildArc(
          start,
          end,
          inSpotlightFocus ? (isOutboundFromFocus ? 0.22 : 0.17) : 0.22
        );
        const geo = new THREE.BufferGeometry().setFromPoints(curve.getPoints(30));
        const colorHex = isSel
          ? 0xfef08a
          : isOutboundFromFocus
          ? 0x38bdf8
          : isAllowed
          ? 0x10b981
          : isAnom
          ? 0xf59e0b
          : activeDstAsset
          ? 0x94a3b8
          : 0x64748b; // gray for pending
        const baseOp = isSel
          ? 0.96
          : isOutboundFromFocus
          ? 0.76
          : inSubnetSpotlight
          ? isAnom
            ? 0.42
            : isAllowed
            ? 0.28
            : 0.24
          : isAllowed
          ? 0.68
          : isAnom
          ? 0.65
          : activeDstAsset
          ? 0.56
          : 0.28;
        const mat = new THREE.LineBasicMaterial({
          color: colorHex,
          transparent: true,
          opacity: baseOp,
          depthWrite: false,
        });
        const line = new THREE.Line(geo, mat);
        line.userData.pickTarget = { type: 'v2_relation', id: rel.id } as PickTarget;
        dynamicGroup.add(line);
        bundle.pickables.push(line);
        if (inSpotlightFocus || isSel) {
          dynamicGroup.add(
            createCurveArrowhead(curve, 0.58, colorHex, isSel ? 0.96 : 0.85, isSel ? 1.1 : 0.9)
          );
        }

        // Register clean hover tooltip + line opacity highlight; only pin permanent label when a single edge is explicitly selected
        const dotColor = isOutboundFromFocus
          ? '#38BDF8'
          : isAllowed
          ? '#34D399'
          : isAnom
          ? '#FBBF24'
          : '#94A3B8';
        const statusPill = isOutboundFromFocus
          ? '<span style="background:rgba(56,189,248,0.22);color:#7DD3FC;border-radius:9999px;padding:0 6px;font-size:9.5px;font-weight:600">直连出站</span>'
          : isAllowed
          ? '<span style="background:rgba(16,185,129,0.22);color:#6EE7B7;border-radius:9999px;padding:0 6px;font-size:9.5px;font-weight:600">已允许</span>'
          : '<span style="background:rgba(129,140,248,0.28);color:#DDD6FE;border-radius:9999px;padding:0 6px;font-size:9.5px;font-weight:600">待确认</span>';
        const edgeBorderColor = isSel
          ? 'rgba(254,240,138,0.8)'
          : isOutboundFromFocus
          ? 'rgba(56,189,248,0.62)'
          : isAllowed
          ? 'rgba(16,185,129,0.55)'
          : 'rgba(148,163,184,0.42)';
        const fullRouteText = `${escapeHtml(rel.srcIp)} <span style="color:#64748B">→</span> ${escapeHtml(rel.dstIp)}:${rel.dstPort}`;
        const v2HoverKey = `v2_relation:${rel.id}`;
        bundle.edgeHoverMeta.set(v2HoverKey, {
          html: `<span style="width:5px;height:5px;border-radius:9999px;background:${dotColor};display:inline-block"></span><span style="font-family:ui-monospace,monospace;font-size:10.5px;color:#F8FAFC">${fullRouteText}</span>${statusPill}<span style="color:#94A3B8;font-size:9.5px">${rel.accessCount}次 · 点击查看</span>`,
          borderColor: edgeBorderColor,
        });
        if (inSpotlightFocus) {
          bundle.edgeOpacityRefs.set(v2HoverKey, { mat, baseOp });
        }

        if (isSel) {
          const midPt = curve.getPoint(0.46);
          bundle.labels.push({
            id: `v2edge-${rel.id}`,
            worldPos: midPt,
            html: `<span style="width:5px;height:5px;border-radius:9999px;background:${dotColor};display:inline-block"></span><span style="font-family:ui-monospace,monospace;font-size:10px;color:#E2E8F0">${fullRouteText}</span>${statusPill}`,
            priority: 104,
            target: { type: 'v2_relation', id: rel.id },
            kind: 'edge',
            borderColor: edgeBorderColor,
            glowShadow: '0 0 12px rgba(254,240,138,0.22), 0 4px 12px rgba(0,0,0,0.48)',
          });
        } else if (inSubnetSpotlight && idx < 140) {
          const dotColor = isAllowed ? '#34D399' : isAnom ? '#FBBF24' : '#94A3B8';
          const statusText = isAllowed ? '已允许' : isAnom ? '超标' : '待确认';
          bundle.labels.push({
            id: `v2subedge-${rel.id}`,
            worldPos: curve.getPoint(0.5),
            html: `<span style="width:5px;height:5px;border-radius:9999px;background:${dotColor};display:inline-block"></span><span style="font-family:ui-monospace,monospace;font-size:10px;color:#F1F5F9">${escapeHtml(rel.srcIp)} <span style="color:#94A3B8">→</span> ${escapeHtml(rel.dstIp)}:${rel.dstPort}</span><span style="color:${dotColor};font-size:9.5px;font-weight:600">${statusText}</span>`,
            priority: 108,
            target: { type: 'v2_relation', id: rel.id },
            kind: 'edge',
            borderColor: `${dotColor}88`,
            glowShadow: `0 0 12px ${dotColor}35, 0 4px 10px rgba(0,0,0,0.5)`,
            trunkEndpoints: [`ip:${srcA.id}`, `ip:${dstA.id}`],
            hoverOnly: true,
          });
        }

        // Directional flow dots from Source IP → Destination Port (silky 3-dot pulse train in Spotlight Focus)
        const dotMats: Array<{ mat: THREE.SpriteMaterial; baseOp: number }> = [];
        if ((isSel || isAllowed || activeDstAsset) && idx < 32) {
          const trainLen = inSpotlightFocus && idx < 16 ? 3 : 1;
          const baseProg = (idx * 0.17) % 1;
          const baseSpeed = 0.2 + (idx % 3) * 0.035;
          const shieldMeta = portShieldMetaMap.get(rel.dstPortId);
          const hit = shieldMeta
            ? findCurveSphereHit(curve, shieldMeta.center, shieldMeta.radius)
            : null;
          for (let k = 0; k < trainLen; k++) {
            const fade = k === 0 ? 1 : k === 1 ? 0.62 : 0.32;
            const sc = (isSel ? 0.42 : 0.3) * (k === 0 ? 1 : k === 1 ? 0.76 : 0.56);
            const dotBaseOp = (inSubnetSpotlight && !isSel ? 0.5 : isSel || isAllowed ? 0.92 : 0.65) * fade;
            const spMat = new THREE.SpriteMaterial({
              map: particleTex,
              color: isSel ? 0xfef08a : isAllowed ? 0x6ee7b7 : isAnom ? 0xfcd34d : 0xcbd5e1,
              transparent: true,
              opacity: dotBaseOp,
              depthWrite: false,
              blending: THREE.AdditiveBlending,
            });
            dotMats.push({ mat: spMat, baseOp: dotBaseOp });
            const sp = new THREE.Sprite(spMat);
            sp.scale.set(sc, sc, 1);
            dynamicGroup.add(sp);
            bundle.flows.push({
              curve,
              sprite: sp,
              progress: (baseProg - k * 0.015 + 1) % 1,
              speed: baseSpeed,
              targetShieldMat: k === 0 && isAllowed ? shieldMeta?.material : undefined,
              hitT: k === 0 ? hit?.t : undefined,
              hitLocalDir: k === 0 ? hit?.localDir : undefined,
              crossed: false,
            });
          }
        }

        if (inSubnetSpotlight) {
          bundle.subnetEdgeRefs.push({
            fromKey: `ip:${srcA.id}`,
            toKey: `ip:${dstA.id}`,
            setDim: (f) => {
              mat.opacity = Math.min(0.95, baseOp * f);
              for (let i = 0; i < dotMats.length; i++) {
                dotMats[i].mat.opacity = Math.min(1.0, dotMats[i].baseOp * f);
              }
            },
          });
        }
      });
    } else if (activeView === 'view3') {
      // Actual policy-allowed reachability ONLY: whitelist = green, default_allow = soft cyan dashed
      // single_blacklist / all_blacklist / default_deny are NEVER drawn!
      // 点击谁谁就是目的；选中单条连线时其余连线隐藏
      const cap = inSubnetSpotlight ? 220 : isLargeScale ? 120 : 160;
      const toDraw = view3Edges.filter((e) => {
        if (selectedEntity?.type === 'v3_edge') {
          return e.id === selectedEntity.id;
        }
        if (drillLevel === 'port' && activePortId && e.dstPortId) {
          return e.dstPortId === activePortId;
        }
        if (drillLevel === 'ip' && activeIpId) {
          const act = assetById.get(activeIpId);
          if (!act) return true;
          if (ipTrafficFilter === 'outbound') return e.srcIp === act.ip;
          if (ipTrafficFilter === 'both') return e.dstIp === act.ip || e.srcIp === act.ip;
          return e.dstIp === act.ip;
        }
        if (inSubnetSpotlight && activeSubnetId) {
          const sa = assetByIp.get(e.srcIp);
          const da = assetByIp.get(e.dstIp);
          return Boolean(sa && da && sa.subnetId === activeSubnetId && da.subnetId === activeSubnetId);
        }
        return true;
      });

      toDraw.slice(0, cap).forEach((edge, idx) => {
        const srcA = assetByIp.get(edge.srcIp);
        const dstA = assetByIp.get(edge.dstIp);
        if (!srcA || !dstA) return;
        const isOutboundFromFocus = Boolean(
          drillLevel === 'ip' &&
            activeDstAsset &&
            edge.srcIp === activeDstAsset.ip &&
            edge.dstIp !== activeDstAsset.ip
        );
        const start = new THREE.Vector3(...getAssetPos(srcA));
        const portPos =
          !isOutboundFromFocus && edge.dstPortId
            ? portWorldPosMap.get(edge.dstPortId)
            : undefined;
        const end = portPos ? portPos.clone() : new THREE.Vector3(...getAssetPos(dstA));

        const isSel = selectedEntity?.type === 'v3_edge' && selectedEntity.id === edge.id;
        const isAdded = isSimulatingDrafts && edge.deltaTag === 'added';
        const isRemoved = isSimulatingDrafts && edge.deltaTag === 'removed';
        const isDefault = edge.reason === 'default_allow';

        const curve = buildArc(
          start,
          end,
          inSpotlightFocus
            ? isOutboundFromFocus
              ? 0.22
              : isDefault
              ? 0.14
              : 0.18
            : isDefault
            ? 0.18
            : 0.24
        );
        const geo = new THREE.BufferGeometry().setFromPoints(curve.getPoints(30));

        const baseOp = isSel
          ? 0.96
          : isOutboundFromFocus
          ? 0.76
          : inSubnetSpotlight
          ? isRemoved
            ? 0.2
            : isDefault
            ? 0.24
            : 0.28
          : isRemoved
          ? 0.34
          : isAdded
          ? 0.9
          : isDefault
          ? 0.38
          : !edge.hasRealTraffic
          ? 0.65
          : 0.68;
        let lineMat: THREE.LineBasicMaterial | THREE.LineDashedMaterial;
        let line: THREE.Line;
        if (
          isRemoved ||
          isDefault ||
          (!edge.hasRealTraffic && !isAdded && !isOutboundFromFocus)
        ) {
          lineMat = new THREE.LineDashedMaterial({
            color: isSel
              ? 0xfef08a
              : isRemoved
              ? 0x64748b
              : isAdded
              ? 0x5eead4
              : isOutboundFromFocus
              ? 0x38bdf8
              : isDefault
              ? 0x38bdf8
              : 0x34d399,
            transparent: true,
            opacity: baseOp,
            dashSize: isRemoved ? 0.35 : 0.55,
            gapSize: isRemoved ? 0.35 : 0.3,
            depthWrite: false,
          });
          line = new THREE.Line(geo, lineMat);
          line.computeLineDistances();
        } else {
          lineMat = new THREE.LineBasicMaterial({
            color: isSel
              ? 0xfef08a
              : isAdded
              ? 0x5eead4
              : isOutboundFromFocus
              ? 0x38bdf8
              : 0x10b981,
            transparent: true,
            opacity: baseOp,
            depthWrite: false,
          });
          line = new THREE.Line(geo, lineMat);
        }
        line.userData.pickTarget = { type: 'v3_edge', id: edge.id } as PickTarget;
        dynamicGroup.add(line);
        bundle.pickables.push(line);
        if ((inSpotlightFocus || isSel) && !isRemoved) {
          const arrowCol = isSel
            ? 0xfef08a
            : isAdded
            ? 0x5eead4
            : isOutboundFromFocus || isDefault
            ? 0x38bdf8
            : 0x34d399;
          dynamicGroup.add(
            createCurveArrowhead(curve, 0.58, arrowCol, isSel ? 0.96 : 0.85, isSel ? 1.1 : 0.9)
          );
        }

        // Register clean hover tooltip + line opacity highlight; only pin permanent label when a single edge is explicitly selected
        const portSuffix = edge.dstPort ? `:${edge.dstPort}` : 'ALL';
        const v3DotColor = isOutboundFromFocus
          ? '#38BDF8'
          : isDefault
          ? '#38BDF8'
          : isAdded
          ? '#5EEAD4'
          : '#34D399';
        const v3Pill = isOutboundFromFocus
          ? '<span style="background:rgba(56,189,248,0.22);color:#7DD3FC;border-radius:9999px;padding:0 6px;font-size:9.5px;font-weight:600">直连出站</span>'
          : isDefault
          ? '<span style="background:rgba(56,189,248,0.2);color:#7DD3FC;border-radius:9999px;padding:0 6px;font-size:9.5px;font-weight:600">默认允许</span>'
          : '<span style="background:rgba(16,185,129,0.22);color:#6EE7B7;border-radius:9999px;padding:0 6px;font-size:9.5px;font-weight:600">白名单</span>';
        const v3BorderColor = isSel
          ? 'rgba(254,240,138,0.8)'
          : isOutboundFromFocus || isDefault
          ? 'rgba(56,189,248,0.58)'
          : 'rgba(16,185,129,0.55)';
        const v3RouteText = `${escapeHtml(edge.srcIp)} <span style="color:#64748B">→</span> ${escapeHtml(edge.dstIp)}${portSuffix}`;
        const v3HoverKey = `v3_edge:${edge.id}`;
        if (!isRemoved) {
          bundle.edgeHoverMeta.set(v3HoverKey, {
            html: `<span style="width:5px;height:5px;border-radius:9999px;background:${v3DotColor};display:inline-block"></span><span style="font-family:ui-monospace,monospace;font-size:10.5px;color:#F8FAFC">${v3RouteText}</span>${v3Pill}<span style="color:#94A3B8;font-size:9.5px">点击查看</span>`,
            borderColor: v3BorderColor,
          });
          if (inSpotlightFocus) {
            bundle.edgeOpacityRefs.set(v3HoverKey, { mat: lineMat, baseOp });
          }
        }

        if (isSel && !isRemoved) {
          const midPt = curve.getPoint(0.46);
          bundle.labels.push({
            id: `v3edge-${edge.id}`,
            worldPos: midPt,
            html: `<span style="width:5px;height:5px;border-radius:9999px;background:${v3DotColor};display:inline-block"></span><span style="font-family:ui-monospace,monospace;font-size:10px;color:#E2E8F0">${v3RouteText}</span>${v3Pill}`,
            priority: 104,
            target: { type: 'v3_edge', id: edge.id },
            kind: 'edge',
            borderColor: v3BorderColor,
            glowShadow: '0 0 12px rgba(254,240,138,0.22), 0 4px 12px rgba(0,0,0,0.48)',
          });
        } else if (inSubnetSpotlight && !isRemoved && idx < 140) {
          const portSuffix = edge.dstPort ? `:${edge.dstPort}` : ' ALL';
          const dotColor = isDefault ? '#38BDF8' : isAdded ? '#5EEAD4' : '#34D399';
          const statusText = isDefault ? '默认允许' : '白名单';
          bundle.labels.push({
            id: `v3subedge-${edge.id}`,
            worldPos: curve.getPoint(0.5),
            html: `<span style="width:5px;height:5px;border-radius:9999px;background:${dotColor};display:inline-block"></span><span style="font-family:ui-monospace,monospace;font-size:10px;color:#F1F5F9">${escapeHtml(edge.srcIp)} <span style="color:#94A3B8">→</span> ${escapeHtml(edge.dstIp)}${portSuffix}</span><span style="color:${dotColor};font-size:9.5px;font-weight:600">${statusText}</span>`,
            priority: 108,
            target: { type: 'v3_edge', id: edge.id },
            kind: 'edge',
            borderColor: `${dotColor}88`,
            glowShadow: `0 0 12px ${dotColor}35, 0 4px 10px rgba(0,0,0,0.5)`,
            trunkEndpoints: [`ip:${srcA.id}`, `ip:${dstA.id}`],
            hoverOnly: true,
          });
        }

        const dotMats: Array<{ mat: THREE.SpriteMaterial; baseOp: number }> = [];
        if (!isRemoved && edge.reason === 'whitelist' && idx < 24) {
          const trainLen = inSpotlightFocus && idx < 16 ? 3 : 1;
          const baseProg = (idx * 0.21) % 1;
          const baseSpeed = 0.2 + (idx % 3) * 0.035;
          const shieldMeta = edge.dstPortId ? portShieldMetaMap.get(edge.dstPortId) : undefined;
          const hit = shieldMeta
            ? findCurveSphereHit(curve, shieldMeta.center, shieldMeta.radius)
            : null;
          for (let k = 0; k < trainLen; k++) {
            const fade = k === 0 ? 1 : k === 1 ? 0.62 : 0.32;
            const sc = 0.3 * (k === 0 ? 1 : k === 1 ? 0.76 : 0.56);
            const dotBaseOp = (inSubnetSpotlight && !isSel ? 0.5 : edge.hasRealTraffic ? 0.88 : 0.52) * fade;
            const spMat = new THREE.SpriteMaterial({
              map: particleTex,
              color: isAdded ? 0x99f6e4 : 0x6ee7b7,
              transparent: true,
              opacity: dotBaseOp,
              depthWrite: false,
              blending: THREE.AdditiveBlending,
            });
            dotMats.push({ mat: spMat, baseOp: dotBaseOp });
            const sp = new THREE.Sprite(spMat);
            sp.scale.set(sc, sc, 1);
            dynamicGroup.add(sp);
            bundle.flows.push({
              curve,
              sprite: sp,
              progress: (baseProg - k * 0.015 + 1) % 1,
              speed: baseSpeed,
              targetShieldMat: k === 0 ? shieldMeta?.material : undefined,
              hitT: k === 0 ? hit?.t : undefined,
              hitLocalDir: k === 0 ? hit?.localDir : undefined,
              crossed: false,
            });
          }
        }

        if (inSubnetSpotlight) {
          bundle.subnetEdgeRefs.push({
            fromKey: `ip:${srcA.id}`,
            toKey: `ip:${dstA.id}`,
            setDim: (f) => {
              lineMat.opacity = Math.min(0.95, baseOp * f);
              for (let i = 0; i < dotMats.length; i++) {
                dotMats[i].mat.opacity = Math.min(1.0, dotMats[i].baseOp * f);
              }
            },
          });
        }
      });
    }

    // =====================================================================
    // L3 SUBNET EXTERNAL CROSS-SUBNET ANCHOR SPHERES & BUNDLED ARCS (Plan A)
    // Restores real cross-subnet/cross-zone access lines touching this subnet
    // with ZERO unrelated external nodes or cross-network clutter!
    // Default: calm translucent arcs; Hover any IP/anchor: instant spotlight!
    // =====================================================================
    if (inSubnetSpotlight && activeSubnetId) {
      const subObj = subnets.find((s) => s.id === activeSubnetId);
      if (subObj) {
        interface CrossItem {
          localAsset: NetworkAsset;
          extAsset: NetworkAsset;
          outbound: boolean; // local -> ext
          pending: boolean;
          allowed: boolean;
          anomaly: boolean;
          whitelist: boolean;
          defaultAllow: boolean;
          oneWay: boolean;
        }
        const crossItems: CrossItem[] = [];

        if (activeView === 'view1') {
          const localCrits = view1Model.critAssets.filter((a) => a.subnetId === activeSubnetId);
          const extCrits = view1Model.critAssets.filter((a) => a.subnetId !== activeSubnetId);
          // Connect each critical IP in this subnet to representative external subnets that have critical IPs
          const repByExtSub = new Map<string, NetworkAsset>();
          for (const ec of extCrits) {
            if (!repByExtSub.has(ec.subnetId)) repByExtSub.set(ec.subnetId, ec);
          }
          for (const lc of localCrits.slice(0, 12)) {
            repByExtSub.forEach((ec) => {
              crossItems.push({
                localAsset: lc,
                extAsset: ec,
                outbound: true,
                pending: false,
                allowed: false,
                anomaly: false,
                whitelist: false,
                defaultAllow: false,
                oneWay: false,
              });
            });
          }
        } else if (activeView === 'view2') {
          const hasAnomFilter = Boolean(exposureQuery && exposureQuery.anomalyPorts.length > 0);
          for (const rel of view2VisibleRelations) {
            const dec = relationDecisions[rel.id] ?? rel.initialDecision;
            if (dec === 'denied') continue;
            const isAnom = anomalyPortIdSet.has(rel.dstPortId);
            if (hasAnomFilter && !isAnom) continue;
            const sa = assetByIp.get(rel.srcIp);
            const da = assetByIp.get(rel.dstIp);
            if (!sa || !da) continue;
            const sIn = sa.subnetId === activeSubnetId;
            const dIn = da.subnetId === activeSubnetId;
            if (sIn === dIn) continue; // skip intra-subnet (already drawn) & unrelated external-external
            crossItems.push({
              localAsset: sIn ? sa : da,
              extAsset: sIn ? da : sa,
              outbound: sIn,
              pending: dec === 'pending',
              allowed: dec === 'allowed',
              anomaly: isAnom,
              whitelist: false,
              defaultAllow: false,
              oneWay: false,
            });
          }
        } else {
          for (const edge of view3Edges) {
            if (edge.deltaTag === 'removed') continue;
            const sa = assetByIp.get(edge.srcIp);
            const da = assetByIp.get(edge.dstIp);
            if (!sa || !da) continue;
            const sIn = sa.subnetId === activeSubnetId;
            const dIn = da.subnetId === activeSubnetId;
            if (sIn === dIn) continue;
            crossItems.push({
              localAsset: sIn ? sa : da,
              extAsset: sIn ? da : sa,
              outbound: sIn,
              pending: false,
              allowed: false,
              anomaly: false,
              whitelist: edge.reason === 'whitelist',
              defaultAllow: edge.reason === 'default_allow',
              oneWay: false,
            });
          }
        }

        if (crossItems.length > 0) {
          const uniqueExtSubIds = new Set(crossItems.map((c) => c.extAsset.subnetId));
          const groupByZone = uniqueExtSubIds.size > 6;
          const subnetById = new Map(subnets.map((s) => [s.id, s]));
          const zoneById = new Map(zones.map((z) => [z.id, z]));

          interface AnchorBucket {
            id: string;
            entityType: 'zone' | 'subnet';
            entityId: string;
            title: string;
            totalEdges: number;
            pending: number;
            anomaly: number;
            inboundToLocal: number;
            outboundFromLocal: number;
            ipCount: number;
          }
          const anchorsMap = new Map<string, AnchorBucket>();

          interface ArcAcc {
            localAsset: NetworkAsset;
            anchorId: string;
            outCount: number;
            inCount: number;
            pending: number;
            allowed: number;
            anomaly: number;
            whitelist: number;
            defaultAllow: number;
          }
          const arcAccMap = new Map<string, ArcAcc>();

          for (const item of crossItems) {
            const anchorId = groupByZone
              ? `z:${item.extAsset.zoneId}`
              : `s:${item.extAsset.subnetId}`;
            let ab = anchorsMap.get(anchorId);
            if (!ab) {
              if (groupByZone) {
                const z = zoneById.get(item.extAsset.zoneId);
                ab = {
                  id: anchorId,
                  entityType: 'zone',
                  entityId: item.extAsset.zoneId,
                  title: z ? z.name : item.extAsset.zoneId,
                  totalEdges: 0,
                  pending: 0,
                  anomaly: 0,
                  inboundToLocal: 0,
                  outboundFromLocal: 0,
                  ipCount: assets.filter((a) => a.zoneId === item.extAsset.zoneId).length,
                };
              } else {
                const s = subnetById.get(item.extAsset.subnetId);
                const z = s ? zoneById.get(s.zoneId) : undefined;
                ab = {
                  id: anchorId,
                  entityType: 'subnet',
                  entityId: item.extAsset.subnetId,
                  title: s ? `${s.cidr}${z && z.id !== subObj.zoneId ? ` · ${z.name}` : ''}` : item.extAsset.subnetId,
                  totalEdges: 0,
                  pending: 0,
                  anomaly: 0,
                  inboundToLocal: 0,
                  outboundFromLocal: 0,
                  ipCount: assets.filter((a) => a.subnetId === item.extAsset.subnetId).length,
                };
              }
              anchorsMap.set(anchorId, ab);
            }
            ab.totalEdges++;
            if (item.pending) ab.pending++;
            if (item.anomaly) ab.anomaly++;
            if (item.outbound) ab.outboundFromLocal++;
            else ab.inboundToLocal++;

            const arcKey = `${item.localAsset.id}|${anchorId}`;
            let acc = arcAccMap.get(arcKey);
            if (!acc) {
              acc = {
                localAsset: item.localAsset,
                anchorId,
                outCount: 0,
                inCount: 0,
                pending: 0,
                allowed: 0,
                anomaly: 0,
                whitelist: 0,
                defaultAllow: 0,
              };
              arcAccMap.set(arcKey, acc);
            }
            if (item.outbound) acc.outCount++;
            else acc.inCount++;
            if (item.pending) acc.pending++;
            if (item.allowed) acc.allowed++;
            if (item.anomaly) acc.anomaly++;
            if (item.whitelist) acc.whitelist++;
            if (item.defaultAllow) acc.defaultAllow++;
          }

          const anchorList = Array.from(anchorsMap.values()).sort(
            (a, b) => b.totalEdges - a.totalEdges
          );
          const [cx, cy, cz] = subObj.center;
          const baseSubR = isDenseSubnet ? denseOuterR : (subnetRadiusMap.get(subObj.id) ?? 5.5);
          const extRingR = baseSubR + (isDenseSubnet ? 7.6 : 8.2);
          const anchorPosMap = new Map<string, THREE.Vector3>();

          anchorList.forEach((ab, aIdx) => {
            const ang = (aIdx / Math.max(1, anchorList.length)) * Math.PI * 2 - Math.PI * 0.18;
            const pos = new THREE.Vector3(
              cx + Math.cos(ang) * extRingR,
              cy + 1.6 + (aIdx % 2 === 0 ? 0.5 : -0.4),
              cz + Math.sin(ang) * extRingR * 0.88
            );
            anchorPosMap.set(ab.id, pos);

            const colHex =
              activeView === 'view2' && ab.anomaly > 0
                ? '#F59E0B'
                : activeView === 'view2' && ab.pending > 0
                ? '#FB923C'
                : activeView === 'view2'
                ? '#34D399'
                : activeView === 'view3'
                ? '#38BDF8'
                : '#818CF8';

            const built = buildParticleGeodesicSphere({
              seed: 8100 + aIdx * 97,
              radius: isDenseSubnet ? 2.0 : 1.55,
              colorHex: colHex,
              opacity: 0.76,
              detail: 1,
              isExternalAnchor: true,
              hasAnomaly: ab.anomaly > 0,
              glowTexture: glowTex,
            });
            built.group.position.copy(pos);
            dynamicGroup.add(built.group);
            built.shaderMaterials.forEach((m) => bundle.nebulaMaterials.push(m));
            bundle.rotatingObjects.push({
              obj: built.shellPoints,
              speedY: 0.045 * (aIdx % 2 === 0 ? 1 : -1),
            });
            bundle.rotatingObjects.push({
              obj: built.coreGroup,
              speedY: -0.08 * (aIdx % 2 === 0 ? 1 : -1),
            });

            const hoverKey = `ext:${ab.id}`;
            const pickTarget: PickTarget =
              ab.entityType === 'zone'
                ? { type: 'zone', id: ab.entityId }
                : { type: 'subnet', id: ab.entityId };
            built.hitProxy.userData.pickTarget = pickTarget;
            built.hitProxy.userData.subnetHoverKey = hoverKey;
            bundle.pickables.push(built.hitProxy);

            const subMeta =
              activeView === 'view1'
                ? `潜在可达 · ${ab.ipCount} IP`
                : `入 ${ab.inboundToLocal} · 出 ${ab.outboundFromLocal}${ab.pending > 0 ? ` · 待确认 ${ab.pending}` : ''}`;

            bundle.labels.push({
              id: `subext-${ab.id}`,
              worldPos: new THREE.Vector3(pos.x, pos.y + (isDenseSubnet ? 2.9 : 2.3), pos.z),
              html: `<div style="display:flex;align-items:center;justify-content:center;font-size:10.5px;font-weight:600;color:#E2E8F0"><span style="font-size:8.5px;padding:0 4px;border-radius:4px;background:rgba(148,163,184,0.22);color:#CBD5E1;margin-right:4px">外部</span>${escapeHtml(ab.title)}</div><div style="font-size:9.5px;color:${colHex}">${escapeHtml(subMeta)}</div>`,
              priority: 82,
              target: pickTarget,
              kind: ab.entityType,
              borderColor: `${colHex}55`,
              subnetHoverKey: hoverKey,
              isMultiline: true,
            });
          });

          // Draw Plan A bundled cross-subnet arcs (calm faint by default, vivid spotlight on hover!)
          let arcIdx = 0;
          arcAccMap.forEach((acc) => {
            const extPos = anchorPosMap.get(acc.anchorId);
            const ab = anchorsMap.get(acc.anchorId);
            if (!extPos || !ab) return;
            const localPos = new THREE.Vector3(...getAssetPos(acc.localAsset));
            const total = acc.outCount + acc.inCount;
            const isMainOut = acc.outCount >= acc.inCount;
            const start = isMainOut ? localPos : extPos;
            const end = isMainOut ? extPos : localPos;
            const curve = buildArc(start, end, 0.2);

            let colorHex = '#94A3B8';
            let dashed = false;
            if (activeView === 'view1') {
              colorHex = '#A5B4FC';
            } else if (activeView === 'view2') {
              colorHex =
                acc.anomaly > 0
                  ? '#F59E0B'
                  : acc.pending > 0
                  ? '#FB923C'
                  : '#10B981';
            } else {
              if (acc.whitelist > 0) {
                colorHex = '#10B981';
              } else {
                colorHex = '#38BDF8';
                dashed = true;
              }
            }

            const col = new THREE.Color(colorHex);
            const baseOp = activeView === 'view1' ? 0.22 : acc.anomaly > 0 ? 0.44 : 0.3;
            const geo = new THREE.BufferGeometry().setFromPoints(curve.getPoints(28));
            let lineMat: THREE.LineBasicMaterial | THREE.LineDashedMaterial;
            let lineObj: THREE.Line;
            if (dashed) {
              lineMat = new THREE.LineDashedMaterial({
                color: col,
                transparent: true,
                opacity: baseOp,
                dashSize: 0.65,
                gapSize: 0.4,
                depthWrite: false,
                blending: THREE.AdditiveBlending,
              });
              lineObj = new THREE.Line(geo, lineMat);
              lineObj.computeLineDistances();
            } else {
              lineMat = new THREE.LineBasicMaterial({
                color: col,
                transparent: true,
                opacity: baseOp,
                depthWrite: false,
                blending: THREE.AdditiveBlending,
              });
              lineObj = new THREE.Line(geo, lineMat);
            }
            dynamicGroup.add(lineObj);

            // Subtle directional flow dot (capped so performance stays effortless)
            let dotMat: THREE.SpriteMaterial | null = null;
            const dotBaseOp = 0.56;
            if (activeView !== 'view1' && arcIdx < 48) {
              dotMat = new THREE.SpriteMaterial({
                map: particleTex,
                color: col.clone().lerp(new THREE.Color(0xffffff), 0.45),
                transparent: true,
                opacity: dotBaseOp,
                depthWrite: false,
                blending: THREE.AdditiveBlending,
              });
              const sp = new THREE.Sprite(dotMat);
              sp.scale.set(0.34, 0.34, 1);
              dynamicGroup.add(sp);
              bundle.flows.push({
                curve,
                sprite: sp,
                progress: (arcIdx * 0.17) % 1,
                speed: 0.16 + (arcIdx % 3) * 0.03,
              });
            }

            const ipKey = `ip:${acc.localAsset.id}`;
            const extKey = `ext:${acc.anchorId}`;
            bundle.subnetEdgeRefs.push({
              fromKey: ipKey,
              toKey: extKey,
              setDim: (f) => {
                lineMat.opacity = Math.min(0.95, baseOp * f);
                if (dotMat) dotMat.opacity = Math.min(1.0, dotBaseOp * f);
              },
            });

            // Hover-only midpoint pill showing exact IP <-> External summary
            const arrow =
              activeView === 'view1'
                ? '—'
                : acc.outCount > 0 && acc.inCount > 0
                ? '⇄'
                : isMainOut
                ? '→'
                : '←';
            const statusText =
              activeView === 'view1'
                ? '潜在可达'
                : activeView === 'view2'
                ? `${total} 条${acc.anomaly > 0 ? ` · 超标 ${acc.anomaly}` : acc.pending > 0 ? ` · 待确认 ${acc.pending}` : ' · 已允许'}`
                : `${total} 条${acc.whitelist > 0 ? ' · 白名单' : ' · 默认允许'}`;
            bundle.labels.push({
              id: `subarc-${acc.localAsset.id}-${acc.anchorId}`,
              worldPos: curve.getPoint(0.5),
              html: `<span style="width:5px;height:5px;border-radius:9999px;background:${colorHex};display:inline-block"></span><span style="font-family:ui-monospace,monospace;font-size:10px;color:#F1F5F9">${escapeHtml(acc.localAsset.ip)} <span style="color:#94A3B8">${arrow}</span> ${escapeHtml(ab.title)}</span><span style="color:${colorHex};font-size:9.5px;font-weight:600">${escapeHtml(statusText)}</span>`,
              priority: 108,
              target: { type: 'ip', id: acc.localAsset.id },
              kind: 'edge',
              borderColor: `${colorHex}88`,
              glowShadow: `0 0 12px ${colorHex}35, 0 4px 10px rgba(0,0,0,0.5)`,
              trunkEndpoints: [ipKey, extKey],
              hoverOnly: true,
            });
            arcIdx++;
          });
        }
      }
    }

    // Highest-priority capsules win 2D collision placement first
    bundle.labels.sort((a, b) => b.priority - a.priority);
    bundleRef.current = bundle;
  }, [
    props.activeView,
    props.zones,
    props.subnets,
    props.assets,
    props.worldRadius,
    props.drillLevel,
    props.activeZoneId,
    props.activeSubnetId,
    props.activeIpId,
    props.activePortId,
    props.selectedEntity,
    props.view1Model,
    props.view2VisibleRelations,
    props.relationDecisions,
    props.exposureQuery,
    props.view3Edges,
    props.shieldMap,
    props.isSimulatingDrafts,
    props.aggregationMode,
    props.ipTrafficFilter,
    props.indirectDirectionFilter,
    props.indirectLayoutStyle,
    props.indirectPaths,
    props.selectedIndirectPathId,
  ]);

  const showClusterHint =
    (props.aggregationMode ?? 'auto') === 'auto' &&
    (props.drillLevel === 'global' || props.drillLevel === 'zone') &&
    !(props.drillLevel === 'global' && props.zones.length <= 1 && props.subnets.length <= 1) &&
    !(
      props.drillLevel === 'zone' &&
      props.subnets.filter((s) => s.zoneId === props.activeZoneId).length <= 1
    );

  const activeZoneForHint =
    props.drillLevel === 'zone'
      ? props.zones.find((z) => z.id === props.activeZoneId) ?? props.zones[0]
      : props.zones.length === 1
      ? props.zones[0]
      : null;

  const showDenseSubnetHint =
    props.drillLevel === 'subnet' &&
    Boolean(props.activeSubnetId) &&
    props.assets.filter((a) => a.subnetId === props.activeSubnetId).length > 10;

  const showIpSpotlightHint =
    (props.drillLevel === 'ip' || props.drillLevel === 'port') && Boolean(props.activeIpId);

  const showIpTrafficPill =
    props.drillLevel === 'ip' &&
    Boolean(props.activeIpId) &&
    (props.activeView === 'view2' || props.activeView === 'view3') &&
    Boolean(props.onChangeIpTrafficFilter);

  const currIpFilter = props.ipTrafficFilter ?? 'inbound';
  const currIndDir = props.indirectDirectionFilter ?? 'all';
  const tc = props.ipTrafficCounts ?? { inbound: 0, outbound: 0, indirect: 0 };
  const indirectInCount = (props.indirectPaths ?? []).filter(
    (p) => p.direction === 'inbound_indirect'
  ).length;
  const indirectOutCount = (props.indirectPaths ?? []).filter(
    (p) => p.direction === 'outbound_indirect'
  ).length;

  return (
    <div ref={containerRef} className="relative h-full w-full overflow-hidden bg-[#070614]">
      <div
        ref={labelLayerRef}
        className="pointer-events-none absolute inset-0 overflow-hidden"
      />
      <div
        ref={hoverTooltipElRef}
        style={{ display: 'none' }}
        className="pointer-events-none absolute left-0 top-0 z-50 items-center gap-1.5 whitespace-nowrap rounded-full border border-indigo-400/50 bg-slate-950/90 px-2.5 py-1 text-[11px] shadow-xl backdrop-blur-md"
      />
      {showClusterHint && (
        <div className="pointer-events-none fixed bottom-12 left-1/2 z-20 -translate-x-1/2 rounded-full border border-slate-700/60 bg-slate-950/80 px-3.5 py-1 text-[11px] text-slate-300 backdrop-blur-md whitespace-nowrap">
          {activeZoneForHint
            ? `L2 区域内网段视图（当前：${activeZoneForHint.name}）· 虚线环内为本区下辖网段，点击网段球体展开全部 IP`
            : 'L1 全网区域视图 · 每个球体代表一个安全区域，点击区域进入查看下辖网段'}
        </div>
      )}
      {showDenseSubnetHint && (
        <div className="pointer-events-none fixed bottom-12 left-1/2 z-20 -translate-x-1/2 rounded-full border border-slate-700/60 bg-slate-950/75 px-3.5 py-1 text-[11px] text-slate-400 backdrop-blur-md whitespace-nowrap">
          由内向外：高风险核心 → 活跃访问 → 普通静默 · 悬停 IP 或外部球体高亮关联连线 · 点击直接进入
        </div>
      )}
      {showIpTrafficPill && (
        <div className="fixed bottom-20 left-1/2 z-20 flex -translate-x-1/2 items-center gap-1 rounded-full border border-slate-700/70 bg-slate-950/85 p-1 text-[11px] shadow-xl backdrop-blur-md">
          {(
            [
              { key: 'inbound', label: '入站', count: tc.inbound, activeCls: 'bg-emerald-500/25 text-emerald-200 ring-1 ring-emerald-400/50' },
              { key: 'outbound', label: '出站', count: tc.outbound, activeCls: 'bg-sky-500/25 text-sky-200 ring-1 ring-sky-400/50' },
              { key: 'both', label: '入+出', count: tc.inbound + tc.outbound, activeCls: 'bg-indigo-500/30 text-white ring-1 ring-indigo-400/50' },
              { key: 'indirect', label: '间接多跳', count: tc.indirect, activeCls: 'bg-violet-500/25 text-violet-200 ring-1 ring-violet-400/50' },
            ] as const
          ).map((item) => (
            <button
              key={item.key}
              type="button"
              onClick={() => props.onChangeIpTrafficFilter?.(item.key)}
              className={`rounded-full px-2.5 py-0.5 font-medium transition cursor-pointer whitespace-nowrap ${
                currIpFilter === item.key
                  ? item.activeCls
                  : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
              }`}
            >
              {item.label} <span className="font-mono text-[10px] opacity-85">{item.count}</span>
            </button>
          ))}
          {currIpFilter === 'indirect' && props.onChangeIndirectDirectionFilter && (
            <>
              <span className="mx-0.5 text-slate-700">|</span>
              {(
                [
                  { key: 'all', label: '全部间接', count: tc.indirect, activeCls: 'bg-slate-700/80 text-white' },
                  { key: 'inbound_indirect', label: '间接入站', count: indirectInCount, activeCls: 'bg-amber-500/25 text-amber-200 ring-1 ring-amber-400/45' },
                  { key: 'outbound_indirect', label: '间接出站', count: indirectOutCount, activeCls: 'bg-violet-500/25 text-violet-200 ring-1 ring-violet-400/45' },
                ] as const
              ).map((sub) => (
                <button
                  key={sub.key}
                  type="button"
                  onClick={() => props.onChangeIndirectDirectionFilter?.(sub.key)}
                  className={`rounded-full px-2 py-0.5 text-[10.5px] font-medium transition cursor-pointer whitespace-nowrap ${
                    currIndDir === sub.key
                      ? sub.activeCls
                      : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
                  }`}
                >
                  {sub.label} <span className="font-mono text-[9.5px] opacity-85">{sub.count}</span>
                </button>
              ))}
            </>
          )}
        </div>
      )}
      {showIpSpotlightHint && (
        <div className="pointer-events-none fixed bottom-12 left-1/2 z-20 -translate-x-1/2 rounded-full border border-slate-700/60 bg-slate-950/75 px-3.5 py-1 text-[11px] text-slate-400 backdrop-blur-md whitespace-nowrap">
          {currIpFilter === 'indirect'
            ? '内环=1跳直连跳板（实线）· 外环=2~3跳间接延伸（虚线）· 悬停连线查看端口详情 · 点击连线高亮整条链路'
            : currIpFilter === 'outbound'
            ? '蓝色实线为本机主动出站访问目标 · 悬停连线查看端口详情 · 点击任意目标 IP 切换聚焦'
            : currIpFilter === 'both'
            ? '绿/灰实线=入站访问本机端口 · 蓝实线=本机出站访问外部 · 悬停连线查看详情'
            : '已自动收拢访问本目的 IP 的源 IP · 悬停连线查看端口详情 · 点击连线聚焦单条关系'}
        </div>
      )}
    </div>
  );
};
