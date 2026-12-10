import React, {
  forwardRef,
  useEffect,
  useImperativeHandle,
  useRef,
  useState,
} from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import type { AssetRecord, NetworkFlowRecord } from '../../../types/navigation';

export type AccessGraphMode = 'who_visited_it' | 'who_it_visited';
export type GraphThemeMode = 'light' | 'dark';

export interface AggregatedAccessPeer {
  /** 外围节点 IP（谁访问了它 -> 源 IP；它访问了谁 -> 目的 IP） */
  peerIp: string;
  srcIp: string;
  dstIp: string;
  /** 去重且升序排列的目的端口（仅“谁访问了它”用于图谱与抽屉展示） */
  ports: number[];
  /** 协议标签集合 */
  protocols: string[];
  /** 聚合覆盖的独立访问关系条数 */
  relationCount: number;
  /** 原始流记录集合 */
  flows: NetworkFlowRecord[];
  /** 首次发现时间 */
  firstSeen: string;
  /** 最近发现时间 */
  lastSeen: string;
  /** 聚合后的最高风险判定 */
  worstVerdict: NetworkFlowRecord['verdict'];
}

export interface CosmicAccessRelation3DHandle {
  fitView: () => void;
  zoomIn: () => void;
  zoomOut: () => void;
  resetView: () => void;
  exportPng: (meta?: { title?: string; subtitle?: string }) => string | null;
}

export interface CosmicAccessRelation3DProps {
  /** 查询方向：谁访问了它（中心=目的IP，聚合源IP+目的端口） | 它访问了谁（中心=源IP，纯IP互联） */
  mode: AccessGraphMode;
  /** 当前中心聚焦 IP（为空则仅显示深空星域与淡雅轨道） */
  centerIp: string | null;
  /** 聚合后的外围对端节点列表 */
  peers: AggregatedAccessPeer[];
  /** 中心节点被访问的去重端口总数（仅“谁访问了它”模式使用） */
  centerPortCount: number;
  /** 主题模式：dark 保持 1:1 深空星云视觉不变；light 启用亮白底正常混合宝石色粒子适配 */
  themeMode?: GraphThemeMode;
  /** 当前选中的节点 IP */
  selectedIp: string | null;
  /** 资产台账映射，用于悬浮提示 */
  assetByIp: Map<string, AssetRecord>;
  /** 点击任意节点或连线 */
  onSelectIp: (ip: string | null) => void;
  /** 双击外围节点切换中心 */
  onPivotIp?: (ip: string) => void;
}

interface ProjectedLabel {
  id: string;
  worldPos: THREE.Vector3;
  kind: 'center' | 'peer' | 'edge-port';
  ip?: string;
  title: string;
  badgeText?: string;
  badgeTone?: 'amber' | 'teal' | 'rose';
  dotColor: string;
  borderColor: string;
  glowShadow?: string;
  priority: number;
}

interface PlacedLabelSnapshot {
  label: ProjectedLabel;
  x: number;
  y: number;
}

interface FlowParticle {
  curve: THREE.QuadraticBezierCurve3;
  sprite: THREE.Sprite;
  progress: number;
  speed: number;
}

interface EdgeRef {
  peerIp: string;
  lineMat: THREE.LineBasicMaterial;
  baseOp: number;
  dotMats: Array<{ mat: THREE.SpriteMaterial; baseOp: number }>;
}

interface NodeRef {
  ip: string;
  setDim: (factor: number) => void;
}

function seededRandom(seed: number): () => number {
  let s = ((Math.floor(seed) % 2147483647) + 2147483647) % 2147483647;
  if (s <= 0) s = 1;
  return () => {
    s = (s * 16807) % 2147483647;
    return (s - 1) / 2147483646;
  };
}

function hashString(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h);
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// 与 ThreeViewCanvas3D.tsx 1:1 一致的程序化柔光贴图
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

function detectSoftwareGl(): boolean {
  try {
    const gl = document.createElement('canvas').getContext('webgl2');
    if (!gl) return true;
    const dbg = gl.getExtension('WEBGL_debug_renderer_info');
    const rendererStr = dbg ? String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL)) : '';
    gl.getExtension('WEBGL_lose_context')?.loseContext();
    return /swiftshader|llvmpipe|software|angle.*basic/i.test(rendererStr);
  } catch {
    return false;
  }
}

// =========================================================================
// 体积星云粒子着色器：dark 保持与 ThreeViewCanvas3D.tsx 1:1 一致；light 使用 NormalBlending 宝石色粒子
// =========================================================================
function createVolumetricNebulaLayer(
  seed: number,
  radius: number,
  count: number,
  baseColor: THREE.Color,
  basePointSize: number,
  opacity: number,
  pixelRatio: number,
  mode: 'volume' | 'halo' = 'volume',
  isLight = false
): { points: THREE.Points; material: THREE.ShaderMaterial } {
  const rng = seededRandom(seed);
  const pos = new Float32Array(count * 3);
  const col = new Float32Array(count * 3);
  const sizes = new Float32Array(count);
  const alphas = new Float32Array(count);
  const phases = new Float32Array(count);

  const isWarm = baseColor.r >= baseColor.b;
  const isTeal = baseColor.g > baseColor.r && baseColor.g >= baseColor.b * 0.85;
  const isRoseRed = isLight
    ? baseColor.r > 0.72 && baseColor.g < 0.48
    : baseColor.r > 0.85 && baseColor.g < 0.55;
  const hotCoreTint = isLight
    ? isRoseRed
      ? new THREE.Color(0xfb7185)
      : isTeal
      ? new THREE.Color(0x14b8a6)
      : isWarm
      ? new THREE.Color(0xf59e0b)
      : new THREE.Color(0x6366f1)
    : isRoseRed
    ? new THREE.Color(0xfff1f2)
    : isTeal
    ? new THREE.Color(0xccfbf1)
    : isWarm
    ? new THREE.Color(0xfffbeb)
    : new THREE.Color(0xeef2ff);
  const deepEdgeTint = isLight
    ? isRoseRed
      ? new THREE.Color(0xbe123c)
      : isTeal
      ? new THREE.Color(0x0f766e)
      : isWarm
      ? new THREE.Color(0xb45309)
      : new THREE.Color(0x3730a3)
    : isRoseRed
    ? new THREE.Color(0xe11d48)
    : isTeal
    ? new THREE.Color(0x0d9488)
    : isWarm
    ? new THREE.Color(0xd97706)
    : new THREE.Color(0x6366f1);

  for (let i = 0; i < count; i += 1) {
    const theta = rng() * Math.PI * 2;
    const u = rng() * 2 - 1;
    const phi = Math.acos(u);

    const rNorm =
      mode === 'volume' ? Math.pow(rng(), 0.62) : 0.68 + Math.pow(rng(), 0.85) * 0.38;
    const r = radius * rNorm;
    pos[i * 3] = Math.sin(phi) * Math.cos(theta) * r;
    pos[i * 3 + 1] = Math.cos(phi) * r;
    pos[i * 3 + 2] = Math.sin(phi) * Math.sin(theta) * r;

    const c = baseColor.clone();
    if (isLight) {
      if (mode === 'volume') {
        const centerGlow = Math.pow(1.0 - rNorm, 1.5);
        c.lerp(hotCoreTint, centerGlow * 0.42 + Math.pow(rng(), 2.8) * 0.22);
        if (rNorm > 0.55 && rng() < 0.55) {
          c.lerp(deepEdgeTint, 0.24 + rng() * 0.28);
        }
      } else {
        c.lerp(hotCoreTint, Math.pow(rng(), 2.2) * 0.3);
        if (rng() < 0.45) {
          c.lerp(deepEdgeTint, 0.26);
        }
      }
    } else if (mode === 'volume') {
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
      uPixelRatio: { value: pixelRatio },
    },
    vertexShader: isLight
      ? `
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
        float depthCue = 0.64 + 0.36 * (relZ * 0.5 + 0.5);
        float twinkle = 0.9 + 0.1 * sin(uTime * 1.9 + aPhase);
        vColor = color * (0.86 + 0.16 * (relZ * 0.5 + 0.5));
        vAlpha = aAlpha * depthCue * twinkle;
        float dist = max(1.0, -mvPos.z);
        gl_PointSize = clamp((aSize * 255.0 * uPixelRatio) / dist, 2.2, 15.0);
        gl_Position = projectionMatrix * mvPos;
      }
    `
      : `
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
    fragmentShader: isLight
      ? `
      uniform float uOpacity;
      varying vec3 vColor;
      varying float vAlpha;
      void main() {
        vec2 uv = gl_PointCoord - vec2(0.5);
        float d = length(uv);
        if (d > 0.5) discard;
        float disc = 1.0 - smoothstep(0.18, 0.45, d);
        float halo = exp(-d * d * 11.5) * 0.52;
        float intensity = clamp(disc * 0.96 + halo, 0.0, 1.0);
        gl_FragColor = vec4(vColor, intensity * vAlpha * uOpacity);
      }
    `
      : `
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
    blending: isLight ? THREE.NormalBlending : THREE.AdditiveBlending,
  });

  return { points: new THREE.Points(geo, mat), material: mat };
}

function createBasePedestalRing(
  radius: number,
  thickness: number,
  color: THREE.ColorRepresentation,
  opacity: number,
  isLight = false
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
    blending: isLight ? THREE.NormalBlending : THREE.AdditiveBlending,
  });
  return new THREE.Mesh(geo, mat);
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
  for (let i = 0; i <= segments; i += 1) {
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

function buildArc(start: THREE.Vector3, end: THREE.Vector3, liftScale = 0.18) {
  const dist = start.distanceTo(end);
  const mid = start.clone().lerp(end, 0.5);
  mid.y += Math.max(0.8, Math.min(11, dist * liftScale));
  return new THREE.QuadraticBezierCurve3(start.clone(), mid, end.clone());
}

/**
 * 与风险分析大屏图二 (ThreeViewCanvas3D.tsx lines 3271-3413) 逐参数 1:1 复刻的单个 IP 粒子实体：
 * - outerGlow: 3.55 * coreScale
 * - midCore:   1.72 * coreScale
 * - starCore:  0.78 * coreScale
 * - ipVol:     radius = 1.24 * coreScale, basePointSize = 0.32 / 0.28, count = 360 / 250
 * - ipHalo:    radius = 1.24 * coreScale, basePointSize = 0.37 / 0.33, count = 74 / 50
 * - softBand + baseHalo 同径叠加在 0.88 * coreScale，高度 -0.78 * coreScale（单圈锐利底座光环）
 */
function buildVolumetricIpNode(opts: {
  seed: number;
  index: number;
  orbHex: string;
  ringHex?: string;
  coreScale: number;
  isFocus: boolean;
  pixelRatio: number;
  glowTex: THREE.Texture;
  isLight?: boolean;
}): {
  group: THREE.Group;
  shaderMats: THREE.ShaderMaterial[];
  rotators: Array<{ obj: THREE.Object3D; speedY: number }>;
  setDim: (factor: number) => void;
} {
  const {
    seed,
    index,
    orbHex,
    ringHex,
    coreScale,
    isFocus,
    pixelRatio,
    glowTex,
    isLight = false,
  } = opts;
  const nodeGroup = new THREE.Group();
  const semanticColor = new THREE.Color(orbHex);
  const ringColor = new THREE.Color(ringHex ?? orbHex);
  const ipEntityRadius = 1.02 * coreScale;
  const isWarmAsset = semanticColor.r >= semanticColor.b;
  const isTealAsset = semanticColor.g > semanticColor.r && semanticColor.g >= semanticColor.b * 0.85;
  const spriteBlending = isLight ? THREE.NormalBlending : THREE.AdditiveBlending;

  const midCoreTint = isLight
    ? semanticColor
        .clone()
        .lerp(
          new THREE.Color(isTealAsset ? 0x2dd4bf : isWarmAsset ? 0xfbbf24 : 0x818cf8),
          0.22
        )
    : semanticColor
        .clone()
        .lerp(
          new THREE.Color(isTealAsset ? 0xccfbf1 : isWarmAsset ? 0xfef3c7 : 0xe0e7ff),
          0.54
        );
  const heartTint = isLight
    ? semanticColor.clone().lerp(new THREE.Color(0xffffff), 0.58)
    : semanticColor
        .clone()
        .lerp(
          new THREE.Color(isTealAsset ? 0xf0fdfa : isWarmAsset ? 0xfffbeb : 0xf5f7ff),
          0.78
        );

  const dimTargets: Array<(f: number) => void> = [];
  const shaderMats: THREE.ShaderMaterial[] = [];
  const rotators: Array<{ obj: THREE.Object3D; speedY: number }> = [];

  // 与 ThreeViewCanvas3D.tsx 保持一致的 3 层发光权重：中心 baseOpacity = 1.0，外围 peer baseOpacity = 0.8
  const baseOpacity = isFocus ? 1.0 : 0.8;

  // Layer 1A: Wide atmospheric radial nebula aura（收敛外圈光晕半径，避免第 3 层过大发散）
  const outerBaseOp = isLight
    ? isFocus
      ? 0.24
      : 0.16
    : Math.min(1, baseOpacity * (isFocus ? 0.74 : 0.58));
  const outerMat = new THREE.SpriteMaterial({
    map: glowTex,
    color: semanticColor,
    transparent: true,
    opacity: outerBaseOp,
    depthWrite: false,
    blending: spriteBlending,
  });
  const outerGlow = new THREE.Sprite(outerMat);
  const outerScale = (isLight ? 2.45 : 2.65) * coreScale;
  outerGlow.scale.set(outerScale, outerScale, 1);
  nodeGroup.add(outerGlow);
  dimTargets.push((f) => {
    outerMat.opacity = outerBaseOp * f;
  });

  // Layer 1B: Luminous soft energy core (non-solid)
  const midBaseOp = isLight
    ? isFocus
      ? 0.58
      : 0.44
    : Math.min(1, baseOpacity * (isFocus ? 0.96 : 0.84));
  const midMat = new THREE.SpriteMaterial({
    map: glowTex,
    color: midCoreTint,
    transparent: true,
    opacity: midBaseOp,
    depthWrite: false,
    blending: spriteBlending,
  });
  const midCore = new THREE.Sprite(midMat);
  const midScale = (isLight ? 1.44 : 1.56) * coreScale;
  midCore.scale.set(midScale, midScale, 1);
  nodeGroup.add(midCore);
  dimTargets.push((f) => {
    midMat.opacity = midBaseOp * f;
  });

  // Layer 1C: Tight soft radiant focal heart (never a solid white ball)
  const heartBaseOp = isLight
    ? isFocus
      ? 0.92
      : 0.82
    : Math.min(1, baseOpacity * (isFocus ? 1.0 : 0.92));
  const heartMat = new THREE.SpriteMaterial({
    map: glowTex,
    color: heartTint,
    transparent: true,
    opacity: heartBaseOp,
    depthWrite: false,
    blending: spriteBlending,
  });
  const starCore = new THREE.Sprite(heartMat);
  const heartScale = (isLight ? 0.66 : 0.74) * coreScale;
  starCore.scale.set(heartScale, heartScale, 1);
  nodeGroup.add(starCore);
  dimTargets.push((f) => {
    heartMat.opacity = heartBaseOp * f;
  });

  // Layer 2: Dense 3D spherical interior particle volume
  const volBaseOp = isLight
    ? isFocus
      ? 0.9
      : 0.84
    : Math.min(1, baseOpacity * (isFocus ? 1.0 : 0.98));
  const ipVol = createVolumetricNebulaLayer(
    seed + 4000,
    ipEntityRadius,
    isFocus ? 360 : 250,
    semanticColor,
    isFocus ? 0.3 : 0.26,
    volBaseOp,
    pixelRatio,
    'volume',
    isLight
  );
  nodeGroup.add(ipVol.points);
  shaderMats.push(ipVol.material);
  dimTargets.push((f) => {
    ipVol.material.uniforms.uOpacity.value = volBaseOp * f;
  });

  // Layer 3: Tight outer drifting bokeh halo pearls（仅最外层粒子环做优雅微转）
  const haloBaseOp = isLight
    ? isFocus
      ? 0.76
      : 0.68
    : Math.min(1, baseOpacity * (isFocus ? 0.96 : 0.86));
  const ipHalo = createVolumetricNebulaLayer(
    seed + 4700,
    ipEntityRadius,
    isFocus ? 64 : 44,
    semanticColor,
    isFocus ? 0.31 : 0.27,
    haloBaseOp,
    pixelRatio,
    'halo',
    isLight
  );
  nodeGroup.add(ipHalo.points);
  shaderMats.push(ipHalo.material);
  rotators.push({ obj: ipHalo.points, speedY: 0.16 * (index % 2 === 0 ? 1 : -1) });
  dimTargets.push((f) => {
    ipHalo.material.uniforms.uOpacity.value = haloBaseOp * f;
  });

  // Layer 4: Exact single crisp pedestal ring + soft band at 0.88 * coreScale, y = -0.78 * coreScale
  const softBandOp = isLight ? (isFocus ? 0.18 : 0.12) : isFocus ? 0.18 : 0.11;
  const softBand = createBasePedestalRing(
    0.88 * coreScale,
    0.14 * coreScale,
    ringColor,
    softBandOp,
    isLight
  );
  softBand.position.y = -0.78 * coreScale;
  nodeGroup.add(softBand);
  dimTargets.push((f) => {
    (softBand.material as THREE.MeshBasicMaterial).opacity = softBandOp * f;
  });

  const baseHaloOp = isLight ? (isFocus ? 0.78 : 0.58) : isFocus ? 0.94 : 0.76;
  const baseHalo = createBasePedestalRing(
    0.88 * coreScale,
    isFocus ? 0.032 : 0.024,
    ringColor,
    baseHaloOp,
    isLight
  );
  baseHalo.position.y = -0.78 * coreScale;
  nodeGroup.add(baseHalo);
  dimTargets.push((f) => {
    (baseHalo.material as THREE.MeshBasicMaterial).opacity = baseHaloOp * f;
  });

  return {
    group: nodeGroup,
    shaderMats,
    rotators,
    setDim: (f: number) => {
      for (const fn of dimTargets) fn(f);
    },
  };
}

function disposeObjectTree(root: THREE.Object3D) {
  root.traverse((obj) => {
    if (obj instanceof THREE.Mesh || obj instanceof THREE.Points || obj instanceof THREE.Line) {
      obj.geometry?.dispose();
      const mat = obj.material;
      if (Array.isArray(mat)) {
        mat.forEach((m) => m.dispose());
      } else {
        mat?.dispose();
      }
    } else if (obj instanceof THREE.Sprite) {
      obj.material?.dispose();
    }
  });
}

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number
) {
  const radius = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + radius, y);
  ctx.lineTo(x + w - radius, y);
  ctx.quadraticCurveTo(x + w, y, x + w, y + radius);
  ctx.lineTo(x + w, y + h - radius);
  ctx.quadraticCurveTo(x + w, y + h, x + w - radius, y + h);
  ctx.lineTo(x + radius, y + h);
  ctx.quadraticCurveTo(x, y + h, x, y + h - radius);
  ctx.lineTo(x, y + radius);
  ctx.quadraticCurveTo(x, y, x + radius, y);
  ctx.closePath();
}

export const CosmicAccessRelation3D = forwardRef<
  CosmicAccessRelation3DHandle,
  CosmicAccessRelation3DProps
>(function CosmicAccessRelation3D(
  {
    mode,
    centerIp,
    peers,
    centerPortCount,
    themeMode = 'dark',
    selectedIp,
    assetByIp,
    onSelectIp,
    onPivotIp,
  },
  ref
) {
  const isLightTheme = themeMode === 'light';
  const containerRef = useRef<HTMLDivElement>(null);
  const canvasMountRef = useRef<HTMLDivElement>(null);
  const labelLayerRef = useRef<HTMLDivElement>(null);

  const [hoveredInfo, setHoveredInfo] = useState<{
    x: number;
    y: number;
    title: string;
    roleTag: string;
    subtitle: string;
    extra?: string;
    accentColor: string;
  } | null>(null);

  const callbacksRef = useRef({ onSelectIp, onPivotIp });
  callbacksRef.current = { onSelectIp, onPivotIp };
  const assetByIpRef = useRef(assetByIp);
  assetByIpRef.current = assetByIp;
  const modeRef = useRef(mode);
  modeRef.current = mode;
  const themeModeRef = useRef<GraphThemeMode>(themeMode);
  themeModeRef.current = themeMode;

  // WebGL 场景核心引用
  const sceneRef = useRef<THREE.Scene | null>(null);
  const cameraRef = useRef<THREE.PerspectiveCamera | null>(null);
  const rendererRef = useRef<THREE.WebGLRenderer | null>(null);
  const controlsRef = useRef<OrbitControls | null>(null);
  const graphGroupRef = useRef<THREE.Group | null>(null);
  const guideRingRef = useRef<THREE.Line | null>(null);
  const guideRingMatRef = useRef<THREE.LineDashedMaterial | null>(null);
  const pixelRatioRef = useRef<number>(1);
  const defaultCameraPosRef = useRef<THREE.Vector3>(new THREE.Vector3(0, 14.45, 24.38));
  const defaultCameraTargetRef = useRef<THREE.Vector3>(new THREE.Vector3(0, 0, 3.02));
  const cameraTargetAnimRef = useRef<{
    pos: THREE.Vector3;
    target: THREE.Vector3;
    active: boolean;
  }>({
    pos: new THREE.Vector3(0, 14.45, 24.38),
    target: new THREE.Vector3(0, 0, 3.02),
    active: false,
  });

  // 动态图谱元素引用
  const shaderMatsRef = useRef<THREE.ShaderMaterial[]>([]);
  const rotatorsRef = useRef<Array<{ obj: THREE.Object3D; speedY: number }>>([]);
  const flowParticlesRef = useRef<FlowParticle[]>([]);
  const pickTargetsRef = useRef<THREE.Object3D[]>([]);
  const edgeRefsRef = useRef<EdgeRef[]>([]);
  const nodeRefsRef = useRef<Map<string, NodeRef>>(new Map());
  const projectedLabelsRef = useRef<ProjectedLabel[]>([]);
  const placedLabelsRef = useRef<PlacedLabelSnapshot[]>([]);
  const labelElementsRef = useRef<Map<string, HTMLDivElement>>(new Map());

  const highlightRef = useRef<{ selectedIp: string | null }>({ selectedIp: null });
  highlightRef.current = { selectedIp };

  const applyHighlightState = useRef(() => {
    const selIp = highlightRef.current.selectedIp;
    const hasFocus = Boolean(selIp);

    for (const [ip, node] of nodeRefsRef.current.entries()) {
      if (!hasFocus) {
        node.setDim(1.0);
        continue;
      }
      const isCenter = ip === centerIp;
      const hit = ip === selIp || isCenter;
      node.setDim(hit ? 1.0 : 0.24);
    }

    for (const edge of edgeRefsRef.current) {
      if (!hasFocus) {
        edge.lineMat.opacity = edge.baseOp;
        for (const d of edge.dotMats) d.mat.opacity = d.baseOp;
        continue;
      }
      const isCenterFocus = selIp === centerIp;
      const connected = isCenterFocus || edge.peerIp === selIp;
      const factor = connected ? 1.0 : 0.14;
      edge.lineMat.opacity = Math.min(1, edge.baseOp * (connected ? 1.35 : factor));
      for (const d of edge.dotMats) {
        d.mat.opacity = Math.min(1, d.baseOp * (connected ? 1.15 : factor));
      }
    }
  });

  useImperativeHandle(
    ref,
    () => ({
      fitView: () => {
        cameraTargetAnimRef.current = {
          pos: defaultCameraPosRef.current.clone(),
          target: defaultCameraTargetRef.current.clone(),
          active: true,
        };
      },
      resetView: () => {
        cameraTargetAnimRef.current = {
          pos: defaultCameraPosRef.current.clone(),
          target: defaultCameraTargetRef.current.clone(),
          active: true,
        };
      },
      zoomIn: () => {
        const cam = cameraRef.current;
        const ctrl = controlsRef.current;
        if (!cam || !ctrl) return;
        const offset = cam.position.clone().sub(ctrl.target);
        const len = Math.max(8, offset.length() * 0.78);
        offset.setLength(len);
        cameraTargetAnimRef.current = {
          pos: ctrl.target.clone().add(offset),
          target: ctrl.target.clone(),
          active: true,
        };
      },
      zoomOut: () => {
        const cam = cameraRef.current;
        const ctrl = controlsRef.current;
        if (!cam || !ctrl) return;
        const offset = cam.position.clone().sub(ctrl.target);
        const len = Math.min(68, offset.length() * 1.26);
        offset.setLength(len);
        cameraTargetAnimRef.current = {
          pos: ctrl.target.clone().add(offset),
          target: ctrl.target.clone(),
          active: true,
        };
      },
      exportPng: (meta) => {
        const renderer = rendererRef.current;
        const scene = sceneRef.current;
        const camera = cameraRef.current;
        const container = containerRef.current;
        if (!renderer || !scene || !camera || !container) return null;

        renderer.render(scene, camera);

        const width = container.clientWidth || 1200;
        const height = container.clientHeight || 680;
        const dpr = Math.min(window.devicePixelRatio || 2, 2);

        const outCanvas = document.createElement('canvas');
        outCanvas.width = Math.round(width * dpr);
        outCanvas.height = Math.round(height * dpr);
        const ctx = outCanvas.getContext('2d');
        if (!ctx) return null;

        ctx.scale(dpr, dpr);

        const exportLight = themeModeRef.current === 'light';
        ctx.fillStyle = exportLight ? '#F7F9FC' : '#070614';
        ctx.fillRect(0, 0, width, height);
        ctx.drawImage(renderer.domElement, 0, 0, width, height);

        const sortedSnapshots = [...placedLabelsRef.current].sort((a, b) => {
          const rank = (k: ProjectedLabel['kind']) =>
            k === 'edge-port' ? 1 : k === 'peer' ? 2 : 3;
          return rank(a.label.kind) - rank(b.label.kind);
        });

        for (const snap of sortedSnapshots) {
          const { label, x, y } = snap;
          ctx.save();
          if (label.kind === 'edge-port') {
            ctx.font = '600 11px "JetBrains Mono", "DM Sans", sans-serif';
            const textW = ctx.measureText(label.title).width;
            const bw = textW + 18;
            const bh = 22;
            const bx = x - bw / 2;
            const by = y - bh / 2;

            drawRoundedRect(ctx, bx, by, bw, bh, 11);
            ctx.fillStyle = exportLight ? 'rgba(255,255,255,0.95)' : 'rgba(13,16,32,0.92)';
            ctx.fill();
            ctx.lineWidth = 1;
            ctx.strokeStyle = exportLight ? 'rgba(148,163,184,0.45)' : 'rgba(148,163,184,0.34)';
            ctx.stroke();

            ctx.fillStyle = exportLight ? '#334155' : '#E2E8F0';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText(label.title, x, y + 0.5);
          } else {
            ctx.font = '600 11.5px "JetBrains Mono", monospace';
            const titleW = ctx.measureText(label.title).width;
            ctx.font = '600 10.5px "DM Sans", "JetBrains Mono", sans-serif';
            const badgeW = label.badgeText ? ctx.measureText(label.badgeText).width + 14 : 0;
            const bw = 20 + titleW + (badgeW > 0 ? badgeW + 8 : 0) + 10;
            const bh = 26;
            const bx = x - bw / 2;
            const by = y - bh / 2;

            drawRoundedRect(ctx, bx, by, bw, bh, 13);
            ctx.fillStyle = exportLight ? 'rgba(255,255,255,0.96)' : 'rgba(11,13,26,0.92)';
            ctx.fill();
            ctx.lineWidth = label.kind === 'center' ? 1.5 : 1;
            ctx.strokeStyle = label.borderColor;
            ctx.stroke();

            ctx.beginPath();
            ctx.arc(bx + 12, y, 3, 0, Math.PI * 2);
            ctx.fillStyle = label.dotColor;
            ctx.fill();

            ctx.textAlign = 'left';
            ctx.textBaseline = 'middle';
            ctx.font = '600 11.5px "JetBrains Mono", monospace';
            ctx.fillStyle = exportLight ? '#0F172A' : '#F8FAFC';
            ctx.fillText(label.title, bx + 20, y + 0.5);

            if (label.badgeText) {
              const tagX = bx + 20 + titleW + 7;
              const tagH = 18;
              const tagY = y - tagH / 2;
              const tone = label.badgeTone ?? 'amber';
              drawRoundedRect(ctx, tagX, tagY, badgeW, tagH, 9);
              if (tone === 'rose') {
                ctx.fillStyle = exportLight ? '#FFE4E6' : 'rgba(244,63,94,0.22)';
                ctx.strokeStyle = exportLight ? '#FDA4AF' : 'rgba(251,113,133,0.45)';
              } else if (tone === 'teal') {
                ctx.fillStyle = exportLight ? '#CCFBF1' : 'rgba(20,184,166,0.22)';
                ctx.strokeStyle = exportLight ? '#5EEAD4' : 'rgba(45,212,191,0.45)';
              } else {
                ctx.fillStyle = exportLight ? '#FEF3C7' : 'rgba(245,158,11,0.22)';
                ctx.strokeStyle = exportLight ? '#FDE68A' : 'rgba(251,191,36,0.42)';
              }
              ctx.fill();
              ctx.lineWidth = 1;
              ctx.stroke();

              ctx.font = '600 10.5px "DM Sans", "JetBrains Mono", sans-serif';
              if (tone === 'rose') {
                ctx.fillStyle = exportLight ? '#BE123C' : '#FDA4AF';
              } else if (tone === 'teal') {
                ctx.fillStyle = exportLight ? '#0F766E' : '#5EEAD4';
              } else {
                ctx.fillStyle = exportLight ? '#B45309' : '#FCD34D';
              }
              ctx.textAlign = 'center';
              ctx.fillText(label.badgeText, tagX + badgeW / 2, y + 0.5);
            }
          }
          ctx.restore();
        }

        if (meta?.title) {
          ctx.save();
          const barW = Math.min(width - 32, 430);
          const barH = meta.subtitle ? 46 : 30;
          drawRoundedRect(ctx, 16, 16, barW, barH, 10);
          ctx.fillStyle = exportLight ? 'rgba(255,255,255,0.94)' : 'rgba(11,13,26,0.88)';
          ctx.fill();
          ctx.lineWidth = 1;
          ctx.strokeStyle = exportLight ? 'rgba(15,23,42,0.12)' : 'rgba(148,163,184,0.28)';
          ctx.stroke();

          ctx.textAlign = 'left';
          ctx.textBaseline = 'middle';
          ctx.font = '600 12.5px "Plus Jakarta Sans", "Noto Sans SC", sans-serif';
          ctx.fillStyle = exportLight ? '#0F172A' : '#F8FAFC';
          ctx.fillText(meta.title, 28, 31);

          if (meta.subtitle) {
            ctx.font = '400 11px "DM Sans", "Noto Sans SC", sans-serif';
            ctx.fillStyle = exportLight ? '#64748B' : '#94A3B8';
            ctx.fillText(meta.subtitle, 28, 49);
          }
          ctx.restore();
        }

        return outCanvas.toDataURL('image/png');
      },
    }),
    []
  );

  // =========================================================================
  // 1. 初始化深空 WebGL 场景（与 ThreeViewCanvas3D.tsx 1:1 完全一致的星域背景）
  // =========================================================================
  useEffect(() => {
    const container = containerRef.current;
    const canvasMount = canvasMountRef.current;
    if (!container || !canvasMount) return;

    const isSoftwareGl = detectSoftwareGl();
    const pixelRatio = isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 2);
    pixelRatioRef.current = pixelRatio;

    const initLight = themeModeRef.current === 'light';
    const scene = new THREE.Scene();
    scene.background = new THREE.Color(initLight ? 0xf7f9fc : 0x070614);
    scene.fog = new THREE.FogExp2(initLight ? 0xf7f9fc : 0x070614, initLight ? 0.0011 : 0.0018);
    sceneRef.current = scene;

    const width = Math.max(container.clientWidth, 320);
    const height = Math.max(container.clientHeight, 320);
    const camera = new THREE.PerspectiveCamera(46, width / height, 0.2, 600);
    camera.position.set(0, 14.45, 24.38);
    cameraRef.current = camera;

    const renderer = new THREE.WebGLRenderer({
      antialias: !isSoftwareGl,
      alpha: false,
      powerPreference: 'high-performance',
    });
    renderer.setPixelRatio(pixelRatio);
    renderer.setSize(width, height);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = initLight ? 1.04 : 1.24;
    rendererRef.current = renderer;

    canvasMount.innerHTML = '';
    canvasMount.appendChild(renderer.domElement);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = !isSoftwareGl;
    controls.dampingFactor = 0.075;
    controls.minDistance = 4.2;
    controls.maxDistance = 90;
    controls.maxPolarAngle = Math.PI * 0.485;
    controls.autoRotate = false;
    controls.target.set(0, 0, 3.02);
    controlsRef.current = controls;

    const handleControlStart = () => {
      cameraTargetAnimRef.current.active = false;
    };
    controls.addEventListener('start', handleControlStart);

    // 单一轻雅外围虚线轨道参考环（纯净背景，无杂散背景点）
    const guideRing = createDashedCircle(
      11.2,
      84,
      initLight ? 0x94a3b8 : 0x64748b,
      initLight ? 0.32 : 0.12,
      0.44,
      0.44
    );
    guideRing.position.y = -0.85;
    scene.add(guideRing);
    guideRingRef.current = guideRing;
    guideRingMatRef.current = guideRing.material as THREE.LineDashedMaterial;

    const graphGroup = new THREE.Group();
    scene.add(graphGroup);
    graphGroupRef.current = graphGroup;

    // Raycasting 交互
    const raycaster = new THREE.Raycaster();
    const pointerNdc = new THREE.Vector2();
    const projVec = new THREE.Vector3();
    let pointerDownPos: { x: number; y: number } | null = null;
    let lastClick = { ip: '', ts: 0 };

    const updatePointer = (ev: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointerNdc.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
      pointerNdc.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
      return { x: ev.clientX - rect.left, y: ev.clientY - rect.top };
    };

    const handlePointerMove = (ev: PointerEvent) => {
      if (pickTargetsRef.current.length === 0) {
        setHoveredInfo(null);
        renderer.domElement.style.cursor = 'grab';
        return;
      }
      const local = updatePointer(ev);
      raycaster.setFromCamera(pointerNdc, camera);
      const hits = raycaster.intersectObjects(pickTargetsRef.current, false);
      if (hits.length > 0) {
        const meta = hits[0].object.userData as {
          kind?: 'node' | 'edge';
          ip?: string;
          peer?: AggregatedAccessPeer;
          accentColor?: string;
        };
        if (meta.kind === 'node' && meta.ip) {
          renderer.domElement.style.cursor = 'pointer';
          const asset = assetByIpRef.current.get(meta.ip);
          const peer = meta.peer;
          let extra: string | undefined;
          let roleTag =
            modeRef.current === 'who_visited_it' ? '当前中心目的资产' : '当前中心源资产';
          if (peer) {
            const isRisk = peer.worstVerdict !== '正常';
            if (modeRef.current === 'who_visited_it') {
              roleTag = isRisk
                ? `异常源 · ${peer.worstVerdict}`
                : peer.ports.length > 1
                ? '正常源 · 多端口聚合'
                : '正常源 · 单端口';
              extra =
                peer.ports.length > 1
                  ? `访问了 ${peer.ports.length} 个端口 · 点击查看汇总`
                  : peer.ports.length === 1
                  ? `目的端口 ${peer.ports[0]} · 点击查看详情`
                  : '点击查看访问详情';
            } else {
              roleTag = isRisk ? `异常目的 · ${peer.worstVerdict}` : '正常互联目的';
              extra = `最近发现 ${peer.lastSeen} · 点击查看互联汇总`;
            }
          } else {
            extra = asset ? `${asset.group} · ${asset.criticality}资产` : '当前查询中心资产';
          }
          setHoveredInfo({
            x: local.x,
            y: local.y,
            title: meta.ip,
            roleTag,
            subtitle: asset ? asset.hostname : '外部 / 未纳管 IP',
            extra,
            accentColor: meta.accentColor ?? '#F59E0B',
          });
          return;
        }
        if (meta.kind === 'edge' && meta.peer) {
          renderer.domElement.style.cursor = 'pointer';
          const p = meta.peer;
          setHoveredInfo({
            x: local.x,
            y: local.y,
            title: `${p.srcIp} → ${p.dstIp}`,
            roleTag: p.worstVerdict === '正常' ? '正常访问连线' : `风险连线 · ${p.worstVerdict}`,
            subtitle:
              modeRef.current === 'who_visited_it'
                ? p.ports.length > 1
                  ? `访问了 ${p.ports.length} 个目的端口`
                  : p.ports.length === 1
                  ? `目的端口 ${p.ports[0]}`
                  : '聚合访问关系'
                : 'IP 级互联访问关系',
            extra: `首次 ${p.firstSeen.slice(0, 10)} · 最近 ${p.lastSeen.slice(0, 10)}`,
            accentColor: meta.accentColor ?? '#4F46E5',
          });
          return;
        }
      }
      renderer.domElement.style.cursor = 'grab';
      setHoveredInfo(null);
    };

    const handlePointerDown = (ev: PointerEvent) => {
      pointerDownPos = { x: ev.clientX, y: ev.clientY };
    };

    const handlePointerUp = (ev: PointerEvent) => {
      if (!pointerDownPos) return;
      const dx = ev.clientX - pointerDownPos.x;
      const dy = ev.clientY - pointerDownPos.y;
      pointerDownPos = null;
      if (Math.hypot(dx, dy) > 6) return;

      updatePointer(ev);
      raycaster.setFromCamera(pointerNdc, camera);
      const hits = raycaster.intersectObjects(pickTargetsRef.current, false);
      if (hits.length === 0) {
        callbacksRef.current.onSelectIp(null);
        return;
      }
      const meta = hits[0].object.userData as {
        kind?: 'node' | 'edge';
        ip?: string;
        peer?: AggregatedAccessPeer;
      };
      if (meta.kind === 'node' && meta.ip) {
        const now = performance.now();
        if (lastClick.ip === meta.ip && now - lastClick.ts < 340 && callbacksRef.current.onPivotIp) {
          callbacksRef.current.onPivotIp(meta.ip);
          lastClick = { ip: '', ts: 0 };
          return;
        }
        lastClick = { ip: meta.ip, ts: now };
        callbacksRef.current.onSelectIp(meta.ip);
      } else if (meta.kind === 'edge' && meta.peer) {
        callbacksRef.current.onSelectIp(meta.peer.peerIp);
      }
    };

    renderer.domElement.addEventListener('pointermove', handlePointerMove);
    renderer.domElement.addEventListener('pointerdown', handlePointerDown);
    renderer.domElement.addEventListener('pointerup', handlePointerUp);

    const resizeObserver = new ResizeObserver(() => {
      const w = Math.max(container.clientWidth, 320);
      const h = Math.max(container.clientHeight, 320);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    });
    resizeObserver.observe(container);

    let disposed = false;
    let rafId = 0;
    let swTimer: number | null = null;
    const clock = new THREE.Clock();

    const updateProjectedLabels = () => {
      const layer = labelLayerRef.current;
      if (!layer) return;
      const w = container.clientWidth;
      const h = container.clientHeight;
      const labels = projectedLabelsRef.current;
      const placed: Array<{ x: number; y: number; hw: number; hh: number }> = [];
      const snapshots: PlacedLabelSnapshot[] = [];

      const sorted = [...labels].sort((a, b) => b.priority - a.priority);
      const selIp = highlightRef.current.selectedIp;

      for (const lbl of sorted) {
        const el = labelElementsRef.current.get(lbl.id);
        if (!el) continue;

        projVec.copy(lbl.worldPos).project(camera);
        if (projVec.z < -1 || projVec.z > 1) {
          el.style.opacity = '0';
          el.style.pointerEvents = 'none';
          continue;
        }

        const sx = (projVec.x * 0.5 + 0.5) * w;
        const sy = (-projVec.y * 0.5 + 0.5) * h;

        if (sx < 14 || sx > w - 14 || sy < 14 || sy > h - 14) {
          el.style.opacity = '0';
          el.style.pointerEvents = 'none';
          continue;
        }

        const hw = lbl.kind === 'edge-port' ? 50 : lbl.badgeText ? 82 : 62;
        const hh = lbl.kind === 'edge-port' ? 13 : 16;

        let collided = false;
        if (lbl.kind !== 'center') {
          for (const box of placed) {
            if (Math.abs(sx - box.x) < hw + box.hw - 8 && Math.abs(sy - box.y) < hh + box.hh - 3) {
              collided = true;
              break;
            }
          }
        }

        if (collided && lbl.kind === 'edge-port') {
          el.style.opacity = '0';
          el.style.pointerEvents = 'none';
          continue;
        }

        placed.push({ x: sx, y: sy, hw, hh });
        snapshots.push({ label: lbl, x: sx, y: sy });

        const dimmed =
          Boolean(selIp) && lbl.ip !== selIp && lbl.kind !== 'center';

        el.style.transform = `translate3d(${sx.toFixed(1)}px, ${sy.toFixed(1)}px, 0) translate(-50%, -50%)`;
        el.style.opacity = dimmed ? '0.28' : '1';
        el.style.pointerEvents = lbl.kind === 'edge-port' ? 'none' : 'auto';
      }

      placedLabelsRef.current = snapshots;
    };

    const scheduleAfterDraw = (cb: () => void) => {
      const gl = renderer.getContext() as WebGL2RenderingContext;
      const sync = gl.fenceSync ? gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0) : null;
      if (!sync) {
        swTimer = window.setTimeout(cb, 80);
        return;
      }
      gl.flush();
      const poll = () => {
        if (disposed) {
          gl.deleteSync(sync);
          return;
        }
        const status = gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (status === gl.UNSIGNALED) {
          swTimer = window.setTimeout(poll, 6);
        } else {
          gl.deleteSync(sync);
          swTimer = window.setTimeout(cb, 80);
        }
      };
      swTimer = window.setTimeout(poll, 6);
    };

    const tick = () => {
      if (disposed) return;
      const dt = Math.min(clock.getDelta(), 0.05);
      const elapsed = clock.elapsedTime;

      if (cameraTargetAnimRef.current.active) {
        const lambda = 7.5;
        const alpha = 1 - Math.exp(-lambda * dt);
        camera.position.lerp(cameraTargetAnimRef.current.pos, alpha);
        controls.target.lerp(cameraTargetAnimRef.current.target, alpha);
        if (
          camera.position.distanceTo(cameraTargetAnimRef.current.pos) < 0.06 &&
          controls.target.distanceTo(cameraTargetAnimRef.current.target) < 0.04
        ) {
          camera.position.copy(cameraTargetAnimRef.current.pos);
          controls.target.copy(cameraTargetAnimRef.current.target);
          cameraTargetAnimRef.current.active = false;
        }
      }

      for (const mat of shaderMatsRef.current) {
        mat.uniforms.uTime.value = elapsed;
      }

      for (const r of rotatorsRef.current) {
        r.obj.rotation.y += dt * r.speedY;
      }

      for (const fp of flowParticlesRef.current) {
        fp.progress = (fp.progress + dt * fp.speed) % 1;
        fp.curve.getPoint(fp.progress, fp.sprite.position);
      }

      controls.update();
      renderer.render(scene, camera);
      updateProjectedLabels();

      if (isSoftwareGl) {
        scheduleAfterDraw(tick);
      } else {
        rafId = requestAnimationFrame(tick);
      }
    };

    if (isSoftwareGl) {
      renderer.render(scene, camera);
      updateProjectedLabels();
      scheduleAfterDraw(tick);
    } else {
      rafId = requestAnimationFrame(tick);
    }

    return () => {
      disposed = true;
      cancelAnimationFrame(rafId);
      if (swTimer !== null) clearTimeout(swTimer);
      resizeObserver.disconnect();
      controls.removeEventListener('start', handleControlStart);
      renderer.domElement.removeEventListener('pointermove', handlePointerMove);
      renderer.domElement.removeEventListener('pointerdown', handlePointerDown);
      renderer.domElement.removeEventListener('pointerup', handlePointerUp);
      controls.dispose();
      disposeObjectTree(scene);
      renderer.dispose();
    };
  }, []);

  // =========================================================================
  // 1.5 同步浅色/深色画布背景与参考环（切换主题时无需重建 WebGLRenderer）
  // =========================================================================
  useEffect(() => {
    const scene = sceneRef.current;
    const renderer = rendererRef.current;
    const guideMat = guideRingMatRef.current;
    if (!scene || !renderer) return;
    const light = themeMode === 'light';
    scene.background = new THREE.Color(light ? 0xf7f9fc : 0x070614);
    scene.fog = new THREE.FogExp2(light ? 0xf7f9fc : 0x070614, light ? 0.0011 : 0.0018);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = light ? 1.04 : 1.24;
    if (guideMat) {
      guideMat.color.setHex(light ? 0x94a3b8 : 0x64748b);
      guideMat.opacity = light ? 0.32 : 0.12;
      guideMat.needsUpdate = true;
    }
  }, [themeMode]);

  // =========================================================================
  // 2. 构建单 IP 体积粒子拓扑（dark 保持与图二 1:1 不变；light 启用亮白底高饱和宝石色粒子）
  // =========================================================================
  useEffect(() => {
    const graphGroup = graphGroupRef.current;
    const labelLayer = labelLayerRef.current;
    if (!graphGroup || !labelLayer) return;

    disposeObjectTree(graphGroup);
    graphGroup.clear();
    shaderMatsRef.current = [];
    rotatorsRef.current = [];
    flowParticlesRef.current = [];
    pickTargetsRef.current = [];
    edgeRefsRef.current = [];
    nodeRefsRef.current.clear();
    projectedLabelsRef.current = [];
    placedLabelsRef.current = [];
    labelElementsRef.current.clear();
    labelLayer.innerHTML = '';

    if (!centerIp || peers.length === 0) return;

    const isWhoVisitedIt = mode === 'who_visited_it';
    const isLight = themeMode === 'light';
    const pixelRatio = pixelRatioRef.current;
    const glowTex = getGlowTexture();
    const particleTex = getParticleTexture();

    const labels: ProjectedLabel[] = [];

    // 中心节点：dark 保持原琥珀金(#F59E0B)；light 使用饱和暖琥珀(#D97706)
    const centerColorHex = isLight ? '#D97706' : '#F59E0B';
    const centerDotHex = isLight ? '#F59E0B' : '#FBBF24';

    const centerPos = new THREE.Vector3(0, 0, 0);
    const centerNode = buildVolumetricIpNode({
      seed: hashString(centerIp),
      index: 0,
      orbHex: centerColorHex,
      ringHex: isLight ? '#D97706' : '#F59E0B',
      coreScale: 1.34,
      isFocus: true,
      pixelRatio,
      glowTex,
      isLight,
    });
    centerNode.group.position.copy(centerPos);
    graphGroup.add(centerNode.group);
    shaderMatsRef.current.push(...centerNode.shaderMats);
    rotatorsRef.current.push(...centerNode.rotators);
    nodeRefsRef.current.set(centerIp, { ip: centerIp, setDim: centerNode.setDim });

    const centerHitMesh = new THREE.Mesh(
      new THREE.SphereGeometry(1.32 * 1.34, 12, 12),
      new THREE.MeshBasicMaterial({ visible: false })
    );
    centerHitMesh.position.copy(centerPos);
    centerHitMesh.userData = {
      kind: 'node',
      ip: centerIp,
      accentColor: centerDotHex,
    };
    graphGroup.add(centerHitMesh);
    pickTargetsRef.current.push(centerHitMesh);

    labels.push({
      id: `center:${centerIp}`,
      worldPos: new THREE.Vector3(0, 1.88, 0.15),
      kind: 'center',
      ip: centerIp,
      title: centerIp,
      badgeText: isWhoVisitedIt
        ? `被访问 ${centerPortCount} 端口`
        : `互联 ${peers.length} IP`,
      dotColor: centerDotHex,
      borderColor: isLight ? 'rgba(217,119,6,0.55)' : 'rgba(251,191,36,0.72)',
      glowShadow: isLight
        ? '0 4px 16px rgba(217,119,6,0.16), 0 1px 3px rgba(15,23,42,0.08)'
        : '0 0 18px rgba(245,158,11,0.34)',
      priority: 100,
    });

    // 透视补偿垂直居中构图（适度拉近约一档放大比例，饱满且上下不裁切）
    const peerCount = peers.length;
    const orbitRadius = peerCount <= 4 ? 8.8 : peerCount <= 8 ? 11.2 : 13.4;
    const targetZ = orbitRadius * 0.27;
    const camDist = peerCount <= 4 ? 20.6 : peerCount <= 8 ? 25.8 : 30.8;
    defaultCameraTargetRef.current.set(0, 0, targetZ);
    defaultCameraPosRef.current.set(0, camDist * 0.56, targetZ + camDist * 0.828);
    if (guideRingRef.current) {
      guideRingRef.current.scale.setScalar(orbitRadius / 11.2);
    }

    peers.forEach((peer, index) => {
      const angle = (index / peerCount) * Math.PI * 2 - Math.PI / 2;
      const radialJitter = peerCount > 5 ? (index % 2 === 0 ? -0.6 : 0.65) : 0;
      const r = orbitRadius + radialJitter;
      const yLift = 0.16 * Math.sin(index * 1.9);
      const peerPos = new THREE.Vector3(Math.cos(angle) * r, yLift, Math.sin(angle) * r);

      // 互斥四色语义体系（绝不混用、一目了然）：
      // 1. 琥珀金：仅中心查询资产使用
      // 2. 珊瑚红：异常 / 扫描风险资产（连线与流光同步标红）
      // 3. 青碧色：正常访问 · 多端口聚合（仅「谁访问了它」）
      // 4. 靛蓝色：正常访问 · 单端口 / 正常互联目的
      const isRiskPeer = peer.worstVerdict !== '正常';
      const isMultiPortNormal = !isRiskPeer && isWhoVisitedIt && peer.ports.length > 1;
      const peerColorHex = isLight
        ? isRiskPeer
          ? '#E11D48'
          : isMultiPortNormal
          ? '#0D9488'
          : '#4F46E5'
        : isRiskPeer
        ? '#FB7185'
        : isMultiPortNormal
        ? '#2DD4BF'
        : '#818CF8';

      const peerScale = 1.14;
      const peerNode = buildVolumetricIpNode({
        seed: hashString(peer.peerIp),
        index: index + 1,
        orbHex: peerColorHex,
        ringHex: peerColorHex,
        coreScale: peerScale,
        isFocus: false,
        pixelRatio,
        glowTex,
        isLight,
      });
      peerNode.group.position.copy(peerPos);
      graphGroup.add(peerNode.group);
      shaderMatsRef.current.push(...peerNode.shaderMats);
      rotatorsRef.current.push(...peerNode.rotators);
      nodeRefsRef.current.set(peer.peerIp, { ip: peer.peerIp, setDim: peerNode.setDim });

      const hitMesh = new THREE.Mesh(
        new THREE.SphereGeometry(1.32 * peerScale, 10, 10),
        new THREE.MeshBasicMaterial({ visible: false })
      );
      hitMesh.position.copy(peerPos);
      hitMesh.userData = {
        kind: 'node',
        ip: peer.peerIp,
        peer,
        accentColor: peerColorHex,
      };
      graphGroup.add(hitMesh);
      pickTargetsRef.current.push(hitMesh);

      const sinA = Math.sin(angle);
      const cosA = Math.cos(angle);
      const labelPos = peerPos.clone().add(
        new THREE.Vector3(
          cosA * 1.15,
          sinA > 0.45 ? 1.62 : 1.48,
          sinA > 0 ? -sinA * 0.55 : sinA * 0.95
        )
      );

      const multiPortBadge = isRiskPeer
        ? peer.worstVerdict
        : isWhoVisitedIt && peer.ports.length > 1
        ? `${peer.ports.length} 端口`
        : undefined;
      const badgeTone: ProjectedLabel['badgeTone'] = isRiskPeer
        ? 'rose'
        : isMultiPortNormal
        ? 'teal'
        : 'amber';

      labels.push({
        id: `peer:${peer.peerIp}`,
        worldPos: labelPos,
        kind: 'peer',
        ip: peer.peerIp,
        title: peer.peerIp,
        badgeText: multiPortBadge,
        badgeTone,
        dotColor: peerColorHex,
        borderColor: isRiskPeer
          ? isLight
            ? 'rgba(225,29,72,0.38)'
            : 'rgba(251,113,133,0.48)'
          : isLight
          ? 'rgba(15,23,42,0.12)'
          : 'rgba(148,163,184,0.34)',
        priority: 60 + (isRiskPeer ? 12 : multiPortBadge ? 8 : 0),
      });

      const startPt = isWhoVisitedIt ? peerPos : centerPos;
      const endPt = isWhoVisitedIt ? centerPos : peerPos;
      const curve = buildArc(startPt, endPt, 0.16);

      const lineColorNum = isLight
        ? isRiskPeer
          ? 0xe11d48
          : isMultiPortNormal
          ? 0x14b8a6
          : 0x94a3b8
        : isRiskPeer
        ? 0xfb7185
        : isMultiPortNormal
        ? 0x2dd4bf
        : 0x94a3b8;

      const linePts = curve.getPoints(44);
      const lineGeo = new THREE.BufferGeometry().setFromPoints(linePts);
      const baseLineOp = isLight
        ? isRiskPeer
          ? 0.76
          : 0.56
        : isRiskPeer
        ? 0.7
        : 0.44;
      const lineMat = new THREE.LineBasicMaterial({
        color: lineColorNum,
        transparent: true,
        opacity: baseLineOp,
        depthWrite: false,
      });
      graphGroup.add(new THREE.Line(lineGeo, lineMat));

      const tubeGeo = new THREE.TubeGeometry(curve, 24, 0.34, 6, false);
      const tubeHit = new THREE.Mesh(
        tubeGeo,
        new THREE.MeshBasicMaterial({ visible: false })
      );
      tubeHit.userData = {
        kind: 'edge',
        peer,
        accentColor: peerColorHex,
      };
      graphGroup.add(tubeHit);
      pickTargetsRef.current.push(tubeHit);

      // 3 颗彗星尾迹流光点（颜色与节点语义保持一致，清晰表达访问方向）
      const dotMats: Array<{ mat: THREE.SpriteMaterial; baseOp: number }> = [];
      const pulseColor = isLight
        ? isRiskPeer
          ? 0xe11d48
          : isMultiPortNormal
          ? 0x0d9488
          : 0x4f46e5
        : isRiskPeer
        ? 0xfda4af
        : isMultiPortNormal
        ? 0x5eead4
        : 0xe2e8f0;
      const baseProgress = (index * 0.19) % 1;
      const speed = 0.14 + (index % 3) * 0.022;
      const cometSpecs = isLight
        ? [
            { offset: 0, size: 0.44, op: 0.92 },
            { offset: -0.026, size: 0.3, op: 0.58 },
            { offset: -0.052, size: 0.19, op: 0.3 },
          ]
        : [
            { offset: 0, size: 0.48, op: 0.92 },
            { offset: -0.026, size: 0.32, op: 0.56 },
            { offset: -0.052, size: 0.2, op: 0.28 },
          ];
      for (const spec of cometSpecs) {
        const pMat = new THREE.SpriteMaterial({
          map: particleTex,
          color: pulseColor,
          transparent: true,
          opacity: spec.op,
          depthWrite: false,
          blending: isLight ? THREE.NormalBlending : THREE.AdditiveBlending,
        });
        const sprite = new THREE.Sprite(pMat);
        sprite.scale.set(spec.size, spec.size, 1);
        const initP = (baseProgress + spec.offset + 1) % 1;
        curve.getPoint(initP, sprite.position);
        graphGroup.add(sprite);
        flowParticlesRef.current.push({
          curve,
          sprite,
          progress: initP,
          speed,
        });
        dotMats.push({ mat: pMat, baseOp: spec.op });
      }

      edgeRefsRef.current.push({
        peerIp: peer.peerIp,
        lineMat,
        baseOp: baseLineOp,
        dotMats,
      });

      if (isWhoVisitedIt && peer.ports.length === 1) {
        const midPt = curve.getPoint(0.5);
        midPt.y += 0.3;
        labels.push({
          id: `edge-port:${peer.peerIp}:${peer.ports[0]}`,
          worldPos: midPt,
          kind: 'edge-port',
          ip: peer.peerIp,
          title: `目的端口 ${peer.ports[0]}`,
          dotColor: peerColorHex,
          borderColor: isLight ? 'rgba(148,163,184,0.42)' : 'rgba(148,163,184,0.34)',
          priority: 40,
        });
      }
    });

    projectedLabelsRef.current = labels;
    for (const lbl of labels) {
      const div = document.createElement('div');
      div.style.position = 'absolute';
      div.style.left = '0';
      div.style.top = '0';
      div.style.willChange = 'transform, opacity';
      div.style.userSelect = 'none';

      if (lbl.kind === 'edge-port') {
        div.style.pointerEvents = 'none';
        div.innerHTML = `<span style="display:inline-flex;align-items:center;padding:2px 9px;border-radius:999px;font-family:'JetBrains Mono','DM Sans',monospace;font-size:10.5px;font-weight:500;line-height:1.35;white-space:nowrap;background:${
          isLight ? 'rgba(255,255,255,0.95)' : 'rgba(13,16,32,0.9)'
        };color:${isLight ? '#334155' : '#CBD5E1'};border:1px solid ${
          isLight ? 'rgba(148,163,184,0.42)' : 'rgba(148,163,184,0.3)'
        };box-shadow:${
          isLight ? '0 2px 8px rgba(15,23,42,0.08)' : '0 2px 10px rgba(0,0,0,0.45)'
        };">${escapeHtml(lbl.title)}</span>`;
      } else {
        const isCenter = lbl.kind === 'center';
        div.style.pointerEvents = 'auto';
        div.style.cursor = 'pointer';
        const pillBg = isLight ? 'rgba(255,255,255,0.96)' : 'rgba(11,13,26,0.92)';
        const pillText = isLight ? '#0F172A' : '#F8FAFC';
        const pillShadow =
          lbl.glowShadow ??
          (isLight ? '0 3px 12px rgba(15,23,42,0.08)' : '0 4px 14px rgba(0,0,0,0.5)');
        const tone = lbl.badgeTone ?? 'amber';
        const badgeStyle =
          tone === 'rose'
            ? isLight
              ? 'background:#FFE4E6;color:#BE123C;border:1px solid #FECDD3;'
              : 'background:rgba(244,63,94,0.22);color:#FDA4AF;border:1px solid rgba(251,113,133,0.45);'
            : tone === 'teal'
            ? isLight
              ? 'background:#CCFBF1;color:#0F766E;border:1px solid #99F6E4;'
              : 'background:rgba(45,212,191,0.18);color:#5EEAD4;border:1px solid rgba(45,212,191,0.42);'
            : isLight
            ? 'background:#FEF3C7;color:#B45309;border:1px solid #FDE68A;'
            : 'background:rgba(245,158,11,0.2);color:#FCD34D;border:1px solid rgba(251,191,36,0.38);';

        div.innerHTML = `<div style="display:inline-flex;align-items:center;gap:6px;padding:3.5px 10px;border-radius:999px;background:${pillBg};border:${
          isCenter ? '1.5px' : '1px'
        } solid ${lbl.borderColor};box-shadow:${pillShadow};white-space:nowrap;">
          <span style="width:6px;height:6px;border-radius:999px;background:${
            lbl.dotColor
          };flex-shrink:0;"></span>
          <span style="font-family:'JetBrains Mono',monospace;font-size:11.5px;font-weight:600;color:${pillText};font-variant-numeric:tabular-nums;">${escapeHtml(
            lbl.title
          )}</span>
          ${
            lbl.badgeText
              ? `<span style="display:inline-flex;align-items:center;padding:1px 6px;border-radius:999px;font-size:10px;font-weight:600;${badgeStyle}">${escapeHtml(
                  lbl.badgeText
                )}</span>`
              : ''
          }
        </div>`;

        div.addEventListener('click', (e) => {
          e.stopPropagation();
          if (lbl.ip) callbacksRef.current.onSelectIp(lbl.ip);
        });
        div.addEventListener('dblclick', (e) => {
          e.stopPropagation();
          if (lbl.ip && lbl.ip !== centerIp && callbacksRef.current.onPivotIp) {
            callbacksRef.current.onPivotIp(lbl.ip);
          }
        });
      }

      labelLayer.appendChild(div);
      labelElementsRef.current.set(lbl.id, div);
    }

    cameraTargetAnimRef.current = {
      pos: defaultCameraPosRef.current.clone(),
      target: defaultCameraTargetRef.current.clone(),
      active: true,
    };

    applyHighlightState.current();
  }, [centerIp, peers, mode, centerPortCount, themeMode]);

  useEffect(() => {
    applyHighlightState.current();
  }, [selectedIp, centerIp]);

  return (
    <div
      ref={containerRef}
      className={`relative w-full h-full overflow-hidden select-none ${
        isLightTheme ? 'bg-[#F7F9FC]' : 'bg-[#070614]'
      }`}
    >
      <div ref={canvasMountRef} className="absolute inset-0" />
      <div
        ref={labelLayerRef}
        className="pointer-events-none absolute inset-0 z-10 overflow-hidden"
      />

      {hoveredInfo && (
        <div
          className={`pointer-events-none absolute z-30 rounded-xl border px-3 py-2 shadow-xl max-w-[290px] ${
            isLightTheme
              ? 'border-slate-200 bg-white text-slate-900'
              : 'border-slate-700/80 bg-[#0C1224] text-slate-100'
          }`}
          style={{
            left: Math.min(hoveredInfo.x + 14, (containerRef.current?.clientWidth ?? 800) - 300),
            top: Math.max(12, hoveredInfo.y - 12),
          }}
        >
          <div className="flex items-center gap-1.5">
            <span
              className="h-2.5 w-2.5 rounded-full shrink-0"
              style={{ backgroundColor: hoveredInfo.accentColor }}
            />
            <span className="font-mono text-[12px] font-semibold tabular-nums">
              {hoveredInfo.title}
            </span>
          </div>
          <div
            className="mt-1 text-[11px] font-medium"
            style={{ color: hoveredInfo.accentColor }}
          >
            {hoveredInfo.roleTag}
          </div>
          <div
            className={`mt-0.5 text-[11px] truncate ${
              isLightTheme ? 'text-slate-600' : 'text-slate-300'
            }`}
          >
            {hoveredInfo.subtitle}
          </div>
          {hoveredInfo.extra && (
            <div
              className={`mt-1 text-[10.5px] ${
                isLightTheme ? 'text-slate-500' : 'text-slate-400'
              }`}
            >
              {hoveredInfo.extra}
            </div>
          )}
        </div>
      )}
    </div>
  );
});
