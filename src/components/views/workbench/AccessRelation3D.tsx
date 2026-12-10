import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { CSS2DObject, CSS2DRenderer } from 'three/addons/renderers/CSS2DRenderer.js';
import type { AccessAnalyzeGraph } from '../../../data/assetAccessGraph';

/** dark/space：深色；light/grid：浅色（grid 为历史别名） */
export type AccessRelation3DTheme = 'dark' | 'light' | 'space' | 'grid';

interface AccessRelation3DProps {
  graph: AccessAnalyzeGraph;
  className?: string;
  /** 收敛场景仅展示被访问关系，不渲染访问目的 */
  showDestinations?: boolean;
  /** 高亮的访问源 IP（如已打黑名单） */
  highlightVisitorIps?: string[];
  /** 未传时跟随 html.dark；也可显式指定 */
  theme?: AccessRelation3DTheme;
}

type NodeKind = 'center' | 'port' | 'visitor' | 'destination';
type EdgeTone = 'gold' | 'cyan' | 'green' | 'rose';

interface ThemePalette {
  isDark: boolean;
  bg: number;
  fog: number;
  fogNear: number;
  fogFar: number;
  ground: number;
  groundEdge: number;
  orbit: number;
  ambient: number;
  ambientIntensity: number;
  key: number;
  keyIntensity: number;
  fill: number;
  fillIntensity: number;
  rim: number;
  rimIntensity: number;
  gold: number;
  cyan: number;
  green: number;
  rose: number;
  bloomStrength: number;
  bloomThreshold: number;
  label: {
    bg: string;
    border: string;
    title: string;
    subtitle: string;
    shadow: string;
    dot: string;
  };
  edgeLabel: {
    bg: string;
    cyan: string;
    green: string;
    gold: string;
    rose: string;
  };
}

function resolveIsDark(theme?: AccessRelation3DTheme): boolean {
  if (theme === 'light' || theme === 'grid') return false;
  if (theme === 'dark' || theme === 'space') return true;
  if (typeof document !== 'undefined') {
    return document.documentElement.classList.contains('dark');
  }
  return true;
}

function buildPalette(isDark: boolean): ThemePalette {
  if (isDark) {
    return {
      isDark: true,
      bg: 0x0b1220,
      fog: 0x0b1220,
      fogNear: 22,
      fogFar: 52,
      ground: 0x121a2b,
      groundEdge: 0x2a3a58,
      orbit: 0x3d4f72,
      ambient: 0xb8c7e0,
      ambientIntensity: 0.55,
      key: 0xffe09a,
      keyIntensity: 1.35,
      fill: 0x7dd3fc,
      fillIntensity: 0.55,
      rim: 0xa78bfa,
      rimIntensity: 0.4,
      gold: 0xf5c542,
      cyan: 0x38bdf8,
      green: 0x34d399,
      rose: 0xfb7185,
      bloomStrength: 0.38,
      bloomThreshold: 0.62,
      label: {
        bg: 'rgba(8, 14, 28, 0.88)',
        border: 'rgba(245, 197, 66, 0.55)',
        title: '#f8fafc',
        subtitle: '#94a3b8',
        shadow: '0 8px 24px rgba(0,0,0,0.45)',
        dot: '#f5c542',
      },
      edgeLabel: {
        bg: 'rgba(8, 16, 30, 0.82)',
        cyan: '#7dd3fc',
        green: '#6ee7b7',
        gold: '#f5c542',
        rose: '#fb7185',
      },
    };
  }

  return {
    isDark: false,
    bg: 0xe8eef7,
    fog: 0xe8eef7,
    fogNear: 28,
    fogFar: 58,
    ground: 0xd5dee8,
    groundEdge: 0x94a3b8,
    orbit: 0x94a3b8,
    ambient: 0xffffff,
    ambientIntensity: 0.78,
    key: 0xfff4d6,
    keyIntensity: 1.05,
    fill: 0x38bdf8,
    fillIntensity: 0.42,
    rim: 0x8b5cf6,
    rimIntensity: 0.28,
    gold: 0xd97706,
    cyan: 0x0284c7,
    green: 0x059669,
    rose: 0xe11d48,
    bloomStrength: 0.08,
    bloomThreshold: 0.85,
    label: {
      bg: 'rgba(255, 255, 255, 0.92)',
      border: 'rgba(217, 119, 6, 0.45)',
      title: '#0f172a',
      subtitle: '#64748b',
      shadow: '0 10px 28px rgba(15, 23, 42, 0.12)',
      dot: '#d97706',
    },
    edgeLabel: {
      bg: 'rgba(255, 255, 255, 0.9)',
      cyan: '#0369a1',
      green: '#047857',
      gold: '#b45309',
      rose: '#be123c',
    },
  };
}

function createGlowTexture(hex: number) {
  const size = 128;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d')!;
  const c = new THREE.Color(hex);
  const rgb = `${Math.round(c.r * 255)},${Math.round(c.g * 255)},${Math.round(c.b * 255)}`;
  const grad = ctx.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
  grad.addColorStop(0, `rgba(255,255,255,0.95)`);
  grad.addColorStop(0.2, `rgba(${rgb},0.75)`);
  grad.addColorStop(0.55, `rgba(${rgb},0.16)`);
  grad.addColorStop(1, `rgba(${rgb},0)`);
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, size, size);
  const tex = new THREE.CanvasTexture(canvas);
  tex.needsUpdate = true;
  return tex;
}

function createStarfield(count = 520, color = 0xaab8d4) {
  const positions = new Float32Array(count * 3);
  for (let i = 0; i < count; i++) {
    positions[i * 3] = (Math.random() - 0.5) * 90;
    positions[i * 3 + 1] = (Math.random() - 0.5) * 36;
    positions[i * 3 + 2] = (Math.random() - 0.5) * 90;
  }
  const geo = new THREE.BufferGeometry();
  geo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
  return new THREE.Points(
    geo,
    new THREE.PointsMaterial({
      color,
      size: 0.045,
      transparent: true,
      opacity: 0.55,
      depthWrite: false,
    }),
  );
}

function createGround(palette: ThemePalette) {
  const group = new THREE.Group();

  const disc = new THREE.Mesh(
    new THREE.CylinderGeometry(14.5, 14.5, 0.18, 72),
    new THREE.MeshStandardMaterial({
      color: palette.ground,
      metalness: palette.isDark ? 0.35 : 0.08,
      roughness: palette.isDark ? 0.55 : 0.72,
      transparent: true,
      opacity: palette.isDark ? 0.92 : 0.88,
    }),
  );
  disc.position.y = -0.72;
  disc.receiveShadow = true;
  group.add(disc);

  const rim = new THREE.Mesh(
    new THREE.TorusGeometry(14.55, 0.045, 10, 96),
    new THREE.MeshStandardMaterial({
      color: palette.groundEdge,
      metalness: 0.4,
      roughness: 0.4,
      emissive: palette.groundEdge,
      emissiveIntensity: palette.isDark ? 0.15 : 0.05,
    }),
  );
  rim.rotation.x = Math.PI / 2;
  rim.position.y = -0.62;
  group.add(rim);

  const grid = new THREE.GridHelper(28, 28, palette.orbit, palette.orbit);
  grid.position.y = -0.62;
  const mats = Array.isArray(grid.material) ? grid.material : [grid.material];
  mats.forEach((mat) => {
    mat.transparent = true;
    mat.opacity = palette.isDark ? 0.22 : 0.28;
  });
  group.add(grid);

  return group;
}

function makeNodeLabel(
  opts: {
    title: string;
    subtitle?: string;
    badge?: string;
    badgeTone?: 'gold' | 'red' | 'cyan' | 'green';
    active?: boolean;
    kind?: NodeKind;
  },
  palette: ThemePalette,
) {
  const el = document.createElement('div');
  const badgeColor =
    opts.badgeTone === 'red'
      ? palette.edgeLabel.rose
      : opts.badgeTone === 'cyan'
        ? palette.edgeLabel.cyan
        : opts.badgeTone === 'green'
          ? palette.edgeLabel.green
          : palette.edgeLabel.gold;
  const accent =
    opts.kind === 'visitor'
      ? palette.edgeLabel.cyan
      : opts.kind === 'destination'
        ? palette.edgeLabel.green
        : opts.kind === 'port'
          ? palette.edgeLabel.gold
          : palette.edgeLabel.gold;

  el.innerHTML = `
    <div style="display:flex;align-items:flex-start;gap:7px;">
      <span style="margin-top:5px;width:8px;height:8px;border-radius:999px;background:${accent};box-shadow:0 0 8px ${accent};flex-shrink:0;"></span>
      <div style="min-width:0;">
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          <span style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;font-weight:600;letter-spacing:0.01em;color:${palette.label.title};">${opts.title}</span>
          ${
            opts.badge
              ? `<span style="font-size:10px;line-height:1;padding:3px 7px;border-radius:999px;border:1px solid ${badgeColor};color:${badgeColor};background:${palette.isDark ? 'rgba(0,0,0,0.25)' : 'rgba(255,255,255,0.7)'};flex-shrink:0;">${opts.badge}</span>`
              : ''
          }
        </div>
        ${
          opts.subtitle
            ? `<div style="margin-top:3px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:10px;color:${palette.label.subtitle};">${opts.subtitle}</div>`
            : ''
        }
      </div>
    </div>
  `;
  el.style.cssText = [
    'padding:7px 11px',
    'border-radius:12px',
    `background:${palette.label.bg}`,
    `border:1px solid ${opts.active ? accent : palette.label.border}`,
    `box-shadow:${palette.label.shadow}`,
    'backdrop-filter:blur(10px)',
    '-webkit-backdrop-filter:blur(10px)',
    'white-space:nowrap',
    'pointer-events:none',
    'user-select:none',
  ].join(';');
  const obj = new CSS2DObject(el);
  obj.center.set(0.5, 1.28);
  return obj;
}

function makeEdgeLabel(text: string, tone: EdgeTone, palette: ThemePalette) {
  const el = document.createElement('div');
  const color =
    tone === 'green'
      ? palette.edgeLabel.green
      : tone === 'gold'
        ? palette.edgeLabel.gold
        : tone === 'rose'
          ? palette.edgeLabel.rose
          : palette.edgeLabel.cyan;
  el.innerHTML = `<span style="font-family:ui-monospace,Menlo,monospace;font-size:10.5px;font-weight:600;color:${color};">${text}</span>`;
  el.style.cssText = [
    'padding:3px 8px',
    'border-radius:8px',
    `background:${palette.edgeLabel.bg}`,
    `border:1px solid ${color}66`,
    `box-shadow:${palette.label.shadow}`,
    'backdrop-filter:blur(8px)',
    'white-space:nowrap',
    'pointer-events:none',
  ].join(';');
  const obj = new CSS2DObject(el);
  obj.center.set(0.5, 0.5);
  return obj;
}

function toneColor(tone: EdgeTone, palette: ThemePalette) {
  if (tone === 'green') return palette.green;
  if (tone === 'gold') return palette.gold;
  if (tone === 'rose') return palette.rose;
  return palette.cyan;
}

function createNode(kind: NodeKind, label: CSS2DObject, palette: ThemePalette) {
  const group = new THREE.Group();
  const coreR = kind === 'center' ? 0.42 : kind === 'port' ? 0.26 : 0.22;
  const color =
    kind === 'destination'
      ? palette.green
      : kind === 'visitor'
        ? palette.cyan
        : kind === 'port'
          ? palette.gold
          : palette.gold;

  const core = new THREE.Mesh(
    new THREE.SphereGeometry(coreR, 32, 32),
    new THREE.MeshPhysicalMaterial({
      color,
      metalness: 0.55,
      roughness: 0.28,
      clearcoat: 0.65,
      clearcoatRoughness: 0.25,
      emissive: color,
      emissiveIntensity: palette.isDark ? 0.28 : 0.12,
    }),
  );
  core.castShadow = true;
  group.add(core);

  // 立体底座环，强化 3D 体积感
  const pedestal = new THREE.Mesh(
    new THREE.CylinderGeometry(coreR * 1.35, coreR * 1.55, 0.08, 28),
    new THREE.MeshStandardMaterial({
      color: palette.isDark ? 0x1e293b : 0xcbd5e1,
      metalness: 0.45,
      roughness: 0.4,
      emissive: color,
      emissiveIntensity: palette.isDark ? 0.12 : 0.04,
    }),
  );
  pedestal.position.y = -coreR * 0.85;
  group.add(pedestal);

  const glow = new THREE.Sprite(
    new THREE.SpriteMaterial({
      map: createGlowTexture(color),
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
      opacity: palette.isDark ? (kind === 'center' ? 0.9 : 0.7) : kind === 'center' ? 0.45 : 0.32,
    }),
  );
  const gs = kind === 'center' ? 3.4 : kind === 'port' ? 2.1 : 1.75;
  glow.scale.set(gs, gs, 1);
  group.add(glow);

  const ringColor = color;
  const outerR = kind === 'center' ? 0.82 : 0.52;
  const ring = new THREE.Mesh(
    new THREE.TorusGeometry(outerR, kind === 'center' ? 0.03 : 0.022, 12, 64),
    new THREE.MeshStandardMaterial({
      color: ringColor,
      metalness: 0.6,
      roughness: 0.25,
      emissive: ringColor,
      emissiveIntensity: palette.isDark ? 0.35 : 0.15,
    }),
  );
  ring.rotation.x = Math.PI / 2;
  group.add(ring);

  if (kind === 'center') {
    const outer = new THREE.Mesh(
      new THREE.TorusGeometry(1.18, 0.018, 10, 72),
      new THREE.MeshStandardMaterial({
        color: ringColor,
        metalness: 0.5,
        roughness: 0.35,
        transparent: true,
        opacity: 0.65,
        emissive: ringColor,
        emissiveIntensity: palette.isDark ? 0.2 : 0.08,
      }),
    );
    outer.rotation.x = Math.PI / 2;
    group.add(outer);
  }

  label.position.set(0, kind === 'center' ? 1.15 : 0.78, 0);
  group.add(label);
  return group;
}

function addTubeLink(
  parent: THREE.Object3D,
  from: THREE.Vector3,
  to: THREE.Vector3,
  labelText: string,
  tone: EdgeTone,
  palette: ThemePalette,
  particles: THREE.Object3D[],
) {
  const mid = from.clone().add(to).multiplyScalar(0.5);
  mid.y += 0.85 + Math.min(from.distanceTo(to) * 0.06, 1.2);
  const curve = new THREE.QuadraticBezierCurve3(from, mid, to);

  const tube = new THREE.Mesh(
    new THREE.TubeGeometry(curve, 48, 0.028, 8, false),
    new THREE.MeshPhysicalMaterial({
      color: toneColor(tone, palette),
      metalness: 0.35,
      roughness: 0.35,
      transparent: true,
      opacity: palette.isDark ? 0.85 : 0.78,
      emissive: toneColor(tone, palette),
      emissiveIntensity: palette.isDark ? 0.35 : 0.12,
      clearcoat: 0.4,
    }),
  );
  parent.add(tube);

  // 流动粒子：沿线移动增强立体动感
  const spark = new THREE.Mesh(
    new THREE.SphereGeometry(0.06, 12, 12),
    new THREE.MeshStandardMaterial({
      color: 0xffffff,
      emissive: toneColor(tone, palette),
      emissiveIntensity: 1.2,
      metalness: 0.2,
      roughness: 0.2,
    }),
  );
  spark.userData = {
    curve,
    offset: Math.random(),
    speed: 0.18 + Math.random() * 0.12,
  };
  parent.add(spark);
  particles.push(spark);

  const edgeLabel = makeEdgeLabel(labelText, tone, palette);
  const labelAnchor = new THREE.Object3D();
  const labelPos = curve.getPoint(0.5);
  labelPos.y += 0.12;
  labelAnchor.position.copy(labelPos);
  labelAnchor.add(edgeLabel);
  parent.add(labelAnchor);
}

export function AccessRelation3D({
  graph,
  className = '',
  showDestinations = true,
  highlightVisitorIps = [],
  theme,
}: AccessRelation3DProps) {
  const mountRef = useRef<HTMLDivElement>(null);
  const highlightKey = highlightVisitorIps.slice().sort().join('|');
  const [isDark, setIsDark] = useState(() => resolveIsDark(theme));

  useEffect(() => {
    if (theme === 'light' || theme === 'grid') {
      setIsDark(false);
      return;
    }
    if (theme === 'dark' || theme === 'space') {
      setIsDark(true);
      return;
    }
    const sync = () => setIsDark(document.documentElement.classList.contains('dark'));
    sync();
    const observer = new MutationObserver(sync);
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['class'],
    });
    return () => observer.disconnect();
  }, [theme]);

  useEffect(() => {
    const mount = mountRef.current;
    if (!mount) return;
    const highlightSet = new Set(highlightVisitorIps);
    const palette = buildPalette(isDark);

    const width = mount.clientWidth || 960;
    const height = mount.clientHeight || 560;

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(palette.bg);
    scene.fog = new THREE.Fog(palette.fog, palette.fogNear, palette.fogFar);

    const camera = new THREE.PerspectiveCamera(38, width / height, 0.1, 200);
    camera.position.set(0, 12.5, 18.5);

    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
    renderer.setSize(width, height);
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = isDark ? 1.05 : 1.12;
    renderer.shadowMap.enabled = true;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    mount.appendChild(renderer.domElement);

    const labelRenderer = new CSS2DRenderer();
    labelRenderer.setSize(width, height);
    labelRenderer.domElement.style.position = 'absolute';
    labelRenderer.domElement.style.inset = '0';
    labelRenderer.domElement.style.pointerEvents = 'none';
    mount.appendChild(labelRenderer.domElement);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.06;
    controls.minDistance = 9;
    controls.maxDistance = 38;
    controls.maxPolarAngle = Math.PI * 0.49;
    controls.minPolarAngle = Math.PI * 0.12;
    controls.target.set(0, 0.35, 0);

    scene.add(new THREE.AmbientLight(palette.ambient, palette.ambientIntensity));
    scene.add(new THREE.HemisphereLight(palette.key, palette.ground, isDark ? 0.35 : 0.55));

    const keyLight = new THREE.DirectionalLight(palette.key, palette.keyIntensity);
    keyLight.position.set(6, 14, 8);
    keyLight.castShadow = true;
    keyLight.shadow.mapSize.set(1024, 1024);
    keyLight.shadow.camera.near = 1;
    keyLight.shadow.camera.far = 40;
    keyLight.shadow.camera.left = -18;
    keyLight.shadow.camera.right = 18;
    keyLight.shadow.camera.top = 18;
    keyLight.shadow.camera.bottom = -18;
    scene.add(keyLight);

    const fillLight = new THREE.DirectionalLight(palette.fill, palette.fillIntensity);
    fillLight.position.set(-8, 6, -4);
    scene.add(fillLight);

    const rimLight = new THREE.PointLight(palette.rim, palette.rimIntensity, 40);
    rimLight.position.set(0, 5, -8);
    scene.add(rimLight);

    scene.add(createGround(palette));
    if (isDark) scene.add(createStarfield());

    const root = new THREE.Group();
    scene.add(root);
    const particles: THREE.Object3D[] = [];

    const centerPos = new THREE.Vector3(0, 0.55, 0);
    const centerLabel = makeNodeLabel(
      {
        title: graph.hostname || graph.ip,
        subtitle: graph.hostname ? graph.ip : '中心资产',
        badge: `${graph.ports.length} 端口`,
        badgeTone: 'gold',
        active: true,
        kind: 'center',
      },
      palette,
    );
    const centerNode = createNode('center', centerLabel, palette);
    centerNode.position.copy(centerPos);
    root.add(centerNode);

    const portCount = Math.max(graph.ports.length, 1);
    const portOrbitR = 5.6;

    graph.ports.forEach((port, idx) => {
      const angle = (idx / portCount) * Math.PI * 2 - Math.PI / 2;
      const portPos = new THREE.Vector3(
        Math.cos(angle) * portOrbitR,
        0.55,
        Math.sin(angle) * portOrbitR * 0.78,
      );

      const portLabel = makeNodeLabel(
        {
          title: `${port.port}/${port.protocol}`,
          subtitle: port.service,
          badge: port.highRisk ? '高危' : `${port.visitors.length} 源`,
          badgeTone: port.highRisk ? 'red' : 'gold',
          kind: 'port',
        },
        palette,
      );
      const portNode = createNode('port', portLabel, palette);
      portNode.position.copy(portPos);
      root.add(portNode);
      addTubeLink(root, centerPos, portPos, `开放 :${port.port}`, 'gold', palette, particles);

      port.visitors.forEach((v, vIdx) => {
        const fan = port.visitors.length <= 1 ? 0 : (vIdx - (port.visitors.length - 1) / 2) * 0.7;
        const outward = portPos.clone().setY(0).normalize();
        const tangent = new THREE.Vector3(-outward.z, 0, outward.x);
        const visitorPos = portPos
          .clone()
          .addScaledVector(outward, 4.1)
          .addScaledVector(tangent, fan * 2.7);
        visitorPos.y = 1.45 + Math.abs(fan) * 0.28;

        const blacklisted = highlightSet.has(v.ip);
        const visitorLabel = makeNodeLabel(
          {
            title: v.host || v.ip,
            subtitle: v.host ? v.ip : '访问源',
            badge: blacklisted ? '黑名单' : '源',
            badgeTone: blacklisted ? 'red' : 'cyan',
            kind: 'visitor',
          },
          palette,
        );
        const visitorNode = createNode('visitor', visitorLabel, palette);
        visitorNode.position.copy(visitorPos);
        root.add(visitorNode);
        addTubeLink(
          root,
          visitorPos,
          portPos,
          `→ :${port.port}`,
          blacklisted ? 'rose' : 'cyan',
          palette,
          particles,
        );
      });
    });

    const destinations = showDestinations ? (graph.destinations ?? []) : [];
    const destCount = destinations.length;
    destinations.forEach((d, dIdx) => {
      const angle =
        destCount === 1
          ? Math.PI * 0.15
          : (dIdx / destCount) * Math.PI * 2 + Math.PI / destCount;
      const destR = 9.4;
      const destPos = new THREE.Vector3(
        Math.cos(angle) * destR,
        -0.05 + (dIdx % 2) * 0.32,
        Math.sin(angle) * destR * 0.72,
      );

      const destTitle = d.host
        ? `${d.host}${d.port ? `:${d.port}` : ''}`
        : d.port
          ? `${d.ip}:${d.port}`
          : d.ip;
      const destLabel = makeNodeLabel(
        {
          title: destTitle,
          subtitle: d.host ? d.ip : '访问目的',
          badge: '目的',
          badgeTone: 'green',
          kind: 'destination',
        },
        palette,
      );
      const destNode = createNode('destination', destLabel, palette);
      destNode.position.copy(destPos);
      root.add(destNode);

      const edgeTarget = d.port ? `:${d.port}` : d.ip;
      addTubeLink(root, centerPos, destPos, `出站 ${edgeTarget}`, 'green', palette, particles);
    });

    const guide = new THREE.EllipseCurve(0, 0, portOrbitR, portOrbitR * 0.78, 0, Math.PI * 2, false, 0);
    const guidePts = guide.getPoints(128).map((p) => new THREE.Vector3(p.x, -0.28, p.y));
    root.add(
      new THREE.LineLoop(
        new THREE.BufferGeometry().setFromPoints(guidePts),
        new THREE.LineBasicMaterial({
          color: palette.orbit,
          transparent: true,
          opacity: isDark ? 0.35 : 0.4,
        }),
      ),
    );

    const composer = new EffectComposer(renderer);
    composer.addPass(new RenderPass(scene, camera));
    const bloom = new UnrealBloomPass(
      new THREE.Vector2(width, height),
      palette.bloomStrength,
      0.35,
      palette.bloomThreshold,
    );
    composer.addPass(bloom);

    let raf = 0;
    const clock = new THREE.Clock();
    const animate = () => {
      raf = requestAnimationFrame(animate);
      const t = clock.getElapsedTime();
      root.rotation.y = t * 0.018;
      for (const spark of particles) {
        const data = spark.userData as {
          curve: THREE.QuadraticBezierCurve3;
          offset: number;
          speed: number;
        };
        if (!data?.curve) continue;
        const u = (data.offset + t * data.speed) % 1;
        spark.position.copy(data.curve.getPoint(u));
      }
      controls.update();
      composer.render();
      labelRenderer.render(scene, camera);
    };
    animate();

    const onResize = () => {
      const w = mount.clientWidth;
      const h = mount.clientHeight;
      if (w <= 0 || h <= 0) return;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
      labelRenderer.setSize(w, h);
      composer.setSize(w, h);
      bloom.setSize(w, h);
    };
    window.addEventListener('resize', onResize);
    const resizeObserver =
      typeof ResizeObserver !== 'undefined' ? new ResizeObserver(() => onResize()) : null;
    resizeObserver?.observe(mount);
    requestAnimationFrame(onResize);

    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('resize', onResize);
      resizeObserver?.disconnect();
      controls.dispose();
      composer.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === mount) mount.removeChild(renderer.domElement);
      if (labelRenderer.domElement.parentNode === mount) mount.removeChild(labelRenderer.domElement);
      scene.traverse((obj) => {
        if (obj instanceof THREE.Mesh || obj instanceof THREE.Points || obj instanceof THREE.Line) {
          obj.geometry.dispose();
          const mat = obj.material as THREE.Material | THREE.Material[];
          if (Array.isArray(mat)) mat.forEach((m) => m.dispose());
          else mat.dispose();
        }
      });
    };
  }, [graph, showDestinations, highlightKey, isDark]);

  return (
    <div
      ref={mountRef}
      className={`relative w-full h-full min-h-0 overflow-hidden ${
        isDark
          ? 'rounded-none border-0 bg-[#0b1220]'
          : 'rounded-none border-0 bg-[#e8eef7]'
      } ${className}`}
      aria-label="资产端口访问关系三维图"
    />
  );
}
