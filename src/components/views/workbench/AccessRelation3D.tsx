import React, { useEffect, useRef } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { CSS2DObject, CSS2DRenderer } from 'three/addons/renderers/CSS2DRenderer.js';
import type { AccessAnalyzeGraph } from '../../../data/assetAccessGraph';

export type AccessRelation3DTheme = 'space' | 'grid';

interface AccessRelation3DProps {
  graph: AccessAnalyzeGraph;
  className?: string;
  /** 收敛场景仅展示被访问关系，不渲染访问目的 */
  showDestinations?: boolean;
  /** 高亮的访问源 IP（如已打黑名单） */
  highlightVisitorIps?: string[];
  /** space：深空；grid：灰色网格底（便于预览铺满效果） */
  theme?: AccessRelation3DTheme;
}

type NodeKind = 'center' | 'port' | 'visitor' | 'destination';

const BG_SPACE = 0x070712;
/** 灰色网格主题：中灰底，避免洗成近白 */
const BG_GRID = 0x8b93a1;
const GOLD = 0xf5c542;
const CYAN = 0x7dd3fc;
const GREEN = 0x6ee7b7;

function createGlowTexture() {
  const size = 128;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d')!;
  const grad = ctx.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
  grad.addColorStop(0, 'rgba(255,252,235,1)');
  grad.addColorStop(0.22, 'rgba(245,197,66,0.9)');
  grad.addColorStop(0.55, 'rgba(245,197,66,0.18)');
  grad.addColorStop(1, 'rgba(245,197,66,0)');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, size, size);
  const tex = new THREE.CanvasTexture(canvas);
  tex.needsUpdate = true;
  return tex;
}

function createStarfield(count = 700) {
  const positions = new Float32Array(count * 3);
  for (let i = 0; i < count; i++) {
    positions[i * 3] = (Math.random() - 0.5) * 90;
    positions[i * 3 + 1] = (Math.random() - 0.5) * 40;
    positions[i * 3 + 2] = (Math.random() - 0.5) * 90;
  }
  const geo = new THREE.BufferGeometry();
  geo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
  return new THREE.Points(
    geo,
    new THREE.PointsMaterial({
      color: 0xaab8d4,
      size: 0.04,
      transparent: true,
      opacity: 0.55,
      depthWrite: false,
    }),
  );
}

function createRing(radius: number, tube: number, opacity: number, color = GOLD) {
  const mesh = new THREE.Mesh(
    new THREE.TorusGeometry(radius, tube, 10, 80),
    new THREE.MeshBasicMaterial({
      color,
      transparent: true,
      opacity,
      depthWrite: false,
    }),
  );
  mesh.rotation.x = Math.PI / 2;
  return mesh;
}

function makeNodeLabel(opts: {
  title: string;
  subtitle?: string;
  badge?: string;
  badgeTone?: 'gold' | 'red' | 'cyan' | 'green';
  active?: boolean;
}) {
  const el = document.createElement('div');
  const badgeColor =
    opts.badgeTone === 'red'
      ? '#fb7185'
      : opts.badgeTone === 'cyan'
        ? '#7dd3fc'
        : opts.badgeTone === 'green'
          ? '#6ee7b7'
          : '#f5c542';
  el.innerHTML = `
    <div style="display:flex;align-items:flex-start;gap:6px;">
      <span style="margin-top:5px;width:7px;height:7px;border-radius:999px;background:#f5c542;box-shadow:0 0 6px rgba(245,197,66,.9);flex-shrink:0;"></span>
      <div style="min-width:0;">
        <div style="display:flex;align-items:center;gap:6px;">
          <span style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#f8efd0;">${opts.title}</span>
          ${
            opts.badge
              ? `<span style="font-size:10px;padding:1px 6px;border-radius:999px;border:1px solid ${badgeColor};color:${badgeColor};flex-shrink:0;">${opts.badge}</span>`
              : ''
          }
        </div>
        ${
          opts.subtitle
            ? `<div style="margin-top:2px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:10px;color:#94a3b8;">${opts.subtitle}</div>`
            : ''
        }
      </div>
    </div>
  `;
  el.style.cssText = [
    'padding:6px 10px',
    'border-radius:10px',
    'background:rgba(10,12,22,0.92)',
    `border:1px solid ${opts.active ? 'rgba(245,197,66,0.95)' : 'rgba(201,162,39,0.65)'}`,
    'box-shadow:0 0 12px rgba(245,197,66,0.18)',
    'white-space:nowrap',
    'pointer-events:none',
    'user-select:none',
  ].join(';');
  const obj = new CSS2DObject(el);
  obj.center.set(0.5, 1.25);
  return obj;
}

function makeEdgeLabel(text: string, tone: 'cyan' | 'green' = 'cyan') {
  const el = document.createElement('div');
  const color = tone === 'green' ? '#a7f3d0' : '#bae6fd';
  const border = tone === 'green' ? 'rgba(110,231,183,0.45)' : 'rgba(125,211,252,0.45)';
  el.innerHTML = `<span style="font-family:ui-monospace,Menlo,monospace;font-size:11px;color:${color};">${text}</span>`;
  el.style.cssText = `padding:4px 8px;border-radius:8px;background:rgba(10,18,28,0.85);border:1px solid ${border};white-space:nowrap;pointer-events:none;`;
  const obj = new CSS2DObject(el);
  obj.center.set(0.5, 0.5);
  return obj;
}

function createNode(kind: NodeKind, label: CSS2DObject) {
  const group = new THREE.Group();
  const coreR = kind === 'center' ? 0.2 : kind === 'port' ? 0.13 : 0.1;
  const coreColor =
    kind === 'destination' ? GREEN : kind === 'visitor' ? CYAN : 0xfff3c4;
  group.add(
    new THREE.Mesh(
      new THREE.SphereGeometry(coreR, 20, 20),
      new THREE.MeshBasicMaterial({ color: coreColor }),
    ),
  );

  const glow = new THREE.Sprite(
    new THREE.SpriteMaterial({
      map: createGlowTexture(),
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
      opacity: kind === 'center' ? 0.95 : 0.8,
    }),
  );
  const gs = kind === 'center' ? 2.8 : kind === 'port' ? 1.8 : 1.45;
  glow.scale.set(gs, gs, 1);
  group.add(glow);

  if (kind === 'center') {
    group.add(createRing(0.72, 0.018, 0.95));
    group.add(createRing(1.05, 0.012, 0.5));
  } else if (kind === 'destination') {
    group.add(createRing(0.46, 0.014, 0.9, GREEN));
  } else if (kind === 'visitor') {
    group.add(createRing(0.46, 0.014, 0.9, CYAN));
  } else {
    group.add(createRing(0.46, 0.014, 0.9));
  }

  const sparkCount = kind === 'center' ? 28 : 14;
  const sparkPos = new Float32Array(sparkCount * 3);
  for (let i = 0; i < sparkCount; i++) {
    const a = Math.random() * Math.PI * 2;
    const r = 0.25 + Math.random() * (kind === 'center' ? 0.9 : 0.55);
    sparkPos[i * 3] = Math.cos(a) * r;
    sparkPos[i * 3 + 1] = (Math.random() - 0.5) * 0.35;
    sparkPos[i * 3 + 2] = Math.sin(a) * r;
  }
  const sparkGeo = new THREE.BufferGeometry();
  sparkGeo.setAttribute('position', new THREE.BufferAttribute(sparkPos, 3));
  group.add(
    new THREE.Points(
      sparkGeo,
      new THREE.PointsMaterial({
        color: kind === 'visitor' ? CYAN : kind === 'destination' ? GREEN : GOLD,
        size: 0.045,
        transparent: true,
        opacity: 0.9,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
      }),
    ),
  );

  label.position.set(0, kind === 'center' ? 1.05 : 0.72, 0);
  group.add(label);
  return group;
}

/** 连线必须挂到与节点同一父节点，否则旋转后线点会错位 */
function addLink(
  parent: THREE.Object3D,
  from: THREE.Vector3,
  to: THREE.Vector3,
  labelText: string,
  tone: 'cyan' | 'green' | 'gold' = 'cyan',
) {
  const mid = from.clone().add(to).multiplyScalar(0.5);
  mid.y += 0.55;
  const curve = new THREE.QuadraticBezierCurve3(from, mid, to);
  const pts = curve.getPoints(36);
  const geo = new THREE.BufferGeometry().setFromPoints(pts);
  const color = tone === 'green' ? GREEN : tone === 'gold' ? GOLD : CYAN;
  const line = new THREE.Line(
    geo,
    new THREE.LineBasicMaterial({
      color,
      transparent: true,
      opacity: 0.85,
    }),
  );
  parent.add(line);

  const edgeLabel = makeEdgeLabel(labelText, tone === 'green' ? 'green' : 'cyan');
  const labelAnchor = new THREE.Object3D();
  const labelPos = curve.getPoint(0.5);
  labelPos.y += 0.08;
  labelAnchor.position.copy(labelPos);
  labelAnchor.add(edgeLabel);
  parent.add(labelAnchor);
}

export function AccessRelation3D({
  graph,
  className = '',
  showDestinations = true,
  highlightVisitorIps = [],
  theme = 'space',
}: AccessRelation3DProps) {
  const mountRef = useRef<HTMLDivElement>(null);
  const highlightKey = highlightVisitorIps.slice().sort().join('|');
  const isGrid = theme === 'grid';

  useEffect(() => {
    const mount = mountRef.current;
    if (!mount) return;
    const highlightSet = new Set(highlightVisitorIps);

    const width = mount.clientWidth || 960;
    const height = mount.clientHeight || 560;

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(isGrid ? BG_GRID : BG_SPACE);

    const camera = new THREE.PerspectiveCamera(40, width / height, 0.1, 200);
    camera.position.set(0, 11, 17);

    const renderer = new THREE.WebGLRenderer({ antialias: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
    renderer.setSize(width, height);
    renderer.toneMapping = THREE.NoToneMapping;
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
    controls.minDistance = 8;
    controls.maxDistance = 36;
    controls.maxPolarAngle = Math.PI * 0.48;
    controls.target.set(0, 0.4, 0);

    scene.add(new THREE.AmbientLight(0xffffff, isGrid ? 0.55 : 0.45));
    const light = new THREE.PointLight(isGrid ? 0xe8edf5 : 0xffe08a, isGrid ? 0.42 : 1.1, 50);
    light.position.set(0, 4, 0);
    scene.add(light);

    if (isGrid) {
      const grid = new THREE.GridHelper(48, 48, 0x5b6574, 0x6f7888);
      grid.position.y = -0.55;
      const gridMats = Array.isArray(grid.material) ? grid.material : [grid.material];
      gridMats.forEach((mat) => {
        mat.transparent = true;
        mat.opacity = 0.9;
      });
      scene.add(grid);
    } else {
      scene.add(createStarfield());
    }

    const root = new THREE.Group();
    scene.add(root);

    const centerPos = new THREE.Vector3(0, 0.5, 0);
    const centerLabel = makeNodeLabel({
      title: graph.hostname || graph.ip,
      subtitle: graph.hostname ? graph.ip : undefined,
      badge: String(graph.ports.length),
      badgeTone: 'gold',
      active: true,
    });
    const centerNode = createNode('center', centerLabel);
    centerNode.position.copy(centerPos);
    root.add(centerNode);

    const portCount = Math.max(graph.ports.length, 1);
    const portOrbitR = 5.8;

    // 端口环绕资产；访问源挂在对应端口外侧
    graph.ports.forEach((port, idx) => {
      const angle = (idx / portCount) * Math.PI * 2 - Math.PI / 2;
      const portPos = new THREE.Vector3(
        Math.cos(angle) * portOrbitR,
        0.55,
        Math.sin(angle) * portOrbitR * 0.78,
      );

      const portLabel = makeNodeLabel({
        title: `${port.port} · ${port.service}`,
        badge: port.highRisk ? '高危' : String(port.visitors.length),
        badgeTone: port.highRisk ? 'red' : 'gold',
      });
      const portNode = createNode('port', portLabel);
      portNode.position.copy(portPos);
      root.add(portNode);
      addLink(root, centerPos, portPos, `→ :${port.port}`, 'gold');

      port.visitors.forEach((v, vIdx) => {
        const fan = port.visitors.length <= 1 ? 0 : (vIdx - (port.visitors.length - 1) / 2) * 0.7;
        const outward = portPos.clone().setY(0).normalize();
        const tangent = new THREE.Vector3(-outward.z, 0, outward.x);
        const visitorPos = portPos
          .clone()
          .addScaledVector(outward, 4.2)
          .addScaledVector(tangent, fan * 2.8);
        visitorPos.y = 1.6 + Math.abs(fan) * 0.25;

        const blacklisted = highlightSet.has(v.ip);
        const visitorLabel = makeNodeLabel({
          title: v.host || v.ip,
          subtitle: v.host ? v.ip : undefined,
          badge: blacklisted ? '黑名单' : '源',
          badgeTone: blacklisted ? 'red' : 'cyan',
        });
        const visitorNode = createNode('visitor', visitorLabel);
        visitorNode.position.copy(visitorPos);
        root.add(visitorNode);
        addLink(root, visitorPos, portPos, `${v.ip} → :${port.port}`, 'cyan');
      });
    });

    // 访问目的：资产维度，直接从中心连出（不挂在端口下）
    const destinations = showDestinations ? graph.destinations ?? [] : [];
    const destCount = destinations.length;
    destinations.forEach((d, dIdx) => {
      const angle =
        destCount === 1
          ? Math.PI * 0.15
          : (dIdx / destCount) * Math.PI * 2 + Math.PI / destCount;
      const destR = 9.6;
      const destPos = new THREE.Vector3(
        Math.cos(angle) * destR,
        -0.15 + (dIdx % 2) * 0.35,
        Math.sin(angle) * destR * 0.72,
      );

      const destTitle = d.host
        ? `${d.host}${d.port ? `:${d.port}` : ''}`
        : d.port
          ? `${d.ip}:${d.port}`
          : d.ip;
      const destLabel = makeNodeLabel({
        title: destTitle,
        subtitle: d.host ? d.ip : undefined,
        badge: '目的',
        badgeTone: 'green',
      });
      const destNode = createNode('destination', destLabel);
      destNode.position.copy(destPos);
      root.add(destNode);

      const edgeTarget = d.port ? `${d.ip}:${d.port}` : d.ip;
      addLink(root, centerPos, destPos, `${graph.ip} → ${edgeTarget}`, 'green');
    });

    const guide = new THREE.EllipseCurve(0, 0, portOrbitR, portOrbitR * 0.78, 0, Math.PI * 2, false, 0);
    const guidePts = guide.getPoints(120).map((p) => new THREE.Vector3(p.x, -0.35, p.y));
    root.add(
      new THREE.LineLoop(
        new THREE.BufferGeometry().setFromPoints(guidePts),
        new THREE.LineBasicMaterial({
          color: isGrid ? 0x8b93a3 : 0x6b5420,
          transparent: true,
          opacity: isGrid ? 0.45 : 0.25,
        }),
      ),
    );

    const composer = new EffectComposer(renderer);
    composer.addPass(new RenderPass(scene, camera));
    const bloom = new UnrealBloomPass(
      new THREE.Vector2(width, height),
      isGrid ? 0.12 : 0.42,
      0.3,
      isGrid ? 0.7 : 0.55,
    );
    composer.addPass(bloom);

    let raf = 0;
    const clock = new THREE.Clock();
    const animate = () => {
      raf = requestAnimationFrame(animate);
      const t = clock.getElapsedTime();
      // 整体轻转：节点与连线同属 root，不会错位
      root.rotation.y = t * 0.025;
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
    // 首帧确保铺满容器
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
  }, [graph, showDestinations, highlightKey, isGrid]);

  return (
    <div
      ref={mountRef}
      className={`relative w-full h-full min-h-0 overflow-hidden ${
        isGrid
          ? 'rounded-none border-0 bg-[#8b93a1]'
          : 'min-h-[560px] rounded-xl border border-[#2c2416] bg-[#070712]'
      } ${className}`}
      aria-label="资产端口访问关系三维图"
    />
  );
}
