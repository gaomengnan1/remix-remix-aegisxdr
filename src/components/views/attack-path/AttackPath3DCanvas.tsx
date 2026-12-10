import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { CSS2DRenderer } from 'three/addons/renderers/CSS2DRenderer.js';
import {
  ArrowRight,
  ChevronDown,
  ChevronUp,
  Compass,
  Hand,
  Maximize2,
  MousePointerClick,
  RotateCcw,
  ShieldBan,
  Waypoints,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { useReducedMotion } from 'motion/react';
import type { SanitizedAttackGraph } from '../../../utils/attackPathBuilder';
import {
  computeAttackPathLRLayout,
  type PositionedAttackNode,
  type RoutedAttackEdge,
} from './attackPathLayout';
import {
  createAttackEdge3D,
  createAttackNode3D,
  createSeamlessStageFloor,
  disposeThreeObjectTree,
  getAttackPathPalette,
  NODE_TYPE_COLORS,
  type BuiltEdgeVisual,
  type BuiltNodeVisual,
  type ScalableLabelHandle,
} from './attackPathNodes3D';

export type SelectedAttackElement =
  | { kind: 'node'; node: PositionedAttackNode }
  | { kind: 'edge'; edge: RoutedAttackEdge }
  | null;

interface AttackPath3DCanvasProps {
  graph: SanitizedAttackGraph;
  dstIp: string;
  selectedElement: SelectedAttackElement;
  onSelectElement: (item: SelectedAttackElement) => void;
}

function detectSoftwareWebGL(gl: WebGLRenderingContext | WebGL2RenderingContext): boolean {
  try {
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    if (!ext) return false;
    const rendererStr = String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '');
    return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(rendererStr);
  } catch {
    return false;
  }
}

export function AttackPath3DCanvas({
  graph,
  dstIp,
  selectedElement,
  onSelectElement,
}: AttackPath3DCanvasProps) {
  const mountRef = useRef<HTMLDivElement>(null);
  const prefersReducedMotion = Boolean(useReducedMotion());

  const [isDark, setIsDark] = useState<boolean>(() =>
    typeof document !== 'undefined' ? document.documentElement.classList.contains('dark') : false
  );
  const [dragMode, setDragMode] = useState<'orbit' | 'pan'>('orbit');
  const [dockExpanded, setDockExpanded] = useState<boolean>(true);
  const [webglError, setWebglError] = useState<string | null>(null);

  const controlsRef = useRef<OrbitControls | null>(null);
  const cameraRef = useRef<THREE.PerspectiveCamera | null>(null);
  const requestRenderRef = useRef<() => void>(() => {});
  const syncSelectionRef = useRef<(sel: SelectedAttackElement) => void>(() => {});
  const selectedRef = useRef<SelectedAttackElement>(selectedElement);
  selectedRef.current = selectedElement;
  const onSelectRef = useRef(onSelectElement);
  onSelectRef.current = onSelectElement;

  const layout = useMemo(() => computeAttackPathLRLayout(graph), [graph]);

  const edgeStats = useMemo(() => {
    let rejectedCount = 0;
    let lateralCount = 0;
    for (const e of layout.edges) {
      if (e.kind === 'rejected') rejectedCount += 1;
      else if (e.kind === 'lateral_ip') lateralCount += 1;
    }
    return { rejectedCount, lateralCount };
  }, [layout.edges]);

  const selectedNodeNeighborStats = useMemo(() => {
    if (selectedElement?.kind !== 'node') return null;
    const id = selectedElement.node.id;
    let inbound = 0;
    let outbound = 0;
    let blockedInbound = 0;
    for (const e of layout.edges) {
      if (e.target === id) {
        inbound += 1;
        if (e.kind === 'rejected') blockedInbound += 1;
      }
      if (e.source === id) outbound += 1;
    }
    return { inbound, outbound, blockedInbound };
  }, [layout.edges, selectedElement]);

  // 同步宿主明暗主题
  useEffect(() => {
    if (typeof document === 'undefined') return;
    const sync = () => setIsDark(document.documentElement.classList.contains('dark'));
    sync();
    const observer = new MutationObserver(sync);
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['class'],
    });
    return () => observer.disconnect();
  }, []);

  // 切换拖拽模式（3D 旋转 / 画布平移）
  useEffect(() => {
    const controls = controlsRef.current;
    if (!controls) return;
    if (dragMode === 'pan') {
      controls.mouseButtons = {
        LEFT: THREE.MOUSE.PAN,
        MIDDLE: THREE.MOUSE.DOLLY,
        RIGHT: THREE.MOUSE.ROTATE,
      };
    } else {
      controls.mouseButtons = {
        LEFT: THREE.MOUSE.ROTATE,
        MIDDLE: THREE.MOUSE.DOLLY,
        RIGHT: THREE.MOUSE.PAN,
      };
    }
  }, [dragMode]);

  const computeFramedDistance = useCallback(
    (camera: THREE.PerspectiveCamera, width: number, height: number) => {
      const aspect = Math.max(0.65, width / Math.max(1, height));
      const vFovRad = THREE.MathUtils.degToRad(camera.fov);
      const hFovRad = 2 * Math.atan(Math.tan(vFovRad / 2) * aspect);
      const distForX = (layout.bounds.spanX * 0.51) / Math.tan(hFovRad / 2);
      const distForZ = (layout.bounds.spanZ * 0.62) / Math.tan(vFovRad / 2);
      return THREE.MathUtils.clamp(Math.max(distForX, distForZ, 10), 10, 38);
    },
    [layout]
  );

  const fitView = useCallback(() => {
    const camera = cameraRef.current;
    const controls = controlsRef.current;
    const mount = mountRef.current;
    if (!camera || !controls || !mount) return;

    const dist = computeFramedDistance(camera, mount.clientWidth || 960, mount.clientHeight || 520);
    const center = layout.bounds.center;
    controls.target.set(center.x, 0.36, center.z + 0.15);
    camera.position.set(center.x, dist * 0.64, center.z + dist * 0.77);
    camera.lookAt(controls.target);
    controls.update();
    requestRenderRef.current();
  }, [computeFramedDistance, layout]);

  const zoomStep = useCallback((factor: number) => {
    const camera = cameraRef.current;
    const controls = controlsRef.current;
    if (!camera || !controls) return;
    const offset = camera.position.clone().sub(controls.target);
    const len = offset.length();
    const nextLen = THREE.MathUtils.clamp(len * factor, controls.minDistance, controls.maxDistance);
    offset.setLength(nextLen);
    camera.position.copy(controls.target).add(offset);
    controls.update();
    requestRenderRef.current();
  }, []);

  // 主 Three.js 场景生命周期：打开建图、关闭彻底销毁
  useEffect(() => {
    const mount = mountRef.current;
    if (!mount) return;

    setWebglError(null);
    const palette = getAttackPathPalette(isDark);
    const width = Math.max(320, mount.clientWidth || 960);
    const height = Math.max(240, mount.clientHeight || 520);

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: true,
        alpha: false,
        powerPreference: 'high-performance',
      });
    } catch {
      setWebglError('当前浏览器环境暂不支持 WebGL 三维加速渲染。');
      return;
    }

    const gl = renderer.getContext();
    const isSoftwareGl = detectSoftwareWebGL(gl);
    const maxAnisotropy = renderer.capabilities.getMaxAnisotropy();

    renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height);
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = isDark ? 1.08 : 0.94;
    renderer.shadowMap.enabled = !isSoftwareGl;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    renderer.domElement.style.display = 'block';
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';
    mount.appendChild(renderer.domElement);

    const labelRenderer = new CSS2DRenderer();
    labelRenderer.setSize(width, height);
    labelRenderer.domElement.style.position = 'absolute';
    labelRenderer.domElement.style.inset = '0';
    labelRenderer.domElement.style.pointerEvents = 'none';
    labelRenderer.domElement.style.overflow = 'hidden';
    mount.appendChild(labelRenderer.domElement);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(palette.bg);

    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    const roomEnv = new RoomEnvironment();
    const envRT = pmremGenerator.fromScene(roomEnv, 0.04);
    scene.environment = envRT.texture;
    roomEnv.dispose();
    pmremGenerator.dispose();

    const camera = new THREE.PerspectiveCamera(34, width / height, 0.2, 180);
    cameraRef.current = camera;

    const controls = new OrbitControls(camera, renderer.domElement);
    controlsRef.current = controls;
    controls.enableDamping = !isSoftwareGl;
    controls.dampingFactor = 0.07;
    controls.enableRotate = true;
    controls.enablePan = true;
    controls.enableZoom = true;
    controls.screenSpacePanning = true;
    controls.minDistance = 6.5;
    controls.maxDistance = 64;
    controls.minPolarAngle = Math.PI * 0.1;
    controls.maxPolarAngle = Math.PI * 0.45;
    if (dragMode === 'pan') {
      controls.mouseButtons = {
        LEFT: THREE.MOUSE.PAN,
        MIDDLE: THREE.MOUSE.DOLLY,
        RIGHT: THREE.MOUSE.ROTATE,
      };
    }

    // 三点式 Studio 灯光（浅色模式下保持适中照射强度，确保色彩浓郁不发灰白）
    scene.add(
      new THREE.HemisphereLight(
        isDark ? 0xdbeafe : 0xffffff,
        palette.floor,
        isDark ? 0.56 : 0.48
      )
    );

    const keyLight = new THREE.DirectionalLight(0xfff8ee, isDark ? 1.38 : 0.96);
    keyLight.position.set(8, 16, 12);
    if (!isSoftwareGl) {
      keyLight.castShadow = true;
      keyLight.shadow.mapSize.set(1024, 1024);
      keyLight.shadow.camera.near = 2;
      keyLight.shadow.camera.far = 52;
      const d = Math.max(16, layout.bounds.spanX * 0.65);
      keyLight.shadow.camera.left = -d;
      keyLight.shadow.camera.right = d;
      keyLight.shadow.camera.top = d;
      keyLight.shadow.camera.bottom = -d;
      keyLight.shadow.bias = -0.0004;
    }
    scene.add(keyLight);

    const fillLight = new THREE.DirectionalLight(0x7dd3fc, isDark ? 0.52 : 0.24);
    fillLight.position.set(-12, 8, -8);
    scene.add(fillLight);

    const rimLight = new THREE.DirectionalLight(0xa78bfa, isDark ? 0.42 : 0.18);
    rimLight.position.set(0, 6, -14);
    scene.add(rimLight);

    // 无缝径向渐隐舞台地面（无硬切矩形边缘）
    const floorRadius = Math.max(46, layout.bounds.spanX * 1.15);
    const floorMesh = createSeamlessStageFloor(palette, maxAnisotropy, floorRadius);
    floorMesh.position.set(layout.bounds.center.x, -0.005, layout.bounds.center.z);
    scene.add(floorMesh);

    const graphRoot = new THREE.Group();
    scene.add(graphRoot);

    const nodeVisuals = new Map<string, BuiltNodeVisual>();
    const edgeVisuals: BuiltEdgeVisual[] = [];
    const pickTargets: THREE.Object3D[] = [];
    const labelHandles: ScalableLabelHandle[] = [];

    for (const node of layout.nodes) {
      const built = createAttackNode3D(node, palette, maxAnisotropy);
      graphRoot.add(built.group);
      nodeVisuals.set(node.id, built);
      pickTargets.push(built.hitMesh);
      labelHandles.push(built.labelHandle);
    }

    for (const edge of layout.edges) {
      const builtEdge = createAttackEdge3D(edge, palette);
      graphRoot.add(builtEdge.group);
      edgeVisuals.push(builtEdge);
      if (builtEdge.hitTarget) {
        pickTargets.push(builtEdge.hitTarget);
      }
      if (builtEdge.labelHandle) {
        labelHandles.push(builtEdge.labelHandle);
      }
    }

    let baseFitDist = computeFramedDistance(camera, width, height);

    const applyFitView = () => {
      const w = Math.max(320, mount.clientWidth || width);
      const h = Math.max(240, mount.clientHeight || height);
      const dist = computeFramedDistance(camera, w, h);
      baseFitDist = dist;
      const c = layout.bounds.center;
      controls.target.set(c.x, 0.36, c.z + 0.15);
      camera.position.set(c.x, dist * 0.64, c.z + dist * 0.77);
      camera.lookAt(controls.target);
      controls.update();
    };
    applyFitView();

    const raycaster = new THREE.Raycaster();
    const pointerNdc = new THREE.Vector2();
    const tempPoint = new THREE.Vector3();
    let hoveredId: string | null = null;
    let pointerDownPos = { x: 0, y: 0 };
    let isContextLost = false;
    let rafId = 0;
    let renderScheduled = false;

    const updateSelectionHighlights = (selected: SelectedAttackElement, hoverKey: string | null) => {
      nodeVisuals.forEach((vis, id) => {
        const isSelected = selected?.kind === 'node' && selected.node.id === id;
        const isHovered = hoverKey === `node:${id}`;
        const isTarget = vis.hitMesh.userData?.node?.isTargetIp;
        const ringMat = vis.selectionRing.material as THREE.MeshBasicMaterial;
        ringMat.opacity = isSelected ? 0.96 : isHovered ? 0.72 : isTarget ? 0.65 : 0;
        const targetScale = isSelected ? 1.12 : isHovered ? 1.07 : 1.0;
        vis.sculpture.scale.setScalar(targetScale);
        vis.sculpture.position.y = isSelected ? 0.08 : isHovered ? 0.04 : 0;
      });
    };

    const renderNow = () => {
      if (isContextLost) return;
      for (let i = 0; i < labelHandles.length; i++) {
        const lh = labelHandles[i];
        const camDist = camera.position.distanceTo(lh.worldAnchor);
        const s = THREE.MathUtils.clamp((baseFitDist * 0.84) / Math.max(4, camDist), 0.46, 1.0);
        if (Math.abs(s - lh.lastScale) > 0.008) {
          lh.lastScale = s;
          lh.scaleInner.style.transform = `scale(${s.toFixed(3)})`;
        }
      }
      renderer.render(scene, camera);
      labelRenderer.render(scene, camera);
    };

    const requestRender = () => {
      if (renderScheduled || isContextLost) return;
      renderScheduled = true;
      requestAnimationFrame(() => {
        renderScheduled = false;
        renderNow();
      });
    };
    requestRenderRef.current = requestRender;
    syncSelectionRef.current = (sel: SelectedAttackElement) => {
      updateSelectionHighlights(sel, hoveredId);
      if (!animateContinuous) requestRender();
    };

    const animateContinuous = !isSoftwareGl && !prefersReducedMotion;
    const clock = new THREE.Clock();

    const tick = () => {
      if (isContextLost) return;
      const elapsed = clock.getElapsedTime();

      for (let i = 0; i < edgeVisuals.length; i++) {
        const ev = edgeVisuals[i];
        if (ev.pulseMesh) {
          const u = ((elapsed * 0.34 + i * 0.19) % 1 + 1) % 1;
          ev.edge.curve.getPointAt(u, tempPoint);
          ev.pulseMesh.position.copy(tempPoint);
        }
      }

      controls.update();
      renderNow();
      rafId = requestAnimationFrame(tick);
    };

    if (animateContinuous) {
      rafId = requestAnimationFrame(tick);
    } else {
      renderNow();
    }

    const onControlsChange = () => {
      if (!animateContinuous) requestRender();
    };
    controls.addEventListener('change', onControlsChange);

    const updatePointer = (ev: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointerNdc.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
      pointerNdc.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
    };

    const pickAtPointer = (): SelectedAttackElement => {
      raycaster.setFromCamera(pointerNdc, camera);
      const hits = raycaster.intersectObjects(pickTargets, false);
      if (hits.length === 0) return null;
      const ud = hits[0].object.userData as {
        pickKind?: 'node' | 'edge';
        node?: PositionedAttackNode;
        edge?: RoutedAttackEdge;
      };
      if (ud.pickKind === 'node' && ud.node) {
        return { kind: 'node', node: ud.node };
      }
      if (ud.pickKind === 'edge' && ud.edge) {
        return { kind: 'edge', edge: ud.edge };
      }
      return null;
    };

    const onPointerDown = (ev: PointerEvent) => {
      pointerDownPos = { x: ev.clientX, y: ev.clientY };
    };

    const onPointerMove = (ev: PointerEvent) => {
      updatePointer(ev);
      const hit = pickAtPointer();
      const nextKey =
        hit?.kind === 'node'
          ? `node:${hit.node.id}`
          : hit?.kind === 'edge'
          ? `edge:${hit.edge.id}`
          : null;
      if (nextKey !== hoveredId) {
        hoveredId = nextKey;
        renderer.domElement.style.cursor = hit ? 'pointer' : dragMode === 'pan' ? 'grab' : 'default';
        updateSelectionHighlights(selectedRef.current, hoveredId);
        if (!animateContinuous) requestRender();
      }
    };

    const onPointerUp = (ev: PointerEvent) => {
      const dist = Math.hypot(ev.clientX - pointerDownPos.x, ev.clientY - pointerDownPos.y);
      if (dist > 6) return;
      updatePointer(ev);
      const hit = pickAtPointer();
      onSelectRef.current(hit);
      updateSelectionHighlights(hit, hoveredId);
      if (!animateContinuous) requestRender();
    };

    const onDoubleClick = () => {
      applyFitView();
      if (!animateContinuous) requestRender();
    };

    const onContextLost = (ev: Event) => {
      ev.preventDefault();
      isContextLost = true;
      cancelAnimationFrame(rafId);
      setWebglError('WebGL 上下文已暂停，正在等待恢复或请点击重置视图。');
    };

    const onContextRestored = () => {
      isContextLost = false;
      setWebglError(null);
      if (animateContinuous) {
        rafId = requestAnimationFrame(tick);
      } else {
        requestRender();
      }
    };

    const canvasEl = renderer.domElement;
    canvasEl.addEventListener('pointerdown', onPointerDown);
    canvasEl.addEventListener('pointermove', onPointerMove);
    canvasEl.addEventListener('pointerup', onPointerUp);
    canvasEl.addEventListener('dblclick', onDoubleClick);
    canvasEl.addEventListener('webglcontextlost', onContextLost);
    canvasEl.addEventListener('webglcontextrestored', onContextRestored);

    const handleResize = () => {
      const w = mount.clientWidth;
      const h = mount.clientHeight;
      if (w <= 0 || h <= 0) return;
      baseFitDist = computeFramedDistance(camera, w, h);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
      labelRenderer.setSize(w, h);
      if (!animateContinuous) requestRender();
    };
    const resizeObserver =
      typeof ResizeObserver !== 'undefined' ? new ResizeObserver(handleResize) : null;
    resizeObserver?.observe(mount);
    window.addEventListener('resize', handleResize);

    updateSelectionHighlights(selectedRef.current, null);

    return () => {
      cancelAnimationFrame(rafId);
      requestRenderRef.current = () => {};
      syncSelectionRef.current = () => {};
      window.removeEventListener('resize', handleResize);
      resizeObserver?.disconnect();
      controls.removeEventListener('change', onControlsChange);
      canvasEl.removeEventListener('pointerdown', onPointerDown);
      canvasEl.removeEventListener('pointermove', onPointerMove);
      canvasEl.removeEventListener('pointerup', onPointerUp);
      canvasEl.removeEventListener('dblclick', onDoubleClick);
      canvasEl.removeEventListener('webglcontextlost', onContextLost);
      canvasEl.removeEventListener('webglcontextrestored', onContextRestored);

      controls.dispose();
      controlsRef.current = null;
      cameraRef.current = null;

      disposeThreeObjectTree(scene);
      envRT.dispose();
      renderer.dispose();

      if (canvasEl.parentNode === mount) {
        mount.removeChild(canvasEl);
      }
      if (labelRenderer.domElement.parentNode === mount) {
        mount.removeChild(labelRenderer.domElement);
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [layout, isDark, prefersReducedMotion]);

  useEffect(() => {
    syncSelectionRef.current(selectedElement);
  }, [selectedElement]);

  const presentTypes = useMemo(() => {
    const seen = new Set(layout.nodes.map((n) => n.nodeType));
    const ordered: Array<keyof typeof NODE_TYPE_COLORS> = [
      '攻击者',
      '互联网',
      '边界防火墙',
      '区域',
      'IP',
      '端口',
      '漏洞',
      '未知类型',
    ];
    return ordered.filter((t) => seen.has(t));
  }, [layout.nodes]);

  return (
    <div className="relative w-full h-full min-h-[420px] overflow-hidden select-none bg-[#f1f5fa] dark:bg-[#090f1d]">
      {/* 独立 WebGL 三维画布挂载层 */}
      <div
        ref={mountRef}
        className="relative w-full h-full"
        aria-label={`目的资产 ${dstIp} 三维攻击路径拓扑画布`}
      />

      {/* WebGL 不可用/上下文丢失降级提示 */}
      {webglError && (
        <div className="absolute inset-0 z-20 flex items-center justify-center p-6 bg-slate-100/95 dark:bg-[#090f1d]/95">
          <div className="max-w-sm rounded-2xl border border-slate-200 dark:border-white/10 bg-white dark:bg-slate-900 px-5 py-4 text-center shadow-lg">
            <p className="text-sm font-semibold text-slate-900 dark:text-white">三维画布渲染受限</p>
            <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
              {webglError}
            </p>
          </div>
        </div>
      )}

      {/* 顶部左上：态势摘要条 + 右上：视图操作条 */}
      <div className="pointer-events-none absolute top-3 left-3 right-3 z-10 flex flex-wrap items-center justify-between gap-2">
        <div className="pointer-events-auto inline-flex flex-wrap items-center gap-2.5 rounded-xl border border-slate-200/90 dark:border-white/12 bg-white/95 dark:bg-[#0f172a]/95 px-3.5 py-1.5 text-[11.5px] text-slate-600 dark:text-slate-300 shadow-sm">
          <span className="inline-flex items-center gap-1 font-semibold text-violet-700 dark:text-violet-300">
            <span>攻击渗透方向</span>
            <ArrowRight className="w-3 h-3" />
          </span>
          <span className="h-3 w-px bg-slate-200 dark:bg-white/12" />
          <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">
            {layout.nodes.length} 节点 · {layout.edges.length} 链路
          </span>
          {edgeStats.lateralCount > 0 && (
            <>
              <span className="h-3 w-px bg-slate-200 dark:bg-white/12" />
              <span className="inline-flex items-center gap-1 text-sky-700 dark:text-sky-300 font-medium tabular-nums">
                <Waypoints className="w-3 h-3" />
                <span>路径分析 {edgeStats.lateralCount}</span>
              </span>
            </>
          )}
          {edgeStats.rejectedCount > 0 && (
            <>
              <span className="h-3 w-px bg-slate-200 dark:bg-white/12" />
              <span className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400 font-medium tabular-nums">
                <ShieldBan className="w-3 h-3" />
                <span>策略阻断 {edgeStats.rejectedCount}</span>
              </span>
            </>
          )}
        </div>

        <div className="pointer-events-auto flex items-center gap-1 rounded-xl border border-slate-200/90 dark:border-white/12 bg-white/95 dark:bg-[#0f172a]/95 p-1 shadow-sm">
          <button
            type="button"
            onClick={() => setDragMode((m) => (m === 'orbit' ? 'pan' : 'orbit'))}
            title={
              dragMode === 'orbit'
                ? '当前左键旋转视角，点击切换为拖动画布'
                : '当前左键拖动画布，点击切换为旋转视角'
            }
            className="inline-flex items-center gap-1.5 h-7 px-2.5 rounded-lg text-[11.5px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-white/10 transition-colors whitespace-nowrap"
          >
            {dragMode === 'pan' ? (
              <>
                <Hand className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300" />
                <span>拖动画布</span>
              </>
            ) : (
              <>
                <Compass className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300" />
                <span>3D 旋转</span>
              </>
            )}
          </button>
          <div className="w-px h-4 bg-slate-200 dark:bg-white/10" />
          <button
            type="button"
            onClick={() => zoomStep(0.84)}
            aria-label="放大视图"
            title="放大"
            className="inline-flex items-center justify-center w-7 h-7 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/10 transition-colors"
          >
            <ZoomIn className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => zoomStep(1.18)}
            aria-label="缩小视图"
            title="缩小"
            className="inline-flex items-center justify-center w-7 h-7 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/10 transition-colors"
          >
            <ZoomOut className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={fitView}
            title="适配全图视野"
            className="inline-flex items-center gap-1 h-7 px-2.5 rounded-lg text-[11.5px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-white/10 transition-colors whitespace-nowrap"
          >
            <Maximize2 className="w-3.5 h-3.5 text-slate-500 dark:text-slate-400" />
            <span>适配视图</span>
          </button>
          <button
            type="button"
            onClick={() => {
              onSelectElement(null);
              fitView();
            }}
            aria-label="重置选中与视角"
            title="重置视角"
            className="inline-flex items-center justify-center w-7 h-7 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/10 transition-colors"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* 底部统一可折叠 HUD 浮窗：结构化选中描述卡 + 节点/边图例 */}
      <div className="pointer-events-none absolute bottom-3 left-3 right-3 z-10 flex flex-col items-stretch gap-2">
        {selectedElement && (
          <div className="pointer-events-auto self-start max-w-xl rounded-xl border border-slate-200/95 dark:border-white/14 bg-white/95 dark:bg-[#0f172a]/95 px-4 py-3 shadow-md">
            {selectedElement.kind === 'node' ? (() => {
              const meta =
                NODE_TYPE_COLORS[selectedElement.node.nodeType] ?? NODE_TYPE_COLORS['未知类型'];
              return (
                <div className="flex items-start justify-between gap-4">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className="inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-semibold"
                        style={{
                          backgroundColor: isDark ? meta.softBgDarkHex : meta.softBgHex,
                          color: isDark ? meta.darkHex : meta.hex,
                        }}
                      >
                        {meta.label}
                      </span>
                      <span className="font-mono text-[13px] font-semibold text-slate-900 dark:text-white break-all">
                        {selectedElement.node.name}
                      </span>
                      {selectedElement.node.isTargetIp && (
                        <span className="rounded-md bg-violet-500/12 px-1.5 py-0.5 text-[10.5px] font-semibold text-violet-700 dark:text-violet-300">
                          当前目的资产
                        </span>
                      )}
                    </div>
                    <p className="text-[11.5px] text-slate-600 dark:text-slate-300 leading-relaxed">
                      {meta.roleDesc}
                    </p>
                    {selectedNodeNeighborStats && (
                      <div className="pt-0.5 flex flex-wrap items-center gap-3 text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                        <span>上游入边 {selectedNodeNeighborStats.inbound} 条</span>
                        <span>·</span>
                        <span>下游出边 {selectedNodeNeighborStats.outbound} 条</span>
                        {selectedNodeNeighborStats.blockedInbound > 0 && (
                          <>
                            <span>·</span>
                            <span className="text-rose-600 dark:text-rose-400">
                              含阻断规则 {selectedNodeNeighborStats.blockedInbound} 条
                            </span>
                          </>
                        )}
                      </div>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => onSelectElement(null)}
                    aria-label="关闭节点详情"
                    className="p-1 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-white/10 shrink-0"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              );
            })() : (
              <div className="flex items-start justify-between gap-4">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`inline-flex items-center rounded-md px-2 py-0.5 text-[11px] font-semibold ${
                        selectedElement.edge.kind === 'rejected'
                          ? 'bg-rose-500/12 text-rose-600 dark:text-rose-400'
                          : selectedElement.edge.kind === 'lateral_ip'
                          ? 'bg-sky-500/12 text-sky-700 dark:text-sky-300'
                          : 'bg-slate-200/80 dark:bg-white/10 text-slate-700 dark:text-slate-200'
                      }`}
                    >
                      {selectedElement.edge.kind === 'rejected'
                        ? '✕ 策略拒绝'
                        : selectedElement.edge.kind === 'lateral_ip'
                        ? 'IP → IP 路径分析'
                        : '可达连通链路'}
                    </span>
                    <span className="font-mono text-xs font-semibold text-slate-900 dark:text-white">
                      {selectedElement.edge.sourceNode.name} → {selectedElement.edge.targetNode.name}
                    </span>
                  </div>
                  <p className="text-[11.5px] text-slate-600 dark:text-slate-300 leading-relaxed">
                    {selectedElement.edge.kind === 'rejected'
                      ? '命中边界访问控制或主机微隔离拒绝策略（action = 拒绝），当前攻击链路在此处被拦截阻断。'
                      : selectedElement.edge.kind === 'lateral_ip'
                      ? '源 IP 与目标 IP 之间存在东西向可达路径，此处已预留跨 IP 横向路径下钻分析入口。'
                      : '当前拓扑层级之间存在默认可达连通关系，攻击流向沿箭头方向逐级传递。'}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onSelectElement(null)}
                  aria-label="关闭链路详情"
                  className="p-1 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-white/10 shrink-0"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            )}
          </div>
        )}

        <div className="pointer-events-auto rounded-xl border border-slate-200/90 dark:border-white/12 bg-white/95 dark:bg-[#0f172a]/95 px-4 py-2.5 shadow-md">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[11.5px] text-slate-700 dark:text-slate-200">
              <div className="inline-flex items-center gap-2">
                <span className="inline-block w-5 h-[2.5px] bg-slate-500 dark:bg-slate-400 rounded-full" />
                <span>普通连通链路</span>
              </div>
              <div className="inline-flex items-center gap-2">
                <span className="inline-block w-5 h-[2.5px] bg-sky-600 dark:bg-sky-400 rounded-full" />
                <span className="text-sky-700 dark:text-sky-300 font-medium">IP→IP 路径分析</span>
              </div>
              <div className="inline-flex items-center gap-2">
                <span className="inline-block w-5 border-t-2 border-dashed border-rose-500" />
                <span className="text-rose-600 dark:text-rose-400 font-medium">✕ 策略拒绝（阻断）</span>
              </div>
            </div>

            <div className="flex items-center gap-3 text-[11px] text-slate-500 dark:text-slate-400">
              <span className="hidden md:inline-flex items-center gap-1.5">
                <MousePointerClick className="w-3.5 h-3.5 text-slate-400" />
                <span>拖拽旋转/平移 · 滚轮缩放 · 双击适配全图 · 点击节点或「路径分析」查看说明</span>
              </span>
              <button
                type="button"
                onClick={() => setDockExpanded((v) => !v)}
                className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/10 font-medium whitespace-nowrap transition-colors"
              >
                <span>{dockExpanded ? '收起图例' : '节点图例'}</span>
                {dockExpanded ? (
                  <ChevronDown className="w-3.5 h-3.5" />
                ) : (
                  <ChevronUp className="w-3.5 h-3.5" />
                )}
              </button>
            </div>
          </div>

          {dockExpanded && (
            <div className="mt-2 pt-2 border-t border-slate-200/80 dark:border-white/10 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[11.5px]">
              {presentTypes.map((typeKey) => {
                const meta = NODE_TYPE_COLORS[typeKey];
                return (
                  <span
                    key={typeKey}
                    className="inline-flex items-center gap-1.5 text-slate-700 dark:text-slate-200 font-medium"
                  >
                    <span
                      className="w-2.5 h-2.5 rounded-[3px] shrink-0 shadow-xs"
                      style={{ backgroundColor: isDark ? meta.darkHex : meta.hex }}
                    />
                    <span>{meta.label}</span>
                  </span>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
