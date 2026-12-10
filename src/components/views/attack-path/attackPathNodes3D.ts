import * as THREE from 'three';
import { CSS2DObject } from 'three/addons/renderers/CSS2DRenderer.js';
import type { KnownAttackPathNodeType } from '../../../utils/attackPathBuilder';
import type { PositionedAttackNode, RoutedAttackEdge } from './attackPathLayout';

export interface AttackPathPalette {
  isDark: boolean;
  bg: number;
  floor: number;
  gridLine: string;
  gridBg: string;
  pedestalBase: number;
  pedestalSkirt: number;
  pedestalCore: number;
  pedestalRim: number;
  normalEdge: number;
  normalTrough: number;
  lateralEdge: number;
  rejectedEdge: number;
}

export function getAttackPathPalette(isDark: boolean): AttackPathPalette {
  if (isDark) {
    return {
      isDark: true,
      bg: 0x090f1d,
      floor: 0x0c1426,
      gridLine: 'rgba(148, 163, 184, 0.13)',
      gridBg: '#0b1324',
      pedestalBase: 0x1a2642,
      pedestalSkirt: 0x0f172a,
      pedestalCore: 0x131d33,
      pedestalRim: 0x475569,
      normalEdge: 0x94a3b8,
      normalTrough: 0x1e293b,
      lateralEdge: 0x38bdf8,
      rejectedEdge: 0xf43f5e,
    };
  }
  return {
    isDark: false,
    bg: 0xf4f7fb,
    floor: 0xeef2f9,
    gridLine: 'rgba(100, 116, 139, 0.12)',
    gridBg: '#eff3fa',
    pedestalBase: 0xffffff,
    pedestalSkirt: 0xcbd5e1,
    pedestalCore: 0xf1f5f9,
    pedestalRim: 0x94a3b8,
    normalEdge: 0x64748b,
    normalTrough: 0xcbd5e1,
    lateralEdge: 0x0284c7,
    rejectedEdge: 0xe11d48,
  };
}

export const NODE_TYPE_COLORS: Record<
  KnownAttackPathNodeType | '未知类型',
  {
    primary: number;
    accent: number;
    darkTrim: number;
    hex: string;
    darkHex: string;
    softBgHex: string;
    softBgDarkHex: string;
    label: string;
    shortTag: string;
    roleDesc: string;
  }
> = {
  攻击者: {
    primary: 0xe11d48,
    accent: 0xfb7185,
    darkTrim: 0x181c28,
    hex: '#e11d48',
    darkHex: '#fb7185',
    softBgHex: 'rgba(225, 29, 72, 0.11)',
    softBgDarkHex: 'rgba(244, 63, 94, 0.22)',
    label: '攻击者',
    shortTag: '攻击者',
    roleDesc: '外部威胁发起端，执行自动化扫描、凭证爆破与漏洞利用。',
  },
  互联网: {
    primary: 0x0284c7,
    accent: 0x38bdf8,
    darkTrim: 0x0c2d48,
    hex: '#0284c7',
    darkHex: '#38bdf8',
    softBgHex: 'rgba(2, 132, 199, 0.11)',
    softBgDarkHex: 'rgba(56, 189, 248, 0.22)',
    label: '互联网',
    shortTag: '互联网',
    roleDesc: '公网流量入口（0.0.0.0/0），外部攻击流量由此进入边界。',
  },
  边界防火墙: {
    primary: 0xd97706,
    accent: 0xfbbf24,
    darkTrim: 0x1e293b,
    hex: '#d97706',
    darkHex: '#fbbf24',
    softBgHex: 'rgba(217, 119, 6, 0.11)',
    softBgDarkHex: 'rgba(245, 158, 11, 0.22)',
    label: '边界防火墙',
    shortTag: '防火墙',
    roleDesc: '南北向安全策略控制点，负责过滤公网入站与跨区访问。',
  },
  区域: {
    primary: 0x0d9488,
    accent: 0x2dd4bf,
    darkTrim: 0x133538,
    hex: '#0d9488',
    darkHex: '#2dd4bf',
    softBgHex: 'rgba(13, 148, 136, 0.11)',
    softBgDarkHex: 'rgba(45, 212, 191, 0.22)',
    label: '区域',
    shortTag: '区域',
    roleDesc: '网络隔离安全域 / 业务子网分区，承载同域资产通信边界。',
  },
  IP: {
    primary: 0x7c3aed,
    accent: 0xa78bfa,
    darkTrim: 0x1e2538,
    hex: '#7c3aed',
    darkHex: '#a78bfa',
    softBgHex: 'rgba(124, 58, 237, 0.11)',
    softBgDarkHex: 'rgba(167, 139, 250, 0.22)',
    label: 'IP 资产',
    shortTag: 'IP 资产',
    roleDesc: '网络主机 / 工作负载实例，可作为目标节点或横向跳板。',
  },
  端口: {
    primary: 0x2563eb,
    accent: 0x60a5fa,
    darkTrim: 0x1b263b,
    hex: '#2563eb',
    darkHex: '#60a5fa',
    softBgHex: 'rgba(37, 99, 235, 0.11)',
    softBgDarkHex: 'rgba(96, 165, 250, 0.22)',
    label: '开放端口',
    shortTag: '开放端口',
    roleDesc: '资产对外监听的服务端口，决定攻击流量可触达的协议入口。',
  },
  漏洞: {
    primary: 0xdc2626,
    accent: 0xf97316,
    darkTrim: 0x2a1820,
    hex: '#dc2626',
    darkHex: '#fb923c',
    softBgHex: 'rgba(220, 38, 38, 0.11)',
    softBgDarkHex: 'rgba(249, 115, 22, 0.22)',
    label: '漏洞节点',
    shortTag: '漏洞',
    roleDesc: '对应服务暴露的可利用 CVE 或弱配置风险，构成最终危害面。',
  },
  未知类型: {
    primary: 0x475569,
    accent: 0x94a3b8,
    darkTrim: 0x1e293b,
    hex: '#475569',
    darkHex: '#94a3b8',
    softBgHex: 'rgba(100, 116, 139, 0.12)',
    softBgDarkHex: 'rgba(148, 163, 184, 0.2)',
    label: '未知类型',
    shortTag: '未知',
    roleDesc: '未归类的扩展拓扑节点，已按标准兜底图标渲染。',
  },
};

export interface ScalableLabelHandle {
  worldAnchor: THREE.Vector3;
  scaleInner: HTMLElement;
  lastScale: number;
}

function configureTexture(tex: THREE.CanvasTexture, maxAnisotropy: number): THREE.CanvasTexture {
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.anisotropy = Math.min(8, Math.max(1, maxAnisotropy));
  tex.needsUpdate = true;
  return tex;
}

/**
 * 倒角圆角矩形 ExtrudeGeometry（工业级立体倒角质感，替代尖锐直角方盒）
 */
function createChamferedBoxGeometry(
  width: number,
  height: number,
  depth: number,
  radius = 0.05,
  bevelSize = 0.022
): THREE.ExtrudeGeometry {
  const hw = Math.max(0.02, width / 2 - bevelSize);
  const hh = Math.max(0.02, height / 2 - bevelSize);
  const r = Math.min(radius, hw * 0.85, hh * 0.85);

  const shape = new THREE.Shape();
  shape.moveTo(-hw + r, -hh);
  shape.lineTo(hw - r, -hh);
  shape.quadraticCurveTo(hw, -hh, hw, -hh + r);
  shape.lineTo(hw, hh - r);
  shape.quadraticCurveTo(hw, hh, hw - r, hh);
  shape.lineTo(-hw + r, hh);
  shape.quadraticCurveTo(-hw, hh, -hw, hh - r);
  shape.lineTo(-hw, -hh + r);
  shape.quadraticCurveTo(-hw, -hh, -hw + r, -hh);

  const extrudeDepth = Math.max(0.02, depth - bevelSize * 2);
  const geo = new THREE.ExtrudeGeometry(shape, {
    depth: extrudeDepth,
    bevelEnabled: true,
    bevelSegments: 2,
    steps: 1,
    bevelSize,
    bevelThickness: bevelSize,
  });
  geo.center();
  return geo;
}

/**
 * 构建无缝径向渐隐舞台地面（无硬切矩形边缘）
 */
export function createSeamlessStageFloor(
  palette: AttackPathPalette,
  maxAnisotropy: number,
  radius = 48
): THREE.Mesh {
  const size = 512;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d')!;

  ctx.fillStyle = palette.gridBg;
  ctx.fillRect(0, 0, size, size);

  ctx.strokeStyle = palette.gridLine;
  ctx.lineWidth = 1.5;
  const step = size / 8;
  for (let i = 0; i <= 8; i++) {
    const p = i * step;
    ctx.beginPath();
    ctx.moveTo(p, 0);
    ctx.lineTo(p, size);
    ctx.stroke();

    ctx.beginPath();
    ctx.moveTo(0, p);
    ctx.lineTo(size, p);
    ctx.stroke();
  }

  ctx.fillStyle = palette.isDark ? 'rgba(148,163,184,0.22)' : 'rgba(100,116,139,0.2)';
  for (let x = 0; x <= 8; x += 2) {
    for (let y = 0; y <= 8; y += 2) {
      ctx.beginPath();
      ctx.arc(x * step, y * step, 2, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  const mapTex = new THREE.CanvasTexture(canvas);
  mapTex.wrapS = THREE.RepeatWrapping;
  mapTex.wrapT = THREE.RepeatWrapping;
  mapTex.repeat.set(20, 20);
  configureTexture(mapTex, maxAnisotropy);

  const alphaCanvas = document.createElement('canvas');
  alphaCanvas.width = 256;
  alphaCanvas.height = 256;
  const aCtx = alphaCanvas.getContext('2d')!;
  const grad = aCtx.createRadialGradient(128, 128, 28, 128, 128, 126);
  grad.addColorStop(0, '#ffffff');
  grad.addColorStop(0.55, '#dcdcdc');
  grad.addColorStop(0.86, '#404040');
  grad.addColorStop(1, '#000000');
  aCtx.fillStyle = grad;
  aCtx.fillRect(0, 0, 256, 256);

  const alphaTex = new THREE.CanvasTexture(alphaCanvas);
  alphaTex.needsUpdate = true;

  const mesh = new THREE.Mesh(
    new THREE.CircleGeometry(radius, 72),
    new THREE.MeshBasicMaterial({
      map: mapTex,
      alphaMap: alphaTex,
      transparent: true,
      depthWrite: false,
      fog: false,
    })
  );
  mesh.rotation.x = -Math.PI / 2;
  mesh.position.y = -0.006;
  return mesh;
}

/**
 * 精致紧凑型悬浮铭牌（缎面渐层底板 + 左侧霓虹竖脊 + 精巧排版 + 随视距缩放）
 */
function createCompactNodePlaqueCSS2D(
  node: PositionedAttackNode,
  palette: AttackPathPalette
): { obj: CSS2DObject; handle: ScalableLabelHandle; rootEl: HTMLDivElement } {
  const meta = NODE_TYPE_COLORS[node.nodeType] ?? NODE_TYPE_COLORS['未知类型'];
  const accentHex = palette.isDark ? meta.darkHex : meta.hex;

  const outer = document.createElement('div');
  outer.style.pointerEvents = 'none';
  outer.style.userSelect = 'none';

  const card = document.createElement('div');
  card.style.transformOrigin = 'center top';
  card.style.position = 'relative';
  card.style.display = 'inline-flex';
  card.style.alignItems = 'center';
  card.style.gap = '5px';
  card.style.minWidth = '54px';
  card.style.maxWidth = '112px';
  card.style.padding = '3px 7px 3px 6px';
  card.style.borderRadius = '7px';
  card.style.fontFamily = '"Plus Jakarta Sans", "PingFang SC", system-ui, sans-serif';
  card.style.background = node.isTargetIp
    ? palette.isDark
      ? 'linear-gradient(160deg, rgba(49, 28, 92, 0.96) 0%, rgba(20, 15, 45, 0.98) 100%)'
      : 'linear-gradient(160deg, rgba(250, 245, 255, 0.98) 0%, rgba(237, 233, 254, 0.98) 100%)'
    : palette.isDark
    ? 'linear-gradient(180deg, rgba(22, 33, 56, 0.95) 0%, rgba(12, 19, 36, 0.97) 100%)'
    : 'linear-gradient(180deg, rgba(255, 255, 255, 0.98) 0%, rgba(244, 247, 252, 0.97) 100%)';
  card.style.border = node.isTargetIp
    ? `1px solid ${accentHex}`
    : palette.isDark
    ? '1px solid rgba(148, 163, 184, 0.24)'
    : '1px solid rgba(148, 163, 184, 0.36)';
  card.style.boxShadow = node.isTargetIp
    ? palette.isDark
      ? 'inset 0 1px 0 rgba(255,255,255,0.16), 0 4px 14px rgba(124, 58, 237, 0.38)'
      : 'inset 0 1px 0 rgba(255,255,255,0.95), 0 4px 12px rgba(124, 58, 237, 0.18)'
    : palette.isDark
    ? 'inset 0 1px 0 rgba(255,255,255,0.1), 0 4px 10px rgba(0, 0, 0, 0.55)'
    : 'inset 0 1px 0 rgba(255,255,255,0.95), 0 3px 9px rgba(15, 23, 42, 0.1)';

  // 左侧精致彩色发光竖条（替代生硬底边厚框，更有立体标牌精致感）
  const spine = document.createElement('span');
  spine.style.width = '2.5px';
  spine.style.height = '18px';
  spine.style.borderRadius = '9999px';
  spine.style.flexShrink = '0';
  spine.style.background = accentHex;
  spine.style.boxShadow = `0 0 6px ${accentHex}`;

  const textCol = document.createElement('div');
  textCol.style.display = 'flex';
  textCol.style.flexDirection = 'column';
  textCol.style.alignItems = 'flex-start';
  textCol.style.minWidth = '0';

  const topRow = document.createElement('div');
  topRow.style.display = 'flex';
  topRow.style.alignItems = 'center';
  topRow.style.gap = '4px';
  topRow.style.lineHeight = '1';

  const typeSpan = document.createElement('span');
  typeSpan.textContent = meta.shortTag;
  typeSpan.style.fontSize = '8px';
  typeSpan.style.fontWeight = '700';
  typeSpan.style.letterSpacing = '0.02em';
  typeSpan.style.color = accentHex;
  typeSpan.style.whiteSpace = 'nowrap';
  topRow.appendChild(typeSpan);

  if (node.isTargetIp) {
    const targetTag = document.createElement('span');
    targetTag.textContent = '目的';
    targetTag.style.fontSize = '7.5px';
    targetTag.style.fontWeight = '700';
    targetTag.style.padding = '0.5px 3.5px';
    targetTag.style.borderRadius = '3px';
    targetTag.style.background = accentHex;
    targetTag.style.color = '#ffffff';
    targetTag.style.lineHeight = '1.2';
    topRow.appendChild(targetTag);
  }

  const nameRow = document.createElement('div');
  nameRow.textContent = node.name;
  nameRow.style.marginTop = '1.5px';
  nameRow.style.maxWidth = '92px';
  nameRow.style.overflow = 'hidden';
  nameRow.style.textOverflow = 'ellipsis';
  nameRow.style.whiteSpace = 'nowrap';
  nameRow.style.fontFamily = '"JetBrains Mono", "PingFang SC", monospace';
  nameRow.style.fontSize = '9.5px';
  nameRow.style.fontWeight = '700';
  nameRow.style.letterSpacing = '-0.01em';
  nameRow.style.lineHeight = '1.15';
  nameRow.style.color = palette.isDark ? '#f1f5f9' : '#0f172a';

  textCol.append(topRow, nameRow);
  card.append(spine, textCol);
  outer.appendChild(card);

  const obj = new CSS2DObject(outer);
  obj.position.set(0, 0.02, 0.87);

  const worldAnchor = node.position.clone().add(new THREE.Vector3(0, 0.02, 0.87));
  return {
    obj,
    rootEl: card,
    handle: { worldAnchor, scaleInner: card, lastScale: -1 },
  };
}

/**
 * 边中心精致胶囊徽章（「◈ 路径分析」/「✕」）
 */
function createEdgeBadgeCSS2D(
  edge: RoutedAttackEdge,
  palette: AttackPathPalette
): { obj: CSS2DObject; handle: ScalableLabelHandle } {
  const outer = document.createElement('div');
  outer.style.pointerEvents = 'none';
  outer.style.userSelect = 'none';

  const badge = document.createElement('div');
  badge.style.transformOrigin = 'center center';
  badge.style.display = 'inline-flex';
  badge.style.alignItems = 'center';
  badge.style.justifyContent = 'center';
  badge.style.gap = '3px';
  badge.style.fontFamily = '"Plus Jakarta Sans", "PingFang SC", system-ui, sans-serif';

  if (edge.kind === 'rejected') {
    badge.textContent = '✕';
    badge.style.width = '18px';
    badge.style.height = '18px';
    badge.style.borderRadius = '9999px';
    badge.style.fontSize = '10px';
    badge.style.fontWeight = '800';
    badge.style.color = '#ffffff';
    badge.style.background = 'linear-gradient(145deg, #f43f5e, #be123c)';
    badge.style.border = palette.isDark ? '1.5px solid #fda4af' : '1.5px solid #ffffff';
    badge.style.boxShadow = '0 3px 8px rgba(225, 29, 72, 0.42)';
  } else {
    badge.style.padding = '2px 6.5px';
    badge.style.borderRadius = '9999px';
    badge.style.fontSize = '8.5px';
    badge.style.fontWeight = '700';
    badge.style.whiteSpace = 'nowrap';
    badge.style.color = palette.isDark ? '#bae6fd' : '#0369a1';
    badge.style.background = palette.isDark
      ? 'linear-gradient(180deg, rgba(14, 46, 78, 0.96), rgba(9, 28, 50, 0.98))'
      : 'linear-gradient(180deg, rgba(255, 255, 255, 0.98), rgba(224, 242, 254, 0.96))';
    badge.style.border = palette.isDark
      ? '1px solid rgba(56, 189, 248, 0.65)'
      : '1px solid rgba(2, 132, 199, 0.45)';
    badge.style.boxShadow = palette.isDark
      ? 'inset 0 1px 0 rgba(186, 230, 253, 0.2), 0 3px 8px rgba(0, 0, 0, 0.45)'
      : 'inset 0 1px 0 rgba(255,255,255,0.95), 0 2px 6px rgba(2, 132, 199, 0.16)';

    const icon = document.createElement('span');
    icon.textContent = '◈';
    icon.style.fontSize = '8px';
    icon.style.color = palette.isDark ? '#38bdf8' : '#0284c7';

    const label = document.createElement('span');
    label.textContent = '路径分析';

    badge.append(icon, label);
  }

  outer.appendChild(badge);
  const obj = new CSS2DObject(outer);
  obj.position.copy(edge.midpoint).add(new THREE.Vector3(0, 0.22, 0));

  return {
    obj,
    handle: {
      worldAnchor: obj.position.clone(),
      scaleInner: badge,
      lastScale: -1,
    },
  };
}

/**
 * 玻璃底座上的精密刻度虚线内环
 */
function createDashedPadRing(radius: number, color: number, opacity: number): THREE.Group {
  const ringGroup = new THREE.Group();
  const dashCount = 24;
  const arcLen = (Math.PI * 2) / dashCount;
  const geo = new THREE.RingGeometry(radius - 0.015, radius + 0.015, 4, 1, 0, arcLen * 0.5);
  const mat = new THREE.MeshBasicMaterial({
    color,
    side: THREE.DoubleSide,
    transparent: true,
    opacity,
    depthWrite: false,
    fog: false,
  });
  for (let i = 0; i < dashCount; i++) {
    const seg = new THREE.Mesh(geo, mat);
    seg.rotation.x = -Math.PI / 2;
    seg.rotation.z = i * arcLen;
    ringGroup.add(seg);
  }
  return ringGroup;
}

function createGlowDiscTexture(hex: number, isDark: boolean): THREE.CanvasTexture {
  const size = 128;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d')!;
  const c = new THREE.Color(hex);
  const rgb = `${Math.round(c.r * 255)},${Math.round(c.g * 255)},${Math.round(c.b * 255)}`;
  const grad = ctx.createRadialGradient(size / 2, size / 2, 6, size / 2, size / 2, size / 2);
  grad.addColorStop(0, `rgba(${rgb}, ${isDark ? 0.52 : 0.28})`);
  grad.addColorStop(0.55, `rgba(${rgb}, ${isDark ? 0.16 : 0.09})`);
  grad.addColorStop(1, `rgba(${rgb}, 0)`);
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, size, size);
  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.needsUpdate = true;
  return tex;
}

function createVerticalBeaconFadeTexture(): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 64;
  canvas.height = 128;
  const ctx = canvas.getContext('2d')!;
  const grad = ctx.createLinearGradient(0, 128, 0, 0);
  grad.addColorStop(0, '#ffffff');
  grad.addColorStop(0.45, '#888888');
  grad.addColorStop(1, '#000000');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, 64, 128);
  const tex = new THREE.CanvasTexture(canvas);
  tex.needsUpdate = true;
  return tex;
}

function createQuestionGlyphTexture(maxAnisotropy: number): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 128;
  canvas.height = 128;
  const ctx = canvas.getContext('2d')!;
  ctx.fillStyle = '#334155';
  ctx.fillRect(0, 0, 128, 128);
  ctx.font = '700 82px "JetBrains Mono", sans-serif';
  ctx.fillStyle = '#f8fafc';
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillText('?', 64, 68);
  return configureTexture(new THREE.CanvasTexture(canvas), maxAnisotropy);
}

/**
 * 7 类倒角精雕建筑级 3D 节点图标
 */
function buildNodeSculpture(
  node: PositionedAttackNode,
  palette: AttackPathPalette,
  maxAnisotropy: number
): THREE.Group {
  const iconGroup = new THREE.Group();
  const colors = NODE_TYPE_COLORS[node.nodeType] ?? NODE_TYPE_COLORS['未知类型'];
  const envInt = palette.isDark ? 0.85 : 0.3;

  const primaryMat = new THREE.MeshPhysicalMaterial({
    color: colors.primary,
    roughness: 0.28,
    metalness: 0.16,
    clearcoat: 0.55,
    clearcoatRoughness: 0.2,
    envMapIntensity: envInt,
    emissive: colors.primary,
    emissiveIntensity: palette.isDark ? 0.32 : 0.08,
  });
  const accentMat = new THREE.MeshStandardMaterial({
    color: colors.accent,
    roughness: 0.22,
    metalness: 0.25,
    envMapIntensity: envInt,
    emissive: colors.accent,
    emissiveIntensity: palette.isDark ? 0.48 : 0.14,
  });
  const darkChassisMat = new THREE.MeshStandardMaterial({
    color: colors.darkTrim,
    roughness: 0.36,
    metalness: 0.42,
    envMapIntensity: envInt,
  });
  const crispSilverMat = new THREE.MeshStandardMaterial({
    color: palette.isDark ? 0xe2e8f0 : 0xf8fafc,
    roughness: 0.24,
    metalness: 0.38,
    envMapIntensity: envInt,
  });

  switch (node.nodeType) {
    case '攻击者': {
      // 削面隐形入侵棱柱底座 + 悬浮红宝石威胁核 + 双弧瞄准环
      const plinth = new THREE.Mesh(
        new THREE.CylinderGeometry(0.32, 0.44, 0.28, 6),
        darkChassisMat
      );
      plinth.position.y = 0.28;
      plinth.castShadow = true;
      iconGroup.add(plinth);

      const collar = new THREE.Mesh(new THREE.TorusGeometry(0.33, 0.025, 8, 6), primaryMat);
      collar.rotation.x = Math.PI / 2;
      collar.position.y = 0.42;
      iconGroup.add(collar);

      const threatCore = new THREE.Mesh(
        new THREE.OctahedronGeometry(0.28, 0),
        primaryMat
      );
      threatCore.scale.set(0.95, 1.35, 0.95);
      threatCore.position.y = 0.78;
      threatCore.castShadow = true;
      iconGroup.add(threatCore);

      // 双半圆锁定准星弧
      const arcA = new THREE.Mesh(
        new THREE.TorusGeometry(0.47, 0.024, 10, 24, Math.PI * 0.72),
        accentMat
      );
      arcA.position.y = 0.76;
      arcA.rotation.set(Math.PI * 0.22, 0, Math.PI * 0.14);
      iconGroup.add(arcA);

      const arcB = new THREE.Mesh(
        new THREE.TorusGeometry(0.47, 0.024, 10, 24, Math.PI * 0.72),
        accentMat
      );
      arcB.position.y = 0.76;
      arcB.rotation.set(Math.PI * 0.22, 0, Math.PI * 1.14);
      iconGroup.add(arcB);
      break;
    }

    case '互联网': {
      // 深邃蓝透球体 + 晶透外大气层 + 纤细银白经纬网 + 双星轨道环
      const globe = new THREE.Mesh(new THREE.SphereGeometry(0.38, 32, 32), primaryMat);
      globe.position.y = 0.68;
      globe.castShadow = true;
      iconGroup.add(globe);

      const haloShell = new THREE.Mesh(
        new THREE.SphereGeometry(0.415, 28, 28),
        new THREE.MeshPhysicalMaterial({
          color: colors.accent,
          transparent: true,
          opacity: 0.18,
          roughness: 0.1,
          clearcoat: 1,
          envMapIntensity: envInt,
        })
      );
      haloShell.position.y = 0.68;
      iconGroup.add(haloShell);

      const eqRing = new THREE.Mesh(new THREE.TorusGeometry(0.415, 0.012, 8, 44), crispSilverMat);
      eqRing.position.y = 0.68;
      eqRing.rotation.x = Math.PI * 0.44;
      iconGroup.add(eqRing);

      const merA = new THREE.Mesh(new THREE.TorusGeometry(0.415, 0.01, 8, 44), crispSilverMat);
      merA.position.y = 0.68;
      merA.rotation.y = Math.PI * 0.28;
      iconGroup.add(merA);

      const merB = new THREE.Mesh(new THREE.TorusGeometry(0.415, 0.01, 8, 44), crispSilverMat);
      merB.position.y = 0.68;
      merB.rotation.y = -Math.PI * 0.28;
      iconGroup.add(merB);

      const satOrbit = new THREE.Mesh(new THREE.TorusGeometry(0.57, 0.018, 10, 48), accentMat);
      satOrbit.position.y = 0.68;
      satOrbit.rotation.set(Math.PI * 0.36, Math.PI * 0.2, 0);
      iconGroup.add(satOrbit);

      const nodeDot = new THREE.Mesh(new THREE.SphereGeometry(0.055, 12, 12), crispSilverMat);
      nodeDot.position.set(0.52, 0.8, 0.16);
      iconGroup.add(nodeDot);
      break;
    }

    case '边界防火墙': {
      // 倒角精雕 NGFW 主机壁垒 + 三道凹槽状态条 + 弧形半透明流光护盾
      const wallGeo = createChamferedBoxGeometry(0.74, 0.78, 0.42, 0.07, 0.025);
      const wall = new THREE.Mesh(wallGeo, primaryMat);
      wall.position.y = 0.58;
      wall.castShadow = true;
      iconGroup.add(wall);

      const capGeo = createChamferedBoxGeometry(0.8, 0.09, 0.48, 0.06, 0.016);
      const topCap = new THREE.Mesh(capGeo, darkChassisMat);
      topCap.position.y = 0.98;
      iconGroup.add(topCap);

      for (let r = 0; r < 3; r++) {
        const slotGeo = createChamferedBoxGeometry(0.5, 0.065, 0.45, 0.02, 0.01);
        const bar = new THREE.Mesh(slotGeo, crispSilverMat);
        bar.position.set(0, 0.39 + r * 0.19, 0);
        iconGroup.add(bar);
      }

      // 弧形半透明能量防御盾牌（比平板方块更有科技美感）
      const shieldArc = new THREE.Mesh(
        new THREE.CylinderGeometry(0.54, 0.54, 0.74, 24, 1, true, -0.58, 1.16),
        new THREE.MeshPhysicalMaterial({
          color: 0xfbbf24,
          roughness: 0.14,
          metalness: 0.05,
          transparent: true,
          opacity: 0.55,
          side: THREE.DoubleSide,
          envMapIntensity: envInt,
          emissive: 0xf59e0b,
          emissiveIntensity: palette.isDark ? 0.35 : 0.12,
        })
      );
      shieldArc.position.set(0.06, 0.58, 0.02);
      shieldArc.rotation.y = Math.PI * 0.35;
      iconGroup.add(shieldArc);
      break;
    }

    case '区域': {
      // 精密六角安全域底座 + 晶透六角能量围墙 + 六角金属支柱与灯珠
      const hexFloor = new THREE.Mesh(new THREE.CylinderGeometry(0.56, 0.6, 0.11, 6), darkChassisMat);
      hexFloor.position.y = 0.24;
      hexFloor.castShadow = true;
      iconGroup.add(hexFloor);

      const innerCore = new THREE.Mesh(new THREE.CylinderGeometry(0.32, 0.35, 0.16, 6), primaryMat);
      innerCore.position.y = 0.28;
      iconGroup.add(innerCore);

      const glassFence = new THREE.Mesh(
        new THREE.CylinderGeometry(0.5, 0.5, 0.36, 6, 1, true),
        new THREE.MeshPhysicalMaterial({
          color: colors.accent,
          transparent: true,
          opacity: palette.isDark ? 0.36 : 0.42,
          side: THREE.DoubleSide,
          roughness: 0.15,
          envMapIntensity: envInt,
        })
      );
      glassFence.position.y = 0.45;
      iconGroup.add(glassFence);

      const topFrame = new THREE.Mesh(new THREE.TorusGeometry(0.49, 0.022, 8, 6), accentMat);
      topFrame.rotation.x = Math.PI / 2;
      topFrame.position.y = 0.63;
      iconGroup.add(topFrame);

      for (let i = 0; i < 6; i++) {
        const ang = (i * Math.PI) / 3;
        const post = new THREE.Mesh(new THREE.CylinderGeometry(0.028, 0.034, 0.46, 8), crispSilverMat);
        post.position.set(Math.cos(ang) * 0.49, 0.46, Math.sin(ang) * 0.49);
        iconGroup.add(post);

        const tip = new THREE.Mesh(new THREE.SphereGeometry(0.042, 10, 10), accentMat);
        tip.position.set(Math.cos(ang) * 0.49, 0.7, Math.sin(ang) * 0.49);
        iconGroup.add(tip);
      }
      break;
    }

    case 'IP': {
      // 倒角石墨金属服务器机柜 + 3 层精雕紫光刀片 + 状态指示灯 + 目的节点光束冠环
      const foot = new THREE.Mesh(
        createChamferedBoxGeometry(0.66, 0.08, 0.56, 0.06, 0.015),
        crispSilverMat
      );
      foot.position.y = 0.2;
      iconGroup.add(foot);

      const tower = new THREE.Mesh(
        createChamferedBoxGeometry(0.58, 0.88, 0.48, 0.07, 0.024),
        darkChassisMat
      );
      tower.position.y = 0.66;
      tower.castShadow = true;
      iconGroup.add(tower);

      for (let slot = 0; slot < 3; slot++) {
        const bay = new THREE.Mesh(
          createChamferedBoxGeometry(0.46, 0.14, 0.51, 0.03, 0.012),
          primaryMat
        );
        bay.position.set(0, 0.43 + slot * 0.23, 0);
        iconGroup.add(bay);

        const led = new THREE.Mesh(new THREE.SphereGeometry(0.032, 10, 10), crispSilverMat);
        led.position.set(0.15, 0.43 + slot * 0.23, 0.255);
        iconGroup.add(led);

        const bar = new THREE.Mesh(
          createChamferedBoxGeometry(0.18, 0.032, 0.03, 0.01, 0.005),
          accentMat
        );
        bar.position.set(-0.08, 0.43 + slot * 0.23, 0.255);
        iconGroup.add(bar);
      }

      if (node.isTargetIp) {
        const crown = new THREE.Mesh(new THREE.TorusGeometry(0.56, 0.032, 10, 42), accentMat);
        crown.rotation.x = Math.PI / 2;
        crown.position.y = 1.24;
        iconGroup.add(crown);

        const beam = new THREE.Mesh(
          new THREE.CylinderGeometry(0.46, 0.64, 1.05, 32, 1, true),
          new THREE.MeshBasicMaterial({
            color: colors.accent,
            alphaMap: createVerticalBeaconFadeTexture(),
            transparent: true,
            opacity: palette.isDark ? 0.24 : 0.14,
            side: THREE.DoubleSide,
            depthWrite: false,
            fog: false,
          })
        );
        beam.position.y = 0.7;
        iconGroup.add(beam);
      }
      break;
    }

    case '端口': {
      // 倒角精雕网络端口模块 + 金属锁扣凹槽 + 4 根镀金触针 + 顶部状态灯条
      const shell = new THREE.Mesh(
        createChamferedBoxGeometry(0.66, 0.6, 0.46, 0.08, 0.024),
        primaryMat
      );
      shell.position.y = 0.52;
      shell.castShadow = true;
      iconGroup.add(shell);

      const cavity = new THREE.Mesh(
        createChamferedBoxGeometry(0.44, 0.36, 0.14, 0.03, 0.01),
        darkChassisMat
      );
      cavity.position.set(0, 0.5, 0.19);
      iconGroup.add(cavity);

      const notch = new THREE.Mesh(
        createChamferedBoxGeometry(0.18, 0.11, 0.15, 0.02, 0.008),
        darkChassisMat
      );
      notch.position.set(0, 0.69, 0.19);
      iconGroup.add(notch);

      const goldMat = new THREE.MeshStandardMaterial({
        color: 0xfbbf24,
        roughness: 0.2,
        metalness: 0.75,
        envMapIntensity: envInt,
      });
      for (let p = -1.5; p <= 1.5; p += 1) {
        const pin = new THREE.Mesh(new THREE.CylinderGeometry(0.02, 0.02, 0.17, 8), goldMat);
        pin.position.set(p * 0.09, 0.56, 0.24);
        iconGroup.add(pin);
      }

      const statusStrip = new THREE.Mesh(
        createChamferedBoxGeometry(0.38, 0.04, 0.04, 0.01, 0.005),
        accentMat
      );
      statusStrip.position.set(0, 0.78, 0.22);
      iconGroup.add(statusStrip);
      break;
    }

    case '漏洞': {
      // 暗金承托底座 + 切面红宝石漏洞棱晶 + 发光白色感叹号核 + 倾斜警戒环
      const cradle = new THREE.Mesh(new THREE.CylinderGeometry(0.36, 0.44, 0.14, 8), darkChassisMat);
      cradle.position.y = 0.23;
      iconGroup.add(cradle);

      const crystal = new THREE.Mesh(new THREE.OctahedronGeometry(0.38, 0), primaryMat);
      crystal.scale.set(0.92, 1.25, 0.92);
      crystal.position.y = 0.74;
      crystal.castShadow = true;
      iconGroup.add(crystal);

      const boltBar = new THREE.Mesh(
        createChamferedBoxGeometry(0.09, 0.3, 0.46, 0.02, 0.008),
        crispSilverMat
      );
      boltBar.position.set(0, 0.8, 0);
      iconGroup.add(boltBar);

      const boltDot = new THREE.Mesh(new THREE.SphereGeometry(0.06, 12, 12), crispSilverMat);
      boltDot.position.set(0, 0.54, 0);
      iconGroup.add(boltDot);

      const warnOrbit = new THREE.Mesh(new THREE.TorusGeometry(0.5, 0.02, 8, 36), accentMat);
      warnOrbit.rotation.set(Math.PI * 0.42, Math.PI * 0.16, 0);
      warnOrbit.position.y = 0.72;
      iconGroup.add(warnOrbit);
      break;
    }

    default: {
      const qTex = createQuestionGlyphTexture(maxAnisotropy);
      const qMat = new THREE.MeshStandardMaterial({
        map: qTex,
        roughness: 0.35,
        metalness: 0.16,
        envMapIntensity: envInt,
      });
      const cube = new THREE.Mesh(new THREE.BoxGeometry(0.56, 0.56, 0.56), [
        primaryMat,
        primaryMat,
        primaryMat,
        primaryMat,
        qMat,
        primaryMat,
      ]);
      cube.position.y = 0.58;
      cube.castShadow = true;
      iconGroup.add(cube);
      break;
    }
  }

  return iconGroup;
}

export interface BuiltNodeVisual {
  group: THREE.Group;
  hitMesh: THREE.Mesh;
  sculpture: THREE.Group;
  selectionRing: THREE.Mesh;
  pedestalMat: THREE.MeshStandardMaterial;
  labelHandle: ScalableLabelHandle;
}

export function createAttackNode3D(
  node: PositionedAttackNode,
  palette: AttackPathPalette,
  maxAnisotropy: number
): BuiltNodeVisual {
  const group = new THREE.Group();
  group.position.copy(node.position);

  const colors = NODE_TYPE_COLORS[node.nodeType] ?? NODE_TYPE_COLORS['未知类型'];
  const envInt = palette.isDark ? 0.75 : 0.25;

  // 柔和底座彩色光晕
  const glowAura = new THREE.Mesh(
    new THREE.PlaneGeometry(2.3, 2.3),
    new THREE.MeshBasicMaterial({
      map: createGlowDiscTexture(colors.primary, palette.isDark),
      transparent: true,
      depthWrite: false,
      fog: false,
    })
  );
  glowAura.rotation.x = -Math.PI / 2;
  glowAura.position.y = 0.008;
  group.add(glowAura);

  // 阶梯式 IsoGlassPad 玻璃金属基座（斜切裙脚 + 亮面玻璃盘 + 精密刻度环 + 主题光环）
  const skirtMat = new THREE.MeshStandardMaterial({
    color: palette.pedestalSkirt,
    roughness: 0.4,
    metalness: 0.28,
    envMapIntensity: envInt,
  });
  const skirt = new THREE.Mesh(new THREE.CylinderGeometry(0.83, 0.88, 0.065, 48), skirtMat);
  skirt.position.y = 0.035;
  skirt.castShadow = true;
  skirt.receiveShadow = true;
  group.add(skirt);

  const pedestalMat = new THREE.MeshPhysicalMaterial({
    color: palette.pedestalBase,
    roughness: 0.18,
    metalness: 0.08,
    clearcoat: 0.85,
    clearcoatRoughness: 0.12,
    envMapIntensity: envInt,
  });
  const topDisc = new THREE.Mesh(new THREE.CylinderGeometry(0.76, 0.79, 0.055, 48), pedestalMat);
  topDisc.position.y = 0.095;
  topDisc.receiveShadow = true;
  group.add(topDisc);

  const dashedInnerRing = createDashedPadRing(
    0.58,
    palette.isDark ? 0x64748b : 0x94a3b8,
    palette.isDark ? 0.5 : 0.62
  );
  dashedInnerRing.position.y = 0.126;
  group.add(dashedInnerRing);

  const rimMat = new THREE.MeshStandardMaterial({
    color: colors.primary,
    roughness: 0.26,
    metalness: 0.3,
    envMapIntensity: envInt,
    emissive: colors.primary,
    emissiveIntensity: node.isTargetIp ? 0.55 : palette.isDark ? 0.32 : 0.1,
  });
  const rim = new THREE.Mesh(new THREE.TorusGeometry(0.775, 0.024, 12, 48), rimMat);
  rim.rotation.x = Math.PI / 2;
  rim.position.y = 0.124;
  group.add(rim);

  const selectionRing = new THREE.Mesh(
    new THREE.RingGeometry(0.9, 1.03, 48),
    new THREE.MeshBasicMaterial({
      color: node.isTargetIp ? 0x8b5cf6 : colors.accent,
      side: THREE.DoubleSide,
      transparent: true,
      opacity: node.isTargetIp ? 0.85 : 0,
      depthWrite: false,
      fog: false,
    })
  );
  selectionRing.rotation.x = -Math.PI / 2;
  selectionRing.position.y = 0.02;
  group.add(selectionRing);

  const sculpture = buildNodeSculpture(node, palette, maxAnisotropy);
  group.add(sculpture);

  const plaque = createCompactNodePlaqueCSS2D(node, palette);
  group.add(plaque.obj);

  const hitMesh = new THREE.Mesh(
    new THREE.BoxGeometry(1.9, 1.5, 2.2),
    new THREE.MeshBasicMaterial({ visible: false })
  );
  hitMesh.position.set(0, 0.65, 0.28);
  hitMesh.userData = { pickKind: 'node', node };
  group.add(hitMesh);

  return {
    group,
    hitMesh,
    sculpture,
    selectionRing,
    pedestalMat,
    labelHandle: plaque.handle,
  };
}

export interface BuiltEdgeVisual {
  group: THREE.Group;
  hitTarget?: THREE.Object3D;
  pulseMesh?: THREE.Mesh;
  labelHandle?: ScalableLabelHandle;
  edge: RoutedAttackEdge;
}

export function createAttackEdge3D(
  edge: RoutedAttackEdge,
  palette: AttackPathPalette
): BuiltEdgeVisual {
  const group = new THREE.Group();
  let hitTarget: THREE.Object3D | undefined;
  let pulseMesh: THREE.Mesh | undefined;
  let labelHandle: ScalableLabelHandle | undefined;

  if (edge.kind === 'rejected') {
    const totalLen = Math.max(edge.curve.getLength(), 0.4);
    const dashStep = 0.36;
    const count = Math.max(4, Math.floor(totalLen / dashStep));
    const dashGeo = new THREE.CylinderGeometry(0.042, 0.042, 0.22, 8);
    const dashMat = new THREE.MeshStandardMaterial({
      color: palette.rejectedEdge,
      roughness: 0.32,
      metalness: 0.15,
      emissive: palette.rejectedEdge,
      emissiveIntensity: palette.isDark ? 0.45 : 0.14,
    });
    const up = new THREE.Vector3(0, 1, 0);

    for (let i = 0; i < count; i++) {
      const u = (i + 0.5) / count;
      const pt = edge.curve.getPointAt(u);
      const tan = edge.curve.getTangentAt(u).normalize();
      const dash = new THREE.Mesh(dashGeo, dashMat);
      dash.position.copy(pt);
      dash.quaternion.setFromUnitVectors(up, tan);
      group.add(dash);
    }

    const badge = createEdgeBadgeCSS2D(edge, palette);
    group.add(badge.obj);
    labelHandle = badge.handle;

    const hitSphere = new THREE.Mesh(
      new THREE.SphereGeometry(0.55, 10, 10),
      new THREE.MeshBasicMaterial({ visible: false })
    );
    hitSphere.position.copy(edge.midpoint);
    hitSphere.userData = { pickKind: 'edge', edge };
    group.add(hitSphere);
    hitTarget = hitSphere;
  } else {
    const isLateral = edge.kind === 'lateral_ip';
    const color = isLateral ? palette.lateralEdge : palette.normalEdge;
    const segments = Math.max(24, Math.round(edge.curve.getLength() * 10));

    const troughGeo = new THREE.TubeGeometry(edge.curve, segments, isLateral ? 0.064 : 0.05, 8, false);
    const troughMat = new THREE.MeshBasicMaterial({
      color: palette.normalTrough,
      transparent: true,
      opacity: palette.isDark ? 0.45 : 0.6,
      depthWrite: false,
    });
    const troughMesh = new THREE.Mesh(troughGeo, troughMat);
    troughMesh.position.y = -0.015;
    group.add(troughMesh);

    const tubeGeo = new THREE.TubeGeometry(edge.curve, segments, isLateral ? 0.042 : 0.032, 8, false);
    const tubeMat = new THREE.MeshStandardMaterial({
      color,
      roughness: 0.35,
      metalness: 0.2,
      emissive: color,
      emissiveIntensity: isLateral ? (palette.isDark ? 0.38 : 0.12) : palette.isDark ? 0.16 : 0.02,
    });
    const tubeMesh = new THREE.Mesh(tubeGeo, tubeMat);
    group.add(tubeMesh);

    const endPt = edge.curve.getPointAt(0.95);
    const endTan = edge.curve.getTangentAt(0.95).normalize();
    const arrowCone = new THREE.Mesh(
      new THREE.ConeGeometry(isLateral ? 0.105 : 0.085, 0.22, 10),
      new THREE.MeshBasicMaterial({ color })
    );
    arrowCone.position.copy(endPt);
    arrowCone.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), endTan);
    group.add(arrowCone);

    pulseMesh = new THREE.Mesh(
      new THREE.SphereGeometry(isLateral ? 0.082 : 0.065, 12, 12),
      new THREE.MeshBasicMaterial({
        color: isLateral ? 0x38bdf8 : palette.isDark ? 0xf8fafc : 0x334155,
        fog: false,
      })
    );
    pulseMesh.position.copy(edge.curve.getPointAt(0));
    group.add(pulseMesh);

    if (isLateral) {
      const badge = createEdgeBadgeCSS2D(edge, palette);
      group.add(badge.obj);
      labelHandle = badge.handle;

      const hitBox = new THREE.Mesh(
        new THREE.BoxGeometry(1.4, 0.7, 0.8),
        new THREE.MeshBasicMaterial({ visible: false })
      );
      hitBox.position.copy(edge.midpoint).add(new THREE.Vector3(0, 0.2, 0));
      hitBox.userData = { pickKind: 'edge', edge };
      group.add(hitBox);
      hitTarget = hitBox;
    } else {
      tubeMesh.userData = { pickKind: 'edge', edge };
      hitTarget = tubeMesh;
    }
  }

  return { group, hitTarget, pulseMesh, labelHandle, edge };
}

export function disposeThreeObjectTree(root: THREE.Object3D): void {
  const geometries = new Set<THREE.BufferGeometry>();
  const materials = new Set<THREE.Material>();
  const textures = new Set<THREE.Texture>();

  root.traverse((obj) => {
    const anyObj = obj as unknown as {
      geometry?: THREE.BufferGeometry;
      material?: THREE.Material | THREE.Material[];
    };
    if (anyObj.geometry) {
      geometries.add(anyObj.geometry);
    }
    if (anyObj.material) {
      const matList = Array.isArray(anyObj.material) ? anyObj.material : [anyObj.material];
      for (const mat of matList) {
        materials.add(mat);
        const rec = mat as unknown as Record<string, unknown>;
        for (const val of Object.values(rec)) {
          if (val && typeof val === 'object' && (val as THREE.Texture).isTexture) {
            textures.add(val as THREE.Texture);
          }
        }
      }
    }
  });

  textures.forEach((t) => t.dispose());
  materials.forEach((m) => m.dispose());
  geometries.forEach((g) => g.dispose());
}
