import * as THREE from 'three';

export interface ParticleGeodesicSphereOptions {
  seed: number;
  radius: number;
  colorHex: string;
  opacity?: number;
  detail?: 1 | 2;
  isExternalAnchor?: boolean;
  hasAnomaly?: boolean;
  internalEdgeCount?: number;
  glowTexture: THREE.Texture;
}

export interface ParticleGeodesicSphereResult {
  group: THREE.Group;
  shellPoints: THREE.Points;
  coreGroup: THREE.Group;
  orbitRing: THREE.Points;
  selfLoopGroup: THREE.Group | null;
  pulseRing: THREE.Mesh | null;
  hitProxy: THREE.Mesh;
  shaderMaterials: THREE.ShaderMaterial[];
  /** Allows silky 60fps hover dimming without rebuilding the scene */
  setDimFactor: (factor: number) => void;
}

function seededRng(seed: number): () => number {
  let s = ((Math.floor(seed) % 2147483647) + 2147483647) % 2147483647;
  if (s <= 0) s = 1;
  return () => {
    s = (s * 16807) % 2147483647;
    return (s - 1) / 2147483646;
  };
}

function createGeodesicParticleMaterial(
  opacity: number,
  radius: number,
  minPt: number,
  maxPt: number,
  brightness = 1.25
): THREE.ShaderMaterial {
  return new THREE.ShaderMaterial({
    uniforms: {
      uTime: { value: 0 },
      uOpacity: { value: opacity },
      uRadius: { value: Math.max(radius, 0.5) },
      uPixelRatio: { value: Math.min(window.devicePixelRatio || 1, 2) },
      uMinPt: { value: minPt },
      uMaxPt: { value: maxPt },
      uBrightness: { value: brightness },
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
      uniform float uMinPt;
      uniform float uMaxPt;
      void main() {
        vec4 centerMv = modelViewMatrix * vec4(0.0, 0.0, 0.0, 1.0);
        vec4 mvPos = modelViewMatrix * vec4(position, 1.0);
        float relZ = clamp((mvPos.z - centerMv.z) / (uRadius * 1.15), -1.0, 1.0);
        float depthCue = 0.42 + 0.58 * (relZ * 0.5 + 0.5);
        float twinkle = 0.84 + 0.16 * sin(uTime * 2.1 + aPhase);
        vColor = color * (0.86 + 0.34 * (relZ * 0.5 + 0.5));
        vAlpha = aAlpha * depthCue * twinkle;
        float dist = max(1.0, -mvPos.z);
        gl_PointSize = clamp((aSize * 290.0 * uPixelRatio) / dist, uMinPt, uMaxPt);
        gl_Position = projectionMatrix * mvPos;
      }
    `,
    fragmentShader: `
      uniform float uOpacity;
      uniform float uBrightness;
      varying vec3 vColor;
      varying float vAlpha;
      void main() {
        vec2 uv = gl_PointCoord - vec2(0.5);
        float d = length(uv);
        if (d > 0.5) discard;
        float disc = 1.0 - smoothstep(0.14, 0.42, d);
        float halo = exp(-d * d * 12.0) * 0.65;
        float intensity = clamp(disc + halo, 0.0, 1.0);
        gl_FragColor = vec4(vColor * uBrightness, intensity * vAlpha * uOpacity);
      }
    `,
    vertexColors: true,
    transparent: true,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
}

function quantKey(v: THREE.Vector3): string {
  return `${Math.round(v.x * 1000)}_${Math.round(v.y * 1000)}_${Math.round(v.z * 1000)}`;
}

/**
 * Extracts unique vertices and unique undirected edges from any non-indexed BufferGeometry.
 */
function extractUniqueEdgesAndVertices(geo: THREE.BufferGeometry): {
  vertices: THREE.Vector3[];
  edges: Array<[THREE.Vector3, THREE.Vector3]>;
  triangles: Array<[THREE.Vector3, THREE.Vector3, THREE.Vector3]>;
} {
  const posAttr = geo.getAttribute('position');
  const vertMap = new Map<string, THREE.Vector3>();
  const edgeMap = new Map<string, [THREE.Vector3, THREE.Vector3]>();
  const triangles: Array<[THREE.Vector3, THREE.Vector3, THREE.Vector3]> = [];

  const getVert = (idx: number) => {
    const v = new THREE.Vector3(posAttr.getX(idx), posAttr.getY(idx), posAttr.getZ(idx));
    const k = quantKey(v);
    let existing = vertMap.get(k);
    if (!existing) {
      existing = v;
      vertMap.set(k, existing);
    }
    return { v: existing, k };
  };

  const addEdge = (a: { v: THREE.Vector3; k: string }, b: { v: THREE.Vector3; k: string }) => {
    const ek = a.k < b.k ? `${a.k}|${b.k}` : `${b.k}|${a.k}`;
    if (!edgeMap.has(ek)) {
      edgeMap.set(ek, [a.v, b.v]);
    }
  };

  const index = geo.getIndex();
  if (index) {
    for (let i = 0; i < index.count; i += 3) {
      const a = getVert(index.getX(i));
      const b = getVert(index.getX(i + 1));
      const c = getVert(index.getX(i + 2));
      addEdge(a, b);
      addEdge(b, c);
      addEdge(c, a);
      triangles.push([a.v, b.v, c.v]);
    }
  } else {
    for (let i = 0; i < posAttr.count; i += 3) {
      const a = getVert(i);
      const b = getVert(i + 1);
      const c = getVert(i + 2);
      addEdge(a, b);
      addEdge(b, c);
      addEdge(c, a);
      triangles.push([a.v, b.v, c.v]);
    }
  }

  return {
    vertices: Array.from(vertMap.values()),
    edges: Array.from(edgeMap.values()),
    triangles,
  };
}

/**
 * Builds a particle-composed geodesic cluster sphere:
 * 1. Outer icosahedron wireframe sculpted out of crisp sparkling particles + faint hairline facets
 * 2. Inner luminous polygonal core crafted from dense bright particles + soft additive gem glow
 * 3. Tilted equatorial orbital particle ring (Saturn-like accent)
 * 4. Optional rotating intra-cluster self-loop comet arc when internalEdgeCount > 0
 * 5. Optional pulsing amber anomaly beacon ring when exposure rules flag ports inside
 */
export function buildParticleGeodesicSphere(
  opts: ParticleGeodesicSphereOptions
): ParticleGeodesicSphereResult {
  const {
    seed,
    radius,
    colorHex,
    opacity = 1,
    detail = opts.isExternalAnchor ? 1 : 2,
    isExternalAnchor = false,
    hasAnomaly = false,
    internalEdgeCount = 0,
    glowTexture,
  } = opts;

  const rng = seededRng(seed);
  const group = new THREE.Group();
  const baseColor = new THREE.Color(colorHex);
  const hotTint = baseColor.clone().lerp(new THREE.Color(0xfffdf5), 0.72);
  const warmMidTint = baseColor.clone().lerp(new THREE.Color(0xffffff), 0.34);
  const shaderMaterials: THREE.ShaderMaterial[] = [];

  // Track base opacities for silky 60fps hover dimming
  const opacityTargets: Array<{ apply: (f: number) => void }> = [];

  // =========================================================================
  // 1. OUTER GEODESIC SHELL COMPOSED OF SPARKLING PARTICLES
  // =========================================================================
  const outerGeoSrc = new THREE.IcosahedronGeometry(radius, detail);
  const { vertices: outerVerts, edges: outerEdges } = extractUniqueEdgesAndVertices(outerGeoSrc);
  outerGeoSrc.dispose();

  const samplesPerEdge = isExternalAnchor ? 4 : detail === 2 ? 5 : 7;
  const totalOuterPts = outerVerts.length + outerEdges.length * samplesPerEdge;
  const sPos = new Float32Array(totalOuterPts * 3);
  const sCol = new Float32Array(totalOuterPts * 3);
  const sSize = new Float32Array(totalOuterPts);
  const sAlpha = new Float32Array(totalOuterPts);
  const sPhase = new Float32Array(totalOuterPts);

  let ptr = 0;
  // Bright star vertices at every geodesic intersection
  for (const v of outerVerts) {
    sPos[ptr * 3] = v.x;
    sPos[ptr * 3 + 1] = v.y;
    sPos[ptr * 3 + 2] = v.z;
    const vc = baseColor.clone().lerp(hotTint, 0.32 + rng() * 0.25);
    sCol[ptr * 3] = vc.r;
    sCol[ptr * 3 + 1] = vc.g;
    sCol[ptr * 3 + 2] = vc.b;
    sSize[ptr] = (isExternalAnchor ? 0.34 : 0.44) * (0.9 + rng() * 0.3);
    sAlpha[ptr] = 0.92;
    sPhase[ptr] = rng() * Math.PI * 2;
    ptr++;
  }

  // Crisp evenly-spaced particles tracing each triangular geodesic edge
  const tmpV = new THREE.Vector3();
  const wirePositions = new Float32Array(outerEdges.length * 6);
  let wPtr = 0;
  for (const [a, b] of outerEdges) {
    wirePositions[wPtr++] = a.x;
    wirePositions[wPtr++] = a.y;
    wirePositions[wPtr++] = a.z;
    wirePositions[wPtr++] = b.x;
    wirePositions[wPtr++] = b.y;
    wirePositions[wPtr++] = b.z;

    for (let s = 1; s <= samplesPerEdge; s++) {
      const t = s / (samplesPerEdge + 1);
      tmpV.copy(a).lerp(b, t);
      // Very slight organic jitter so it feels made of living particles, not rigid dots
      const jitter = radius * 0.008;
      sPos[ptr * 3] = tmpV.x + (rng() - 0.5) * jitter;
      sPos[ptr * 3 + 1] = tmpV.y + (rng() - 0.5) * jitter;
      sPos[ptr * 3 + 2] = tmpV.z + (rng() - 0.5) * jitter;
      const ec = baseColor.clone().lerp(warmMidTint, rng() * 0.26);
      sCol[ptr * 3] = ec.r;
      sCol[ptr * 3 + 1] = ec.g;
      sCol[ptr * 3 + 2] = ec.b;
      sSize[ptr] = (isExternalAnchor ? 0.2 : 0.27) * (0.75 + rng() * 0.5);
      sAlpha[ptr] = 0.56 + rng() * 0.36;
      sPhase[ptr] = rng() * Math.PI * 2;
      ptr++;
    }
  }

  const shellGeo = new THREE.BufferGeometry();
  shellGeo.setAttribute('position', new THREE.BufferAttribute(sPos, 3));
  shellGeo.setAttribute('color', new THREE.BufferAttribute(sCol, 3));
  shellGeo.setAttribute('aSize', new THREE.BufferAttribute(sSize, 1));
  shellGeo.setAttribute('aAlpha', new THREE.BufferAttribute(sAlpha, 1));
  shellGeo.setAttribute('aPhase', new THREE.BufferAttribute(sPhase, 1));

  const shellBaseOp = opacity * (isExternalAnchor ? 0.72 : 0.95);
  const shellMat = createGeodesicParticleMaterial(
    shellBaseOp,
    radius,
    isExternalAnchor ? 1.5 : 1.9,
    isExternalAnchor ? 6.5 : 8.8,
    1.28
  );
  shaderMaterials.push(shellMat);
  opacityTargets.push({
    apply: (f) => {
      shellMat.uniforms.uOpacity.value = shellBaseOp * f;
    },
  });

  const shellPoints = new THREE.Points(shellGeo, shellMat);
  group.add(shellPoints);

  // Ultra-faint gossamer geodesic wireframe inside the particle shell so facets read cleanly at any zoom
  const wireGeo = new THREE.BufferGeometry();
  wireGeo.setAttribute('position', new THREE.BufferAttribute(wirePositions, 3));
  const wireBaseOp = opacity * (isExternalAnchor ? 0.14 : 0.19);
  const wireMat = new THREE.LineBasicMaterial({
    color: baseColor,
    transparent: true,
    opacity: wireBaseOp,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
  opacityTargets.push({
    apply: (f) => {
      wireMat.opacity = wireBaseOp * f;
    },
  });
  const wireSegs = new THREE.LineSegments(wireGeo, wireMat);
  shellPoints.add(wireSegs);

  // =========================================================================
  // 2. INNER LUMINOUS POLYGONAL CORE (PARTICLE-CRAFTED ICOSAHEDRON)
  // =========================================================================
  const coreGroup = new THREE.Group();
  group.add(coreGroup);

  const coreRadius = radius * 0.37;
  const coreGeoSrc = new THREE.IcosahedronGeometry(coreRadius, 0);
  const {
    vertices: coreVerts,
    edges: coreEdges,
    triangles: coreTris,
  } = extractUniqueEdgesAndVertices(coreGeoSrc);

  // Soft translucent polygonal crystal glow inside the particle core
  const coreMeshBaseOp = opacity * (isExternalAnchor ? 0.28 : 0.42);
  const coreMeshMat = new THREE.MeshBasicMaterial({
    color: baseColor.clone().lerp(hotTint, 0.45),
    transparent: true,
    opacity: coreMeshBaseOp,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
  opacityTargets.push({
    apply: (f) => {
      coreMeshMat.opacity = coreMeshBaseOp * f;
    },
  });
  coreGroup.add(new THREE.Mesh(coreGeoSrc, coreMeshMat));

  // Dense luminous particles covering vertices, edges & triangle faces of the inner polyhedron
  const coreEdgeSamples = isExternalAnchor ? 3 : 5;
  const coreFaceSamples = isExternalAnchor ? 4 : 9;
  const totalCorePts =
    coreVerts.length +
    coreEdges.length * coreEdgeSamples +
    coreTris.length * coreFaceSamples;

  const cPos = new Float32Array(totalCorePts * 3);
  const cCol = new Float32Array(totalCorePts * 3);
  const cSize = new Float32Array(totalCorePts);
  const cAlpha = new Float32Array(totalCorePts);
  const cPhase = new Float32Array(totalCorePts);

  let cPtr = 0;
  for (const v of coreVerts) {
    cPos[cPtr * 3] = v.x;
    cPos[cPtr * 3 + 1] = v.y;
    cPos[cPtr * 3 + 2] = v.z;
    cCol[cPtr * 3] = hotTint.r;
    cCol[cPtr * 3 + 1] = hotTint.g;
    cCol[cPtr * 3 + 2] = hotTint.b;
    cSize[cPtr] = isExternalAnchor ? 0.4 : 0.56;
    cAlpha[cPtr] = 1.0;
    cPhase[cPtr] = rng() * Math.PI * 2;
    cPtr++;
  }
  for (const [a, b] of coreEdges) {
    for (let s = 1; s <= coreEdgeSamples; s++) {
      const t = s / (coreEdgeSamples + 1);
      tmpV.copy(a).lerp(b, t);
      cPos[cPtr * 3] = tmpV.x;
      cPos[cPtr * 3 + 1] = tmpV.y;
      cPos[cPtr * 3 + 2] = tmpV.z;
      const col = baseColor.clone().lerp(hotTint, 0.55 + rng() * 0.35);
      cCol[cPtr * 3] = col.r;
      cCol[cPtr * 3 + 1] = col.g;
      cCol[cPtr * 3 + 2] = col.b;
      cSize[cPtr] = (isExternalAnchor ? 0.3 : 0.4) * (0.85 + rng() * 0.35);
      cAlpha[cPtr] = 0.88;
      cPhase[cPtr] = rng() * Math.PI * 2;
      cPtr++;
    }
  }
  for (const [a, b, c] of coreTris) {
    for (let s = 0; s < coreFaceSamples; s++) {
      let r1 = rng();
      let r2 = rng();
      if (r1 + r2 > 1) {
        r1 = 1 - r1;
        r2 = 1 - r2;
      }
      const r0 = 1 - r1 - r2;
      cPos[cPtr * 3] = a.x * r0 + b.x * r1 + c.x * r2;
      cPos[cPtr * 3 + 1] = a.y * r0 + b.y * r1 + c.y * r2;
      cPos[cPtr * 3 + 2] = a.z * r0 + b.z * r1 + c.z * r2;
      const col = baseColor.clone().lerp(hotTint, 0.38 + rng() * 0.42);
      cCol[cPtr * 3] = col.r;
      cCol[cPtr * 3 + 1] = col.g;
      cCol[cPtr * 3 + 2] = col.b;
      cSize[cPtr] = (isExternalAnchor ? 0.28 : 0.38) * (0.75 + rng() * 0.45);
      cAlpha[cPtr] = 0.68 + rng() * 0.28;
      cPhase[cPtr] = rng() * Math.PI * 2;
      cPtr++;
    }
  }

  const corePtsGeo = new THREE.BufferGeometry();
  corePtsGeo.setAttribute('position', new THREE.BufferAttribute(cPos, 3));
  corePtsGeo.setAttribute('color', new THREE.BufferAttribute(cCol, 3));
  corePtsGeo.setAttribute('aSize', new THREE.BufferAttribute(cSize, 1));
  corePtsGeo.setAttribute('aAlpha', new THREE.BufferAttribute(cAlpha, 1));
  corePtsGeo.setAttribute('aPhase', new THREE.BufferAttribute(cPhase, 1));

  const corePtsBaseOp = opacity * (isExternalAnchor ? 0.78 : 0.98);
  const corePtsMat = createGeodesicParticleMaterial(
    corePtsBaseOp,
    coreRadius,
    isExternalAnchor ? 2.0 : 2.5,
    11.0,
    1.38
  );
  shaderMaterials.push(corePtsMat);
  opacityTargets.push({
    apply: (f) => {
      corePtsMat.uniforms.uOpacity.value = corePtsBaseOp * f;
    },
  });
  coreGroup.add(new THREE.Points(corePtsGeo, corePtsMat));

  // Soft additive radial aura behind the inner core
  const auraBaseOp = opacity * (isExternalAnchor ? 0.38 : 0.56);
  const auraMat = new THREE.SpriteMaterial({
    map: glowTexture,
    color: baseColor,
    transparent: true,
    opacity: auraBaseOp,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
  opacityTargets.push({
    apply: (f) => {
      auraMat.opacity = auraBaseOp * f;
    },
  });
  const auraSprite = new THREE.Sprite(auraMat);
  auraSprite.scale.set(radius * 2.15, radius * 2.15, 1);
  group.add(auraSprite);

  const heartBaseOp = opacity * (isExternalAnchor ? 0.52 : 0.76);
  const heartMat = new THREE.SpriteMaterial({
    map: glowTexture,
    color: hotTint,
    transparent: true,
    opacity: heartBaseOp,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
  opacityTargets.push({
    apply: (f) => {
      heartMat.opacity = heartBaseOp * f;
    },
  });
  const heartSprite = new THREE.Sprite(heartMat);
  heartSprite.scale.set(radius * 0.96, radius * 0.96, 1);
  group.add(heartSprite);

  // =========================================================================
  // 3. TILTED EQUATORIAL ORBITAL PARTICLE RING (Matches reference silhouette)
  // =========================================================================
  const orbitR = radius * 0.78;
  const orbitCount = isExternalAnchor ? 48 : 88;
  const oPos = new Float32Array(orbitCount * 3);
  const oCol = new Float32Array(orbitCount * 3);
  const oSize = new Float32Array(orbitCount);
  const oAlpha = new Float32Array(orbitCount);
  const oPhase = new Float32Array(orbitCount);
  for (let i = 0; i < orbitCount; i++) {
    const a = (i / orbitCount) * Math.PI * 2;
    oPos[i * 3] = Math.cos(a) * orbitR;
    oPos[i * 3 + 1] = 0;
    oPos[i * 3 + 2] = Math.sin(a) * orbitR;
    const oc = baseColor.clone().lerp(hotTint, 0.25 + (i % 7 === 0 ? 0.4 : 0));
    oCol[i * 3] = oc.r;
    oCol[i * 3 + 1] = oc.g;
    oCol[i * 3 + 2] = oc.b;
    oSize[i] = i % 7 === 0 ? 0.34 : 0.2;
    oAlpha[i] = i % 7 === 0 ? 0.9 : 0.55;
    oPhase[i] = a;
  }
  const orbitGeo = new THREE.BufferGeometry();
  orbitGeo.setAttribute('position', new THREE.BufferAttribute(oPos, 3));
  orbitGeo.setAttribute('color', new THREE.BufferAttribute(oCol, 3));
  orbitGeo.setAttribute('aSize', new THREE.BufferAttribute(oSize, 1));
  orbitGeo.setAttribute('aAlpha', new THREE.BufferAttribute(oAlpha, 1));
  orbitGeo.setAttribute('aPhase', new THREE.BufferAttribute(oPhase, 1));

  const orbitBaseOp = opacity * (isExternalAnchor ? 0.55 : 0.84);
  const orbitMat = createGeodesicParticleMaterial(orbitBaseOp, orbitR, 1.6, 6.2, 1.25);
  shaderMaterials.push(orbitMat);
  opacityTargets.push({
    apply: (f) => {
      orbitMat.uniforms.uOpacity.value = orbitBaseOp * f;
    },
  });
  const orbitRing = new THREE.Points(orbitGeo, orbitMat);
  orbitRing.rotation.x = 0.28;
  orbitRing.rotation.z = (rng() - 0.5) * 0.22;
  group.add(orbitRing);

  // =========================================================================
  // 4. INTRA-CLUSTER SELF-ACCESS ROTATING COMET ARC (Optimization #3)
  // =========================================================================
  let selfLoopGroup: THREE.Group | null = null;
  if (internalEdgeCount > 0 && !isExternalAnchor) {
    selfLoopGroup = new THREE.Group();
    const loopR = radius * 1.18;
    const arcCount = 34;
    const arcSpan = Math.PI * 0.85;
    const lPos = new Float32Array(arcCount * 3);
    const lCol = new Float32Array(arcCount * 3);
    const lSize = new Float32Array(arcCount);
    const lAlpha = new Float32Array(arcCount);
    const lPhase = new Float32Array(arcCount);

    const loopTint = new THREE.Color(0x5eead4).lerp(baseColor, 0.35);
    for (let i = 0; i < arcCount; i++) {
      const frac = i / (arcCount - 1); // 1 = leading head
      const a = frac * arcSpan;
      lPos[i * 3] = Math.cos(a) * loopR;
      lPos[i * 3 + 1] = 0;
      lPos[i * 3 + 2] = Math.sin(a) * loopR;
      const lc = loopTint.clone().lerp(new THREE.Color(0xffffff), Math.pow(frac, 3) * 0.7);
      lCol[i * 3] = lc.r;
      lCol[i * 3 + 1] = lc.g;
      lCol[i * 3 + 2] = lc.b;
      lSize[i] = 0.16 + Math.pow(frac, 2.2) * 0.42;
      lAlpha[i] = 0.12 + Math.pow(frac, 1.8) * 0.85;
      lPhase[i] = frac * 4;
    }
    const lGeo = new THREE.BufferGeometry();
    lGeo.setAttribute('position', new THREE.BufferAttribute(lPos, 3));
    lGeo.setAttribute('color', new THREE.BufferAttribute(lCol, 3));
    lGeo.setAttribute('aSize', new THREE.BufferAttribute(lSize, 1));
    lGeo.setAttribute('aAlpha', new THREE.BufferAttribute(lAlpha, 1));
    lGeo.setAttribute('aPhase', new THREE.BufferAttribute(lPhase, 1));

    const lBaseOp = opacity * 0.82;
    const lMat = createGeodesicParticleMaterial(lBaseOp, loopR, 1.5, 8.0, 1.35);
    shaderMaterials.push(lMat);
    opacityTargets.push({
      apply: (f) => {
        lMat.uniforms.uOpacity.value = lBaseOp * f;
      },
    });
    const arcPts = new THREE.Points(lGeo, lMat);
    selfLoopGroup.add(arcPts);

    // Opposite twin comet tail if there are many internal relations (>= 6)
    if (internalEdgeCount >= 6) {
      const twin = new THREE.Points(lGeo.clone(), lMat);
      twin.rotation.y = Math.PI;
      selfLoopGroup.add(twin);
    }

    const tiltHolder = new THREE.Group();
    tiltHolder.rotation.x = -0.52;
    tiltHolder.rotation.z = 0.34;
    tiltHolder.add(selfLoopGroup);
    group.add(tiltHolder);
  }

  // =========================================================================
  // 5. OPTIONAL ANOMALY EXPOSURE BEACON RING
  // =========================================================================
  let pulseRing: THREE.Mesh | null = null;
  if (hasAnomaly) {
    const pGeo = new THREE.RingGeometry(radius * 1.18, radius * 1.26, 64);
    pGeo.rotateX(-Math.PI / 2);
    const pBaseOp = opacity * 0.78;
    const pMat = new THREE.MeshBasicMaterial({
      color: 0xf59e0b,
      transparent: true,
      opacity: pBaseOp,
      side: THREE.DoubleSide,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    opacityTargets.push({
      apply: (f) => {
        pMat.opacity = pBaseOp * f;
      },
    });
    pulseRing = new THREE.Mesh(pGeo, pMat);
    pulseRing.position.y = -radius * 0.25;
    group.add(pulseRing);
  }

  // Subtle bottom anchor ring for 3D grounding
  const footGeo = new THREE.RingGeometry(radius * 0.62, radius * 0.66, 48);
  footGeo.rotateX(-Math.PI / 2);
  const footBaseOp = opacity * (isExternalAnchor ? 0.14 : 0.22);
  const footMat = new THREE.MeshBasicMaterial({
    color: baseColor,
    transparent: true,
    opacity: footBaseOp,
    side: THREE.DoubleSide,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  });
  opacityTargets.push({
    apply: (f) => {
      footMat.opacity = footBaseOp * f;
    },
  });
  const footMesh = new THREE.Mesh(footGeo, footMat);
  footMesh.position.y = -radius * 1.04;
  group.add(footMesh);

  // Invisible spherical hit proxy for crisp raycasting
  const hitProxy = new THREE.Mesh(
    new THREE.SphereGeometry(radius * 1.16, 12, 12),
    new THREE.MeshBasicMaterial({ visible: false })
  );
  group.add(hitProxy);

  const setDimFactor = (factor: number) => {
    for (let i = 0; i < opacityTargets.length; i++) {
      opacityTargets[i].apply(factor);
    }
  };

  return {
    group,
    shellPoints,
    coreGroup,
    orbitRing,
    selfLoopGroup,
    pulseRing,
    hitProxy,
    shaderMaterials,
    setDimFactor,
  };
}
