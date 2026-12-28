import { useEffect, useRef } from 'react';
import * as THREE from 'three';

interface Props {
  /** Current slide index — the layer reacts to which capability is being discussed. */
  activeSlide?: number;
  /** 0..1 — global energy/awake level. Default 0.6. */
  energy?: number;
}

interface NodeDef {
  label: string;
  lat: number;
  lon: number;
  /** slide indices that focus this node (for subtle brightening) */
  focusSlides: number[];
}

// 15 modules from the NEXA architecture spec
const NODES: NodeDef[] = [
  { label: 'Threat Intelligence',       lat: 35,  lon: 20,  focusSlides: [5, 6, 11] },
  { label: 'AI Agent Security',         lat: 35,  lon: 92,  focusSlides: [5, 7, 11] },
  { label: 'Quantum Crypto',            lat: 35,  lon: 164, focusSlides: [5, 9, 11] },
  { label: 'Network Security',          lat: 35,  lon: 236, focusSlides: [5, 11] },
  { label: 'Endpoint Security',         lat: 35,  lon: 308, focusSlides: [5, 11] },
  { label: 'Identity & Access',         lat: 0,   lon: 56,  focusSlides: [5, 7, 11] },
  { label: 'Vulnerability Intel',       lat: 0,   lon: 128, focusSlides: [5, 6, 11] },
  { label: 'Code Analysis',             lat: 0,   lon: 200, focusSlides: [5, 6, 11] },
  { label: 'Digital Forensics',         lat: 0,   lon: 272, focusSlides: [5, 6, 11] },
  { label: 'Incident Response',         lat: 0,   lon: 344, focusSlides: [5, 6, 11] },
  { label: 'Security Reporting',        lat: -35, lon: 20,  focusSlides: [5, 11] },
  { label: 'Security Research',         lat: -35, lon: 92,  focusSlides: [5, 6, 11] },
  { label: 'Lab Assessment',            lat: -35, lon: 164, focusSlides: [5, 6, 11] },
  { label: 'Cloud Security',            lat: -35, lon: 236, focusSlides: [5, 9, 11] },
  { label: 'Infrastructure Security',   lat: -35, lon: 308, focusSlides: [5, 9, 11] },
];

const SPHERE_RADIUS = 5.2;
const GOLD = 0xffcc66;
const BLUE = 0x3a8cff;

function latLonToVec3(lat: number, lon: number, r: number): THREE.Vector3 {
  const phi = (90 - lat) * (Math.PI / 180);
  const theta = lon * (Math.PI / 180);
  return new THREE.Vector3(
    r * Math.sin(phi) * Math.cos(theta),
    r * Math.cos(phi),
    r * Math.sin(phi) * Math.sin(theta)
  );
}

function makeLabelSprite(text: string): THREE.Sprite {
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d')!;
  const dpr = 2;
  const fontSize = 22;
  const pad = 8;
  const font = `600 ${fontSize}px Inter, "Segoe UI", system-ui, sans-serif`;
  ctx.font = font;
  const w = Math.ceil(ctx.measureText(text).width) + pad * 2;
  const h = fontSize + pad * 2;
  canvas.width = w * dpr;
  canvas.height = h * dpr;
  ctx.scale(dpr, dpr);
  ctx.font = font;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.shadowColor = 'rgba(60,140,255,0.95)';
  ctx.shadowBlur = 10;
  ctx.fillStyle = '#c8e6ff';
  ctx.fillText(text, w / 2, h / 2);
  const tex = new THREE.CanvasTexture(canvas);
  tex.minFilter = THREE.LinearFilter;
  tex.magFilter = THREE.LinearFilter;
  const mat = new THREE.SpriteMaterial({
    map: tex,
    transparent: true,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
    opacity: 0.95,
  });
  const s = new THREE.Sprite(mat);
  s.scale.set(w * 0.0105, h * 0.0105, 1);
  return s;
}

export default function NexaBrainBackground({ activeSlide = 0, energy = 0.6 }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const activeSlideRef = useRef(activeSlide);
  const energyRef = useRef(energy);

  activeSlideRef.current = activeSlide;
  energyRef.current = energy;

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const isSmall = window.innerWidth < 768;

    // ---------- Scene ----------
    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x03060e);
    scene.fog = new THREE.FogExp2(0x03060e, 0.014);

    const camera = new THREE.PerspectiveCamera(45, container.clientWidth / container.clientHeight, 0.1, 500);
    camera.position.set(0, 1.6, 15);
    camera.lookAt(0, 0, 0);

    const renderer = new THREE.WebGLRenderer({
      antialias: !isSmall,
      alpha: false,
      powerPreference: 'high-performance',
    });
    renderer.setSize(container.clientWidth, container.clientHeight);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, isSmall ? 1.5 : 2));
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.1;
    container.appendChild(renderer.domElement);

    // ---------- Lights ----------
    scene.add(new THREE.AmbientLight(0x1a2a4a, 0.85));
    const goldLight = new THREE.PointLight(0xffaa33, 1.8, 34);
    scene.add(goldLight);
    const blue1 = new THREE.PointLight(0x2266ff, 0.85, 42); blue1.position.set(6, 5, 8); scene.add(blue1);
    const blue2 = new THREE.PointLight(0x2266ff, 0.6, 42); blue2.position.set(-6, -3, 6); scene.add(blue2);

    const root = new THREE.Group();
    scene.add(root);

    // ---------- BRAIN CORE ----------
    const brain = new THREE.Group();
    root.add(brain);

    const hex = new THREE.Mesh(
      new THREE.CylinderGeometry(1.15, 1.15, 0.8, 6),
      new THREE.MeshPhongMaterial({
        color: 0xffaa33,
        emissive: 0x552200,
        shininess: 85,
        transparent: true,
        opacity: 0.92,
      })
    );
    hex.rotation.y = Math.PI / 6;
    brain.add(hex);

    const inner = new THREE.Mesh(
      new THREE.SphereGeometry(0.62, 32, 32),
      new THREE.MeshStandardMaterial({
        color: 0xffcc66,
        emissive: 0x664400,
        emissiveIntensity: 0.9,
        roughness: 0.25,
        metalness: 0.78,
      })
    );
    brain.add(inner);

    // Layered additive halo sprites — creates an illusion of bloom
    const haloLayers: THREE.Sprite[] = [];
    for (let i = 0; i < 3; i++) {
      const mat = new THREE.SpriteMaterial({
        color: 0xffbb55,
        transparent: true,
        opacity: 0.18 - i * 0.05,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      });
      const s = new THREE.Sprite(mat);
      s.scale.set(3.2 + i * 1.6, 3.2 + i * 1.6, 1);
      brain.add(s);
      haloLayers.push(s);
    }

    // Precessing gold ring
    const torus = new THREE.Mesh(
      new THREE.TorusGeometry(1.55, 0.025, 12, 64),
      new THREE.MeshBasicMaterial({ color: GOLD, transparent: true, opacity: 0.58 })
    );
    torus.rotation.x = Math.PI / 2;
    brain.add(torus);

    // Counter-rotating thin blue ring
    const torus2 = new THREE.Mesh(
      new THREE.TorusGeometry(1.85, 0.012, 8, 64),
      new THREE.MeshBasicMaterial({ color: BLUE, transparent: true, opacity: 0.38 })
    );
    torus2.rotation.x = Math.PI / 2.4;
    brain.add(torus2);

    // Gold dust around brain
    const dustCount = isSmall ? 60 : 120;
    const dustGeo = new THREE.BufferGeometry();
    const dustPos = new Float32Array(dustCount * 3);
    const dustBase = new Float32Array(dustCount * 3);
    for (let i = 0; i < dustCount; i++) {
      const r = 1.0 + Math.random() * 1.9;
      const t = Math.random() * Math.PI * 2;
      const p = Math.acos(2 * Math.random() - 1);
      const x = Math.sin(p) * Math.cos(t) * r;
      const y = Math.sin(p) * Math.sin(t) * r * 0.6;
      const z = Math.cos(p) * r;
      dustPos[i * 3] = x; dustPos[i * 3 + 1] = y; dustPos[i * 3 + 2] = z;
      dustBase[i * 3] = x; dustBase[i * 3 + 1] = y; dustBase[i * 3 + 2] = z;
    }
    dustGeo.setAttribute('position', new THREE.BufferAttribute(dustPos, 3));
    const dust = new THREE.Points(
      dustGeo,
      new THREE.PointsMaterial({
        color: 0xffdd88,
        size: 0.06,
        transparent: true,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      })
    );
    brain.add(dust);

    // ---------- NODES ----------
    type NodeRuntime = {
      mesh: THREE.Mesh;
      mat: THREE.MeshStandardMaterial;
      base: number;
      phase: number;
      pos: THREE.Vector3;
      curve: THREE.CatmullRomCurve3;
      line: THREE.Line;
      lineMat: THREE.LineBasicMaterial;
      traveller: THREE.Points;
      travMat: THREE.PointsMaterial;
      travOffset: number;
      travSpeed: number;
      focusSlides: number[];
      focusAmount: number; // smoothed 0..1
      label: THREE.Sprite;
    };
    const nodes: NodeRuntime[] = [];
    const nodeGeo = new THREE.SphereGeometry(0.22, isSmall ? 12 : 20, isSmall ? 12 : 20);

    NODES.forEach((n, idx) => {
      const pos = latLonToVec3(n.lat, n.lon, SPHERE_RADIUS);

      const mat = new THREE.MeshStandardMaterial({
        color: BLUE,
        emissive: BLUE,
        emissiveIntensity: 0.85,
        roughness: 0.3,
        metalness: 0.2,
      });
      const mesh = new THREE.Mesh(nodeGeo, mat);
      mesh.position.copy(pos);
      root.add(mesh);

      // Label sprite
      const label = makeLabelSprite(n.label);
      label.position.copy(pos).add(pos.clone().normalize().multiplyScalar(0.55));
      root.add(label);

      // Connection curve (arcs slightly upward)
      const mid = pos.clone().multiplyScalar(0.55);
      mid.y += 0.4;
      const curve = new THREE.CatmullRomCurve3([new THREE.Vector3(0, 0, 0), mid, pos.clone()]);
      const pts = curve.getPoints(48);
      const lineGeo = new THREE.BufferGeometry().setFromPoints(pts);
      const lineMat = new THREE.LineBasicMaterial({
        color: BLUE,
        transparent: true,
        opacity: 0.22,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      });
      const line = new THREE.Line(lineGeo, lineMat);
      root.add(line);

      // Travelling packet along the curve
      const tGeo = new THREE.BufferGeometry();
      tGeo.setAttribute('position', new THREE.BufferAttribute(new Float32Array(3), 3));
      const tMat = new THREE.PointsMaterial({
        color: 0x88ccff,
        size: 0.14,
        transparent: true,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      });
      const trav = new THREE.Points(tGeo, tMat);
      root.add(trav);

      nodes.push({
        mesh,
        mat,
        base: 1,
        phase: idx * 0.7,
        pos,
        curve,
        line,
        lineMat,
        traveller: trav,
        travMat: tMat,
        travOffset: Math.random(),
        travSpeed: 0.14 + Math.random() * 0.1,
        focusSlides: n.focusSlides,
        focusAmount: 0,
        label,
      });
    });

    // ---------- Ambient particle field ----------
    const ambCount = isSmall ? 120 : 260;
    const ambGeo = new THREE.BufferGeometry();
    const ambPos = new Float32Array(ambCount * 3);
    for (let i = 0; i < ambCount; i++) {
      ambPos[i * 3] = (Math.random() - 0.5) * 32;
      ambPos[i * 3 + 1] = (Math.random() - 0.5) * 22;
      ambPos[i * 3 + 2] = (Math.random() - 0.5) * 22;
    }
    ambGeo.setAttribute('position', new THREE.BufferAttribute(ambPos, 3));
    const ambient = new THREE.Points(
      ambGeo,
      new THREE.PointsMaterial({
        color: 0x4a8cff,
        size: 0.05,
        transparent: true,
        opacity: 0.55,
        blending: THREE.AdditiveBlending,
        depthWrite: false,
      })
    );
    scene.add(ambient);

    // ---------- Resize ----------
    const handleResize = () => {
      if (!container) return;
      const w = container.clientWidth;
      const h = container.clientHeight;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    window.addEventListener('resize', handleResize);

    // ---------- Animation ----------
    let raf = 0;
    const clock = new THREE.Clock();

    const animate = () => {
      raf = requestAnimationFrame(animate);
      const t = clock.getElapsedTime();
      const currentEnergy = energyRef.current;
      const slide = activeSlideRef.current;

      // Celebration mode: the final proposal slide (index 11) lights the whole network.
      const isProposalSlide = slide === 11;

      if (!reduceMotion) {
        // Slightly faster rotation during the proposal "celebration"
        root.rotation.y = t * (isProposalSlide ? 0.10 : 0.07);
        // Gentle camera breathing
        camera.position.x = Math.sin(t * 0.15) * 0.6;
        camera.position.y = 1.6 + Math.sin(t * 0.22) * 0.15;
        camera.lookAt(0, 0, 0);
      }

      // Brain pulse — stronger on the proposal slide
      const pulseAmt = reduceMotion ? 0 : 1;
      const energyMult = isProposalSlide ? 1.35 : 1;
      const pulse = 1 + Math.sin(t * 1.4) * 0.06 * pulseAmt * (0.6 + currentEnergy * 0.8) * energyMult;
      inner.scale.setScalar(pulse);
      torus.scale.setScalar(1 + Math.sin(t * 0.9) * 0.04 * pulseAmt * energyMult);
      torus.rotation.z = t * (isProposalSlide ? 0.35 : 0.25);
      torus2.rotation.z = -t * (isProposalSlide ? 0.28 : 0.18);
      torus2.rotation.x = Math.PI / 2.4 + Math.sin(t * 0.4) * 0.15;

      // Halo breathing — brighter on the proposal slide
      const haloBoost = isProposalSlide ? 1.5 : 1;
      haloLayers.forEach((h, i) => {
        const hs = 1 + Math.sin(t * 1.2 + i * 0.8) * 0.05;
        h.scale.set((3.2 + i * 1.6) * hs * haloBoost, (3.2 + i * 1.6) * hs * haloBoost, 1);
        (h.material as THREE.SpriteMaterial).opacity =
          (0.18 - i * 0.05) * (0.7 + currentEnergy * 0.6) * haloBoost;
      });

      // Gold light flicker
      goldLight.intensity =
        (1.6 + Math.sin(t * 2.3) * 0.25 * currentEnergy) * (isProposalSlide ? 1.35 : 1);

      // Dust turbulence
      if (!reduceMotion) {
        const posAttr = dustGeo.getAttribute('position') as THREE.BufferAttribute;
        for (let i = 0; i < dustCount; i++) {
          const bx = dustBase[i * 3];
          const by = dustBase[i * 3 + 1];
          const bz = dustBase[i * 3 + 2];
          const n1 = Math.sin(t * 0.6 + bx * 1.7) * 0.06;
          const n2 = Math.cos(t * 0.5 + by * 1.3) * 0.06;
          const n3 = Math.sin(t * 0.4 + bz * 1.1) * 0.06;
          posAttr.setXYZ(i, bx + n1, by + n2, bz + n3);
        }
        posAttr.needsUpdate = true;
      }

      // Nodes: pulse, focus, hover
      nodes.forEach((n, idx) => {
        // Smoothly approach focus target
        const shouldFocus = n.focusSlides.includes(slide) ? 1 : 0;
        n.focusAmount += (shouldFocus - n.focusAmount) * 0.08;

        const basePulse = 1 + Math.sin(t * 1.6 + n.phase) * 0.14 * (reduceMotion ? 0 : 1);
        const focusScale = 1 + n.focusAmount * 0.55;
        n.mesh.scale.setScalar(basePulse * focusScale);

        // Emissive + color ramp toward bright cyan when focused
        const baseEmissive = 0.85 + n.focusAmount * 1.1;
        n.mat.emissiveIntensity = baseEmissive;
        n.mat.color.setHex(BLUE).lerp(new THREE.Color(0x66ccff), n.focusAmount);
        n.mat.emissive.setHex(BLUE).lerp(new THREE.Color(0x88ddff), n.focusAmount);

        // Connection line: brighter when focused
        n.lineMat.opacity = 0.22 + n.focusAmount * 0.55;
        n.lineMat.color.setHex(BLUE).lerp(new THREE.Color(0x88ccff), n.focusAmount);

        // Travelling particle along curve
        if (!reduceMotion) {
          const u = (t * n.travSpeed + n.travOffset) % 1;
          const uu = u < 0.5 ? u * 2 : (1 - u) * 2; // ping-pong
          const p = n.curve.getPointAt(uu);
          const attr = n.traveller.geometry.getAttribute('position') as THREE.BufferAttribute;
          attr.setXYZ(0, p.x, p.y, p.z);
          attr.needsUpdate = true;
        }
        n.travMat.size = 0.14 + n.focusAmount * 0.22;
        n.travMat.opacity = 0.9 + n.focusAmount * 0.1;

        // Label: brighter when focused
        (n.label.material as THREE.SpriteMaterial).opacity = 0.7 + n.focusAmount * 0.3;
      });

      // Ambient drift
      if (!reduceMotion) {
        ambient.rotation.y = t * 0.015;
        ambient.rotation.x = Math.sin(t * 0.1) * 0.05;
      }

      renderer.render(scene, camera);
    };
    animate();

    // ---------- Cleanup ----------
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('resize', handleResize);
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
      scene.traverse((obj) => {
        const any = obj as any;
        if (any.geometry) any.geometry.dispose?.();
        if (any.material) {
          const mats = Array.isArray(any.material) ? any.material : [any.material];
          mats.forEach((m: any) => {
            m.map?.dispose?.();
            m.dispose?.();
          });
        }
      });
    };
  }, []);

  return (
    <div
      ref={containerRef}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0"
      style={{ background: '#060a15' }}
    />
  );
}