<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue';
import BrandMark from './BrandMark.vue';

// Painel de marca do login. A teia animada é a do mockup (canvas 2D, reage ao ponteiro);
// com prefers-reduced-motion desenha um único quadro estático.
const panel = ref<HTMLElement | null>(null);
const canvas = ref<HTMLCanvasElement | null>(null);
let frame = 0;
let stopWeb = () => {};

function startWeb(host: HTMLElement, el: HTMLCanvasElement): () => void {
  const ctx = el.getContext('2d');
  if (!ctx) return () => {};
  const N = 90;
  const pointer = { x: -1e4, y: -1e4 };
  let burst: { x: number; y: number; t: number } | null = null;
  const dpr = window.devicePixelRatio || 1;
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const pts = Array.from({ length: N }, () => ({ x: Math.random(), y: Math.random(), vx: (Math.random() - .5) * .0005, vy: (Math.random() - .5) * .0005, r: 1.2 + Math.random() * 1.6, ph: Math.random() * 6.28 }));
  const rect = () => el.getBoundingClientRect();
  const onMove = (e: MouseEvent) => { const r = rect(); pointer.x = e.clientX - r.left; pointer.y = e.clientY - r.top; };
  const onLeave = () => { pointer.x = -1e4; pointer.y = -1e4; };
  const onClick = (e: MouseEvent) => { const r = rect(); burst = { x: e.clientX - r.left, y: e.clientY - r.top, t: performance.now() }; };
  if (!reduced) { host.addEventListener('mousemove', onMove); host.addEventListener('mouseleave', onLeave); host.addEventListener('click', onClick); }
  const t0 = performance.now();

  const draw = (now: number) => {
    const W = el.clientWidth, H = el.clientHeight;
    if (el.width !== Math.round(W * dpr)) { el.width = W * dpr; el.height = H * dpr; }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, W, H);
    const tt = (now - t0) / 1000;
    for (const p of pts) {
      if (!reduced) {
        p.x += p.vx; p.y += p.vy;
        if (p.x < 0 || p.x > 1) p.vx *= -1;
        if (p.y < 0 || p.y > 1) p.vy *= -1;
        const dx = pointer.x - p.x * W, dy = pointer.y - p.y * H, d = Math.hypot(dx, dy);
        if (d < 220) { const f = (1 - d / 220) * .012; p.x += dx / W * f; p.y += dy / H * f; }
        if (burst) {
          const bx = burst.x - p.x * W, by = burst.y - p.y * H, bd = Math.hypot(bx, by), age = (now - burst.t) / 600;
          if (age < 1 && bd < 260) { const f = (1 - age) * (1 - bd / 260) * .02; p.x -= bx / W * f; p.y -= by / H * f; }
        }
      }
    }
    if (burst && now - burst.t > 600) burst = null;
    ctx.lineWidth = 1;
    for (let i = 0; i < N; i++) for (let j = i + 1; j < N; j++) {
      const a = pts[i], b = pts[j], d = Math.hypot((a.x - b.x) * W, (a.y - b.y) * H);
      if (d < 120) { ctx.strokeStyle = `rgba(143,163,156,${((1 - d / 120) * .32).toFixed(3)})`; ctx.beginPath(); ctx.moveTo(a.x * W, a.y * H); ctx.lineTo(b.x * W, b.y * H); ctx.stroke(); }
    }
    let near = 0;
    for (const p of pts) {
      const px = p.x * W, py = p.y * H, d = Math.hypot(pointer.x - px, pointer.y - py);
      if (d < 200) { near++; ctx.strokeStyle = `rgba(45,197,178,${((1 - d / 200) * .8).toFixed(3)})`; ctx.lineWidth = 1.4; ctx.beginPath(); ctx.moveTo(px, py); ctx.lineTo(pointer.x, pointer.y); ctx.stroke(); }
      const glow = d < 200 ? 1 - d / 200 : 0, pulse = .6 + .4 * Math.sin(tt * 1.5 + p.ph);
      ctx.fillStyle = glow > 0 ? `rgba(45,197,178,${(.45 + glow * .55).toFixed(3)})` : `rgba(143,163,156,${(.35 * pulse).toFixed(3)})`;
      ctx.beginPath(); ctx.arc(px, py, p.r + glow * 2.5, 0, 6.283); ctx.fill();
    }
    if (pointer.x > -1e3) {
      ctx.strokeStyle = 'rgba(45,197,178,.9)'; ctx.lineWidth = 1.5; ctx.fillStyle = '#2DC5B2';
      ctx.beginPath(); ctx.arc(pointer.x, pointer.y, 5, 0, 6.283); ctx.fill();
      const R = 22 + Math.sin(tt * 3) * 3;
      ctx.beginPath();
      for (let k = 0; k < 8; k++) { const ang = k * Math.PI / 4, x = pointer.x + Math.cos(ang) * R, y = pointer.y + Math.sin(ang) * R; if (k) ctx.lineTo(x, y); else ctx.moveTo(x, y); }
      ctx.closePath(); ctx.stroke();
      ctx.fillStyle = 'rgba(238,243,240,.7)'; ctx.font = '500 10px "JetBrains Mono", monospace'; ctx.fillText(`${near} nós ao alcance`, pointer.x + 30, pointer.y + 4);
    }
    if (!reduced) frame = requestAnimationFrame(draw);
  };
  frame = requestAnimationFrame(draw);
  return () => {
    cancelAnimationFrame(frame);
    host.removeEventListener('mousemove', onMove); host.removeEventListener('mouseleave', onLeave); host.removeEventListener('click', onClick);
  };
}

onMounted(() => { if (panel.value && canvas.value) stopWeb = startWeb(panel.value, canvas.value); });
onBeforeUnmount(() => stopWeb());

const FEATURES = [
  { icon: 'M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z', title: 'Isolamento por organização', text: 'Dados e permissões separados por organização, com a autorização final no SERVER.' },
  { icon: 'M4 10h16v11H4zM8 10V7a4 4 0 018 0v3', title: 'Autenticação com segundo fator', text: 'Senha e código do autenticador (TOTP) em toda entrada.' },
  { icon: 'M12 3a9 9 0 100 18 9 9 0 000-18zM12 7v5l3 2', title: 'Auditoria das alterações', text: 'Mudanças administrativas registradas pelo SERVER.' },
];
</script>

<template>
  <section ref="panel" class="login-panel" aria-label="Tarantula">
    <canvas ref="canvas" class="login-canvas" aria-hidden="true"></canvas>
    <div class="login-brand">
      <BrandMark variant="login" />
      <div><div class="login-brand-name">Tarantula</div><div class="login-brand-sub">Network Config Manager</div></div>
    </div>
    <div class="login-pitch">
      <p class="login-headline">Administração técnica de ativos de rede</p>
      <ul class="login-features">
        <li v-for="feature in FEATURES" :key="feature.title">
          <span class="login-feature-icon"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="feature.icon" /></svg></span>
          <span><span class="login-feature-title">{{ feature.title }}</span><span class="login-feature-text">{{ feature.text }}</span></span>
        </li>
      </ul>
    </div>
    <div class="login-hint"><span>mova o mouse — a teia reage</span></div>
  </section>
</template>
