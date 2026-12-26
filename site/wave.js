const canvas = document.querySelector("canvas");
const ctx = canvas.getContext("2d");
const { sin, cos, PI } = Math;
const tau = PI * 2;
const motion = document.querySelector("#motion");
const reduced = matchMedia("(prefers-reduced-motion: reduce)");
let paused = reduced.matches;
let visible = false;
let time = 0;
let frame, last;

// Keep the star field and wave particles stable across frames and resizes.
let seed = 123;
function random() {
  seed = (seed * 16807) % 2147483647;
  return seed / 2147483647;
}
const stars = Array.from({ length: 850 }, () => [random() * 840 - 420, random() * 636 - 318, random()]);
const particles = Array.from({ length: 3600 }, () => [random() * tau, random() * 2 - 1, random()]);

function glow(x, y, r, color) {
  const light = ctx.createRadialGradient(x, y, 0, x, y, r);
  light.addColorStop(0, color);
  light.addColorStop(1, "transparent");
  ctx.fillStyle = light;
  ctx.fillRect(x - r, y - r, r * 2, r * 2);
}

function draw() {
  const scale = canvas.width / 840;
  ctx.setTransform(scale, 0, 0, scale, canvas.width / 2, canvas.height / 2);
  ctx.clearRect(-425, -325, 850, 650);
  ctx.globalCompositeOperation = "lighter";
  for (const [x, y, s] of stars) {
    ctx.globalAlpha = s * Math.max(0, 1 - (x / 420) ** 2 - (y / 318) ** 2) * (0.7 + 0.3 * sin(time + x));
    ctx.fillStyle = "#d2cfff";
    ctx.fillRect(x, y, s * 1.9, s * 1.9);
  }
  ctx.globalAlpha = 1;
  ctx.rotate(-0.33);
  glow(-150, 0, 226, "#4716b74d");
  glow(150, 0, 220, "#004fb949");
  const gradient = ctx.createLinearGradient(-300, 0, 300, 0);
  gradient.addColorStop(0, "#d977ff");
  gradient.addColorStop(0.32, "#8d43ff");
  gradient.addColorStop(0.58, "#4845ff");
  gradient.addColorStop(1, "#33dfff");
  ctx.strokeStyle = gradient;
  ctx.fillStyle = gradient;
  // A family of figure-eight curves. Vary the phase and radius across
  // the ribbon so the strands fold around each other at the crossing.
  const phase = time * 0.55;
  for (let i = 0; i <= 120; i++) {
    const u = i / 60 - 1;
    const shift = u * 0.52;
    ctx.beginPath();
    for (let j = 0; j <= 400; j++) {
      const t = (j * tau) / 400;
      const x = (263 + 32 * cos(3 * t + phase + 2 * u) + 18 * u) * cos(t);
      const y = (126 + 24 * sin(3 * t - phase + u)) * sin(2 * t + shift) + 23 * u * cos(t);
      ctx.lineTo(x, y);
    }
    ctx.closePath();
    ctx.lineWidth = i % 10 ? 0.72 : 1.15;
    ctx.globalAlpha = i % 10 ? 0.29 : 0.57;
    ctx.stroke();
  }
  for (const [a, u, s] of particles) {
    const t = a + time * 0.13;
    const drift = (1 - s) ** 3;
    const x = (263 + 32 * cos(3 * t + phase + 2 * u) + 18 * u + drift * 110 * sin(a * 240)) * cos(t);
    const y =
      (126 + 24 * sin(3 * t - phase + u)) * sin(2 * t + u * 0.52) +
      23 * u * cos(t) +
      drift * 125 * cos(a * 840);
    ctx.globalAlpha = 0.25 + s * 0.75;
    ctx.fillRect(x, y, s * 1.8 + 0.5, s * 1.8 + 0.5);
  }
  for (let i = 0; i < 2; i++) {
    ctx.save();
    ctx.rotate(i ? 0.54 : -0.38);
    ctx.globalAlpha = 0.37;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.ellipse(0, 0, 344, 118, 0, 0, tau);
    ctx.stroke();
    const angle = i ? 3.6 + time * 0.15 : 0.65 - time * 0.18;
    const x = 344 * cos(angle),
      y = 118 * sin(angle);
    ctx.globalAlpha = 1;
    glow(x, y, 24, i ? "#b356ff" : "#008aff");
    glow(x, y, 10, "white");
    ctx.fillStyle = "white";
    ctx.beginPath();
    ctx.arc(x, y, 3.5, 0, tau);
    ctx.fill();
    ctx.restore();
  }
  ctx.globalAlpha = 1;
  glow(0, 0, 66, "#6744ff88");
}

function tick(now) {
  if (now - last >= 32) {
    time += Math.min(now - last, 60) / 1000;
    last = now;
    draw();
  }
  frame = requestAnimationFrame(tick);
}
function update() {
  cancelAnimationFrame(frame);
  document.body.classList.toggle("paused", paused);
  motion.title = paused ? "Play animations" : "Pause animations";
  motion.setAttribute("aria-label", motion.title);
  last = performance.now();
  if (!paused && visible) frame = requestAnimationFrame(tick);
}
motion.onclick = () => {
  paused = !paused;
  update();
};
reduced.onchange = () => {
  paused = reduced.matches;
  update();
};
new ResizeObserver(() => {
  canvas.width = Math.round(canvas.clientWidth * Math.min(devicePixelRatio, 2));
  canvas.height = Math.round(canvas.width / 1.32);
  draw();
}).observe(canvas);
new IntersectionObserver(([entry]) => {
  visible = entry.isIntersecting;
  update();
}).observe(canvas);
update();
