
(() => {
  const chart = document.getElementById("traffic-chart");
  const value = document.getElementById("traffic-value");
  const state = document.getElementById("traffic-state");
  const samples = [];
  let previous;

  function draw() {
    const {width, height} = chart.getBoundingClientRect();
    if (!width || !height) return;
    const density = Math.min(window.devicePixelRatio || 1, 2);
    chart.width = width * density;
    chart.height = height * density;
    const ctx = chart.getContext("2d");
    ctx.scale(density, density);
    const left = 36, top = 10, bottom = height - 23;
    const maximum = Math.max(1, ...samples.map(sample => sample.rate));
    ctx.font = "11px system-ui";
    for (let i = 0; i <= 3; i++) {
      const row = top + (bottom - top) / 3 * i;
      ctx.fillStyle = "#9ab0ca";
      ctx.fillText((maximum * (1 - i / 3)).toFixed(1), 0, row + 4);
      ctx.strokeStyle = "#28374e";
      ctx.beginPath();
      ctx.moveTo(left, row);
      ctx.lineTo(width, row);
      ctx.stroke();
    }
    if (samples.length < 2) return;
    const first = samples[0].at, last = samples.at(-1).at;
    const points = samples.map(({at, rate}) => [
      left + (at - first) / (last - first) * (width - left),
      bottom - rate / maximum * (bottom - top)
    ]);
    const fade = ctx.createLinearGradient(0, top, 0, bottom);
    fade.addColorStop(0, "#61daf366");
    fade.addColorStop(1, "#61daf300");
    ctx.beginPath();
    ctx.moveTo(left, bottom);
    for (const [x, y] of points) ctx.lineTo(x, y);
    ctx.lineTo(width, bottom);
    ctx.closePath();
    ctx.fillStyle = fade;
    ctx.fill();
    ctx.beginPath();
    points.forEach(([x, y], i) => i ? ctx.lineTo(x, y) : ctx.moveTo(x, y));
    ctx.strokeStyle = "#61daf3";
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.fillStyle = "#9ab0ca";
    const format = at => new Date(at).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", second: "2-digit"});
    ctx.fillText(format(first), left, height - 4);
    ctx.textAlign = "right";
    ctx.fillText(format(last), width, height - 4);
  }

  async function poll() {
    try {
      if (document.hidden) return;
      const response = await fetch("/api/traffic", {cache: "no-store"});
      if (!response.ok) throw new Error();
      const next = await response.json();
      if (!next.available) throw new Error();
      const at = Date.now();
      if (previous && next.time > previous.time && next.received >= previous.received &&
          next.sent >= previous.sent && next.time - previous.time < 20) {
        const rate = ((next.received - previous.received) + (next.sent - previous.sent)) * 8 / 1e6 / (next.time - previous.time);
        samples.push({at, rate});
        while (samples.length > 720) samples.shift();
        value.textContent = rate.toLocaleString("ru", {maximumFractionDigits: 2});
        state.textContent = "Суммарная скорость интерфейса. До часа измерений в этой вкладке.";
      } else {
        samples.length = 0;
        value.textContent = "—";
        state.textContent = "Ожидаем следующее измерение.";
      }
      previous = next;
      draw();
    } catch {
      previous = undefined;
      samples.length = 0;
      value.textContent = "—";
      state.textContent = "Данные интерфейса TUN недоступны.";
      draw();
    } finally {
      window.setTimeout(poll, 5000);
    }
  }

  new ResizeObserver(draw).observe(chart);
  poll();
})();
