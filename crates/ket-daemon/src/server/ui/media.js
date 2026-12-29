async function renderMediaReview(container, sup, apiFetch) {
  const box = document.createElement("section");
  container.replaceChildren(box);
  const ext = sup.filePath?.split(".").pop()?.toLowerCase();
  const mime = {png:"image/png", webp:"image/webp", jpg:"image/jpeg", jpeg:"image/jpeg",
    svg:"image/svg+xml", wav:"audio/wav", flac:"audio/flac"}[ext];
  if (!mime || sup.variants.length < 2) return;
  const audio = mime.startsWith("audio");
  const urls = [];
  const observer = new MutationObserver(() => {
    if (!box.isConnected) {
      urls.forEach(url => URL.revokeObjectURL(url));
      observer.disconnect();
    }
  });
  observer.observe(container, {childList:true});
  const add = (tag, text) => {
    const el = document.createElement(tag);
    if (text) el.textContent = text;
    box.append(el);
    return el;
  };
  const context = (width, height) => {
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    return canvas.getContext("2d");
  };
  try {
    const status = add("p", "Loading variants…");
    const pair = await Promise.all([0,1].map(async i => {
      const response = await apiFetch("/api/ui/media/" + encodeURIComponent(sup.nodeId) + "/" + i);
      if (!response.ok || response.body.patchId !== sup.variants[i].patchId) throw Error();
      const data = Uint8Array.from(atob(response.body.data), c => c.charCodeAt(0));
      if (!box.isConnected) throw Error();
      let payload = data;
      if (ext === "svg" && sup.name.startsWith("id:")) {
        const doc = new DOMParser().parseFromString(new TextDecoder().decode(data), "image/svg+xml");
        const id = sup.name.slice(3);
        const symbol = doc.getElementById(id);
        if (symbol?.localName === "symbol") {
          const use = doc.createElementNS("http://www.w3.org/2000/svg", "use");
          use.setAttribute("href", "#" + id);
          doc.documentElement.append(use);
          payload = new XMLSerializer().serializeToString(doc);
        }
      }
      const url = URL.createObjectURL(new Blob([payload], {type:response.body.tile ? "image/png" : mime}));
      urls.push(url);
      if (audio) {
        const buffer = await new OfflineAudioContext(1, 1, 44100).decodeAudioData(data.buffer);
        const wave = context(900, 160);
        const samples = buffer.getChannelData(0);
        wave.fillStyle = i ? "#f39763" : "#4ebcba";
        for (let x = 0; x < 900; x++) {
          let peak = 0;
          for (let j = Math.floor(x*samples.length/900); j < (x+1)*samples.length/900; j++)
            peak = Math.max(peak, Math.abs(samples[j]));
          wave.fillRect(x, 80-peak*79, 1, 1+peak*158);
        }
        const rate = ext === "wav" ? new DataView(data.buffer).getUint32(24,true) :
          new DataView(data.buffer).getUint32(18,false) >>> 12;
        return {img:wave.canvas, url, size:data.length, meta:buffer.duration.toFixed(3)+" s · "+rate+" Hz"};
      }
      const img = new Image();
      img.src = url;
      await img.decode();
      return {img, size:data.length, meta:(response.body.tile ? response.body.tile+" · " : "")+img.naturalWidth+" × "+img.naturalHeight};
    }));
    if (!box.isConnected) return;
    const [a,b] = pair;
    status.textContent = "A · "+a.meta+" · "+a.size+" B   /   B · "+b.meta+" · "+b.size+" B   (Δ "+(b.size-a.size)+" B)";
    status.className = "pill";
    if (audio) {
      const player = add("audio");
      player.controls = true;
      player.src = a.url;
      pair.forEach(({url,img},i) => {
        add("button",i ? "Play B" : "Play A").onclick = () => {
          const at = player.currentTime;
          player.src = url;
          player.currentTime = at;
          player.play();
        };
        box.append(img);
      });
      return;
    }
    const w = Math.max(a.img.naturalWidth,b.img.naturalWidth);
    const h = Math.max(a.img.naturalHeight,b.img.naturalHeight);
    if (!w || !h || w*h > 16777216 || w > 8192 || h > 8192) throw Error();
    const mode = add("select");
    mode.setAttribute("aria-label","Comparison");
    for (const name of ["Side by side","Swipe","Onion skin","Dirty tiles"]) mode.add(new Option(name));
    const slider = add("input");
    slider.type = "range";
    slider.setAttribute("aria-label","Split or opacity");
    const out = add("canvas");
    const legend = add("p");
    function draw() {
      const m = mode.selectedIndex, fraction = slider.valueAsNumber / 100;
      slider.hidden = m !== 1 && m !== 2;
      out.width = m ? w : w*2;
      out.height = h;
      const ctx = out.getContext("2d");
      ctx.drawImage(a.img,0,0);
      legend.textContent = "";
      if (m === 3) {
        const other = context(w,h);
        other.drawImage(b.img,0,0);
        const left = ctx.getImageData(0,0,w,h), right = other.getImageData(0,0,w,h);
        const dirty = new Set();
        for (let i=0; i<left.data.length; i+=4) {
          const changed = [0,1,2,3].some(j => left.data[i+j] !== right.data[i+j]);
          if (changed) {
            left.data.set([255,73,43,255],i);
            dirty.add(Math.floor(i/4/w/128)*w+Math.floor((i/4%w)/128));
          } else left.data[i+3] *= 0.28;
        }
        ctx.putImageData(left,0,0);
        ctx.strokeStyle = "#ff9944";
        for (const tile of dirty) ctx.strokeRect((tile%w)*128, Math.floor(tile/w)*128,128,128);
        legend.textContent = dirty.size+" changed tiles · red pixels differ";
        return;
      }
      if (m === 1) {
        ctx.beginPath();
        ctx.rect(w*fraction,0,w,h);
        ctx.clip();
        ctx.clearRect(0,0,w,h);
      }
      ctx.globalAlpha = m === 2 ? fraction : 1;
      ctx.drawImage(b.img,m ? 0 : w,0);
    }
    mode.onchange = slider.oninput = draw;
    draw();
  } catch {
    box.textContent = "Preview unavailable. Review the variant details below.";
  }
}
