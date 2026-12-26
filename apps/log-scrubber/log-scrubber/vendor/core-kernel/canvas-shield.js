export function stripColoredStampsFromImageData(imageData) {
  const d = imageData.data;
  const w = imageData.width;
  const h = imageData.height;
  const mask = new Uint8Array(w * h);

  for (let i = 0, p = 0; i < d.length; i += 4, p++) {
    const r = d[i] / 255;
    const g = d[i + 1] / 255;
    const b = d[i + 2] / 255;

    const max = Math.max(r, g, b);
    const min = Math.min(r, g, b);
    const delta = max - min;
    const sat = max === 0 ? 0 : delta / max;

    let hue = 0;
    if (delta !== 0) {
      if (max === r) hue = ((g - b) / delta) % 6;
      else if (max === g) hue = (b - r) / delta + 2;
      else hue = (r - g) / delta + 4;
      hue = Math.round(hue * 60);
      if (hue < 0) hue += 360;
    }

    const isBlueStamp = hue >= 175 && hue <= 275 && sat > 0.12 && max > 0.14;
    const isRedStamp = (hue >= 330 || hue <= 25) && sat > 0.16 && max > 0.14;

    if (isBlueStamp || isRedStamp) {
      mask[p] = 1;
    }
  }

  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const p = y * w + x;
      let hit = mask[p] === 1;
      if (!hit) {
        for (let dy = -1; dy <= 1 && !hit; dy++) {
          const ny = y + dy;
          if (ny < 0 || ny >= h) continue;
          for (let dx = -1; dx <= 1; dx++) {
            const nx = x + dx;
            if (nx < 0 || nx >= w) continue;
            if (mask[ny * w + nx] === 1) {
              const idx = p * 4;
              const max = Math.max(d[idx], d[idx + 1], d[idx + 2]) / 255;
              const min = Math.min(d[idx], d[idx + 1], d[idx + 2]) / 255;
              const sat = max === 0 ? 0 : (max - min) / max;
              if (sat > 0.05 || max > 0.45) {
                hit = true;
                break;
              }
            }
          }
        }
      }
      if (hit) {
        const idx = p * 4;
        d[idx] = 255;
        d[idx + 1] = 255;
        d[idx + 2] = 255;
      }
    }
  }

  return imageData;
}