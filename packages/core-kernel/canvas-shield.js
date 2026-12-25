export function stripColoredStampsFromImageData(imageData) {
  const d = imageData.data;

  for (let i = 0; i < d.length; i += 4) {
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

    const isBlueStamp = hue >= 190 && hue <= 260 && sat > 0.28;
    const isRedStamp = (hue >= 335 || hue <= 20) && sat > 0.32;

    if (isBlueStamp || isRedStamp) {
      d[i] = 255;
      d[i + 1] = 255;
      d[i + 2] = 255;
    }
  }

  return imageData;
}
