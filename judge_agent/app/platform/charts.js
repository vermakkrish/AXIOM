/* AXIOM's small, dependency-free SVG chart library. Null means missing evidence. */
window.AXCharts = (() => {
  const NS = 'http://www.w3.org/2000/svg';
  const make = (parent, name, attrs = {}, label) => {
    const node = document.createElementNS(NS, name);
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, String(value));
    if (label !== undefined) node.textContent = String(label);
    parent.appendChild(node);
    return node;
  };
  const numeric = value => typeof value === 'number' && Number.isFinite(value) ? value : null;
  const clean = svg => { svg.replaceChildren(); svg.setAttribute('viewBox', '0 0 760 300'); };
  const title = (node, value) => make(node, 'title', {}, value);

  function line(svg, labels, series, { unit = '/ 100', fixed100 = true } = {}) {
    clean(svg);
    const values = series.flatMap(item => item.values).map(numeric).filter(v => v !== null);
    if (!labels.length || !values.length) return false;
    const left = 55, right = 735, top = 28, bottom = 238;
    const maximum = fixed100 ? 100 : Math.max(1, Math.ceil(Math.max(...values) * 1.1));
    const x = index => labels.length === 1 ? (left + right) / 2 :
      left + (right - left) * index / (labels.length - 1);
    const y = value => bottom - Math.max(0, Math.min(maximum, value)) / maximum * (bottom - top);
    for (let step = 0; step <= 4; step++) {
      const value = maximum * step / 4, yy = y(value);
      make(svg, 'line', {x1:left, y1:yy, x2:right, y2:yy, stroke:'#e1e7ef'});
      make(svg, 'text', {x:left-12, y:yy+4, fill:'#64748b', 'text-anchor':'end', 'font-size':12},
        Number.isInteger(value) ? value : value.toFixed(1));
    }
    make(svg, 'text', {x:8, y:14, fill:'#64748b', 'font-size':12}, unit);
    const interval = Math.max(1, Math.ceil(labels.length / 7));
    labels.forEach((label, index) => {
      if (index % interval && index !== labels.length - 1) return;
      make(svg, 'text', {x:x(index), y:bottom+27, fill:'#526278',
        'text-anchor':'middle', 'font-size':12}, String(label).slice(0, 16));
    });
    for (const item of series) {
      let segment = [];
      const flush = () => {
        if (segment.length > 1) make(svg, 'polyline', {
          points:segment.map(point => point.join(',')).join(' '), fill:'none',
          stroke:item.color, 'stroke-width':3, 'stroke-linecap':'round',
          'stroke-linejoin':'round', 'stroke-dasharray':item.dashed ? '7 5' : ''});
        segment = [];
      };
      item.values.forEach((raw, index) => {
        const value = numeric(raw);
        if (value === null) { flush(); return; }
        segment.push([x(index), y(value)]);
      });
      flush();
      item.values.forEach((raw, index) => {
        const value = numeric(raw);
        if (value === null) return;
        const point = make(svg, 'circle', {cx:x(index), cy:y(value), r:5,
          fill:item.color, stroke:'#fff', 'stroke-width':2});
        title(point, `${item.name} · ${labels[index]}: ${value.toFixed(2)}${unit}`);
      });
    }
    return true;
  }

  function bars(svg, rows, { unit = 'attempts', max = null, color = '#2866cb' } = {}) {
    clean(svg);
    const valid = rows.filter(row => numeric(row.value) !== null);
    if (!valid.length) return false;
    const height = Math.max(120, valid.length * 38 + 25), end = 704, start = 185;
    svg.setAttribute('viewBox', `0 0 760 ${height}`);
    const largest = max ?? Math.max(1, ...valid.map(row => row.value));
    valid.forEach((row, index) => {
      const y = 12 + index * 38, width = Math.max(0, Math.min(1, row.value / largest)) * (end - start);
      make(svg, 'text', {x:start-12, y:y+16, 'text-anchor':'end', fill:'#526278',
        'font-size':12}, row.label.length > 23 ? row.label.slice(0, 22) + '…' : row.label);
      make(svg, 'rect', {x:start, y, width:end-start, height:21, rx:4, fill:'#edf1f6'});
      const bar = make(svg, 'rect', {x:start, y, width, height:21, rx:4, fill:row.color || color});
      title(bar, `${row.label}: ${row.value} ${unit}`);
      make(svg, 'text', {x:end+10, y:y+16, fill:'#26364d', 'font-size':12}, row.value);
    });
    return true;
  }

  function donut(svg, rows, onSelect) {
    clean(svg); svg.setAttribute('viewBox', '0 0 300 250');
    const valid = rows.filter(row => numeric(row.value) !== null && row.value > 0);
    const sum = valid.reduce((total, row) => total + row.value, 0);
    if (!sum) return false;
    let used = 0;
    for (const row of valid) {
      const segment = make(svg, 'circle', {cx:125, cy:122, r:70, fill:'none',
        stroke:row.color, 'stroke-width':26, 'stroke-dasharray':`${row.value/sum*440} 440`,
        'stroke-dashoffset':-used/sum*440, transform:'rotate(-90 125 122)',
        tabindex: onSelect ? 0 : -1, role:onSelect ? 'button' : 'img',
        'aria-label':`${row.label}: ${row.value}`});
      title(segment, `${row.label}: ${row.value}`);
      if (onSelect) {
        segment.addEventListener('click', () => onSelect(row.label));
        segment.addEventListener('keydown', event => {
          if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onSelect(row.label); }
        });
      }
      used += row.value;
    }
    make(svg, 'text', {x:125, y:129, 'text-anchor':'middle', fill:'#18263d',
      'font-size':28, 'font-weight':800}, sum);
    make(svg, 'text', {x:125, y:150, 'text-anchor':'middle', fill:'#64748b',
      'font-size':11}, 'Judge-detected');
    return true;
  }
  return {line, bars, donut};
})();
