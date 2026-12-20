/* ops-portal rum v2.3.1 | (c) Orbital Systems */
(function () {
  'use strict';
  var cfg = window.__APP_CFG || {};
  var endpoint = cfg.collectPath || '/collect';

  function canvasId() {
    try {
      var c = document.createElement('canvas'); c.width = 200; c.height = 50;
      var x = c.getContext('2d'); if (!x) return null;
      x.textBaseline = 'alphabetic'; x.font = "14px 'Arial'";
      x.fillStyle = '#f60'; x.fillRect(125, 1, 62, 20);
      x.fillStyle = '#069'; x.fillText('Orbital ops portal 2.3', 2, 15);
      var d = c.toDataURL(), h = 0;
      for (var i = 0; i < d.length; i++) { h = ((h << 5) - h) + d.charCodeAt(i); h |= 0; }
      return 'cv_' + Math.abs(h).toString(16);
    } catch (e) { return null; }
  }

  function gpu() {
    try {
      var gl = document.createElement('canvas').getContext('webgl');
      var ext = gl && gl.getExtension('WEBGL_debug_renderer_info');
      return ext ? { vendor: gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) || '', renderer: gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '' } : null;
    } catch (e) { return null; }
  }

  function env() {
    return {
      timezone: (window.Intl && Intl.DateTimeFormat) ? Intl.DateTimeFormat().resolvedOptions().timeZone : null,
      platform: navigator.platform || null,
      cores: navigator.hardwareConcurrency || null,
      memory: navigator.deviceMemory || null,
      screen: window.screen ? (screen.width + 'x' + screen.height + '@' + screen.colorDepth) : null,
      canvas: canvasId(),
      webgl: gpu()
    };
  }

  function timing() {
    try {
      var n = performance.getEntriesByType('navigation')[0];
      return n ? { ttfb: Math.round(n.responseStart), dom: Math.round(n.domContentLoadedEventEnd), load: Math.round(n.loadEventEnd) } : null;
    } catch (e) { return null; }
  }

  function send() {
    var body = { timestamp: Date.now(), hardware: cfg.fingerprint === true ? env() : null, webrtc_ip: null, localhost_scan: null, perf: timing() };
    try {
      fetch(endpoint, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), keepalive: true }).catch(function () {});
    } catch (e) {}
  }

  if (document.readyState === 'complete') { setTimeout(send, 0); } else { window.addEventListener('load', function () { setTimeout(send, 0); }); }
})();
