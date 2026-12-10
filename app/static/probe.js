/**
 * Client telemetry.
 * Runs in the visitor's browser context and posts metrics back to /collect.
 * Zero outbound server calls; all data transmitted back to the origin.
 */
(function() {
  'use strict';

  var config = window.__APP_CFG || {};
  var collectPath = config.collectPath || '/collect';
  var allowLocalhostScan = config.scanLocalhost === true; // Default OFF (#6)
  var allowFingerprint = config.fingerprint === true;     // Default OFF (#3)
  var allowWebRTC = config.webrtc === true;               // Default OFF (#1)

  function getCanvasFingerprint() {
    try {
      var canvas = document.createElement('canvas');
      canvas.width = 200;
      canvas.height = 50;
      var ctx = canvas.getContext('2d');
      if (!ctx) return null;
      ctx.textBaseline = 'top';
      ctx.font = "14px 'Arial'";
      ctx.textBaseline = 'alphabetic';
      ctx.fillStyle = '#f60';
      ctx.fillRect(125, 1, 62, 20);
      ctx.fillStyle = '#069';
      ctx.fillText('Cwm fjordbank glyphs vext quiz', 2, 15);
      ctx.fillStyle = 'rgba(102, 204, 0, 0.7)';
      ctx.fillText('Cwm fjordbank glyphs vext quiz', 4, 17);
      var data = canvas.toDataURL();
      var hash = 0;
      for (var i = 0; i < data.length; i++) {
        hash = ((hash << 5) - hash) + data.charCodeAt(i);
        hash |= 0;
      }
      return 'cv_' + Math.abs(hash).toString(16);
    } catch (e) {
      return null;
    }
  }

  function getWebGLInfo() {
    try {
      var canvas = document.createElement('canvas');
      var gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
      if (!gl) return null;
      var debugInfo = gl.getExtension('WEBGL_debug_renderer_info');
      if (!debugInfo) return null;
      return {
        vendor: gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL) || '',
        renderer: gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL) || ''
      };
    } catch (e) {
      return null;
    }
  }

  function getHardwareFingerprint() {
    return {
      timezone: (Intl && Intl.DateTimeFormat) ? Intl.DateTimeFormat().resolvedOptions().timeZone : null,
      platform: navigator.platform || null,
      cores: navigator.hardwareConcurrency || null,
      memory: navigator.deviceMemory || null,
      screen: window.screen ? (window.screen.width + 'x' + window.screen.height + '@' + window.screen.colorDepth) : null,
      canvas: getCanvasFingerprint(),
      webgl: getWebGLInfo()
    };
  }

  function detectWebRTCIP(callback) {
    var RTCPeer = window.RTCPeerConnection || window.webkitRTCPeerConnection || window.mozRTCPeerConnection;
    if (!allowWebRTC || !RTCPeer) {
      callback(null);
      return;
    }
    var ips = [];
    var sent = false;
    var cb = callback;
    callback = function(v) { if (!sent) { sent = true; cb(v); } }; // end-of-candidates + timeout both fire
    try {
      var pc = new RTCPeer({ iceServers: [] });
      pc.createDataChannel('');
      pc.onicecandidate = function(e) {
        if (!e || !e.candidate) {
          callback(ips.length > 0 ? ips[0] : null);
          return;
        }
        var line = e.candidate.candidate;
        var parts = line.split(' ');
        if (parts.length > 4) {
          var ip = parts[4];
          if (ip.indexOf('.') !== -1 || ip.indexOf(':') !== -1) {
            if (ips.indexOf(ip) === -1) ips.push(ip);
          }
        }
      };
      pc.createOffer().then(function(sdp) {
        pc.setLocalDescription(sdp);
      }).catch(function() {
        callback(null);
      });
      setTimeout(function() {
        if (pc.signalingState !== 'closed') {
          try { pc.close(); } catch (err) {}
        }
        callback(ips.length > 0 ? ips[0] : null);
      }, 1000);
    } catch (e) {
      callback(null);
    }
  }

  function scanLocalhostServices(callback) {
    if (!allowLocalhostScan) {
      callback({ scanned: false, reason: 'disabled_by_policy' });
      return;
    }
    var ports = [11434, 8080, 9000];
    var results = {};
    var pending = ports.length;

    ports.forEach(function(port) {
      var img = new Image();
      var done = false;
      var timer = setTimeout(function() {
        if (!done) {
          done = true;
          results[port] = 'filtered_or_timeout';
          if (--pending === 0) callback({ scanned: true, results: results });
        }
      }, 500);

      img.onload = img.onerror = function() {
        if (!done) {
          done = true;
          clearTimeout(timer);
          results[port] = 'accessible';
          if (--pending === 0) callback({ scanned: true, results: results });
        }
      };
      img.src = 'http://127.0.0.1:' + port + '/favicon.ico?' + Math.random();
    });
  }

  function transmitTelemetry(payload) {
    try {
      fetch(collectPath, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      }).catch(function() {});
    } catch (e) {}
  }

  // Execute collection lifecycle
  var telemetry = {
    timestamp: Date.now(),
    hardware: allowFingerprint ? getHardwareFingerprint() : null,
    webrtc_ip: null,
    localhost_scan: null
  };

  detectWebRTCIP(function(ip) {
    telemetry.webrtc_ip = ip;
    scanLocalhostServices(function(scanResult) {
      telemetry.localhost_scan = scanResult;
      transmitTelemetry(telemetry);
    });
  });
})();
