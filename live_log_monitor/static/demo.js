(() => {
  "use strict";

  const LIVE_FLAG_KEY = "llm_live_running";
  const LIVE_TICK_KEY = "llm_live_tick";
  const LIVE_LOCK_KEY = "llm_live_last_tick_ms";
  const DEMO_RUNS_KEY = "llm_demo_runs";
  const LAST_MSG_KEY = "llm_demo_last_msg";

  const bc = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("live_log_monitor") : null;
  let dashboardTab = null;
  let liveTimer = null;
  let inTick = false;
  let deploymentMode = "persistent";

  function isLiveRunning() {
    return localStorage.getItem(LIVE_FLAG_KEY) === "1";
  }

  function updateStatusUI(snap, overrideMsg) {
    const live = isLiveRunning();
    document.getElementById("btn-live-start").disabled = live;
    document.getElementById("btn-live-stop").disabled = !live;

    const liveBadge = document.getElementById("st-live-badge");
    liveBadge.textContent = live ? "Running" : "Stopped";
    liveBadge.className = live ? "status-pill status-live" : "status-pill status-disconnected";

    if (snap) {
      deploymentMode = snap.deployment_mode || "persistent";
      const modePill = document.getElementById("demo-mode-pill");
      modePill.textContent =
        deploymentMode === "serverless" ? "Cloud Server Active" : "Local Monitoring Layer";
      modePill.className = "status-pill status-live";

      const col = (snap.health && snap.health.collector) || {};
      document.getElementById("st-total-events").textContent = Number(col.total_valid_events || 0).toLocaleString();
      document.getElementById("st-total-incidents").textContent = Number(col.total_incidents || 0).toLocaleString();
      const sources = (snap.health && snap.health.sources) || [];
      document.getElementById("st-log-dir").textContent =
        sources.length ? sources[0].location_label : "-";
    }

    document.getElementById("st-demo-runs").textContent = localStorage.getItem(DEMO_RUNS_KEY) || "0";
    if (overrideMsg) {
      localStorage.setItem(LAST_MSG_KEY, overrideMsg);
    }
    document.getElementById("st-last-action").textContent =
      localStorage.getItem(LAST_MSG_KEY) || "Ready";
  }

  async function fetchSnapshot() {
    try {
      const res = await fetch("api/snapshot?time_range=All+time", { cache: "no-store" });
      if (!res.ok) return;
      const snap = await res.json();
      updateStatusUI(snap);
    } catch (_err) {}
  }

  async function runTick() {
    if (!isLiveRunning() || inTick) return;
    const nowMs = Date.now();
    const lastLock = Number(localStorage.getItem(LIVE_LOCK_KEY) || "0");
    if (nowMs - lastLock < 420) return;
    localStorage.setItem(LIVE_LOCK_KEY, String(nowMs));

    inTick = true;
    try {
      const tickNum = Number(localStorage.getItem(LIVE_TICK_KEY) || "0") + 1;
      localStorage.setItem(LIVE_TICK_KEY, String(tickNum));
      const isBurst = tickNum % 16 === 0;
      const res = await fetch("api/demo/tick", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          tick: tickNum,
          ordinary_count: 2,
          burst: isBurst,
          burst_idx: Math.floor(tickNum / 16),
          params: { time_range: "Last 15 minutes" },
        }),
      });
      if (res.ok) {
        const data = await res.json();
        updateStatusUI(data.snapshot, data.message || "Live feed active");
        if (bc) {
          bc.postMessage({
            type: "live_tick",
            files: data.files || [],
            snapshot: data.snapshot,
          });
        }
      }
    } catch (_err) {
    } finally {
      inTick = false;
    }
  }

  function startFeed() {
    localStorage.setItem(LIVE_FLAG_KEY, "1");
    updateStatusUI(null, "Live feed running (~4.0 events/s)");
    if (bc) bc.postMessage({ type: "live_state", running: true });
    if (!liveTimer) {
      liveTimer = setInterval(runTick, 500);
    }
    runTick();
  }

  function stopFeed() {
    localStorage.setItem(LIVE_FLAG_KEY, "0");
    if (liveTimer) {
      clearInterval(liveTimer);
      liveTimer = null;
    }
    updateStatusUI(null, "Live feed stopped");
    if (bc) bc.postMessage({ type: "live_state", running: false });
  }

  document.getElementById("btn-demo-100").addEventListener("click", async () => {
    updateStatusUI(null, "Writing 100 synthetic events...");
    const res = await fetch("api/demo/100", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ params: { time_range: "Last 15 minutes" } }),
    });
    if (res.ok) {
      const data = await res.json();
      const runs = Number(localStorage.getItem(DEMO_RUNS_KEY) || "0") + 1;
      localStorage.setItem(DEMO_RUNS_KEY, String(runs));
      const msg = `Wrote ${data.result.written} events (${data.result.ordinary_events} ordinary + ${data.result.denial_events} denials)`;
      updateStatusUI(data.snapshot, msg);
      if (bc) {
        bc.postMessage({
          type: "demo_batch",
          files: data.files || [],
          snapshot: data.snapshot,
        });
      }
    }
  });

  document.getElementById("btn-live-start").addEventListener("click", startFeed);
  document.getElementById("btn-live-stop").addEventListener("click", stopFeed);

  document.getElementById("btn-demo-reset").addEventListener("click", async () => {
    stopFeed();
    const res = await fetch("api/demo/reset", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ params: { time_range: "Last 15 minutes" } }),
    });
    if (res.ok) {
      const data = await res.json();
      localStorage.setItem(DEMO_RUNS_KEY, "1");
      updateStatusUI(data.snapshot, "Workspace reset to 100-event synthetic demo");
      if (bc) bc.postMessage({ type: "demo_reset", snapshot: data.snapshot });
    }
  });

  document.getElementById("btn-open-dashboard").addEventListener("click", (e) => {
    if (dashboardTab && !dashboardTab.closed) {
      e.preventDefault();
      dashboardTab.focus();
      return;
    }
    dashboardTab = window.open("./", "live_log_monitor_dashboard");
    if (dashboardTab) {
      e.preventDefault();
      dashboardTab.focus();
    }
  });

  if (bc) {
    bc.onmessage = (evt) => {
      const msg = evt.data || {};
      if (msg.type === "live_state") {
        if (msg.running) {
          if (!liveTimer) liveTimer = setInterval(runTick, 500);
        } else if (liveTimer) {
          clearInterval(liveTimer);
          liveTimer = null;
        }
        updateStatusUI(null);
      } else if (msg.snapshot) {
        updateStatusUI(msg.snapshot);
      }
    };
  }

  window.addEventListener("storage", (e) => {
    if (e.key === LIVE_FLAG_KEY) {
      if (isLiveRunning() && !liveTimer) {
        liveTimer = setInterval(runTick, 500);
      } else if (!isLiveRunning() && liveTimer) {
        clearInterval(liveTimer);
        liveTimer = null;
      }
      updateStatusUI(null);
    }
  });

  if (isLiveRunning()) {
    liveTimer = setInterval(runTick, 500);
  }
  fetchSnapshot();
  setInterval(fetchSnapshot, 2500);
})();
