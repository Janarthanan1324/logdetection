(() => {
  "use strict";

  const state = {
    time_range: "Last 15 minutes",
    custom_start: "",
    custom_end: "",
    selected_file: null,
    location_query: "",
    unknown_only: false,
    source_query: "",
    destination_query: "",
    rules: [],
    severities: [],
    file_search: "",
    file_sort: "most_incidents",
    file_page: 1,
    incident_search: "",
    incident_page: 1,
    evidence_page: 1,
    malformed_page: 1,
    selected_incident_id: null,
    location_table_search: "",
    tz: "",
  };

  let lastSnapshot = null;
  let inFlight = false;
  let queuedRefresh = false;
  let sse = null;
  let lastHeartBeatCheckAt = 0;
  const chartFingerprints = {};

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function formatNumber(n) {
    return Number(n || 0).toLocaleString();
  }

  function severityClass(sev) {
    const s = String(sev || "High").toLowerCase();
    if (s === "critical") return "sev-critical";
    if (s === "medium") return "sev-medium";
    if (s === "low") return "sev-low";
    return "sev-high";
  }

  function severityLabel(sev) {
    const s = String(sev || "High").toUpperCase();
    return `[${s}]`;
  }

  function statusBadgeClass(st) {
    const s = String(st || "").toLowerCase();
    if (s === "live" || s === "healthy") return "status-live";
    if (s === "delayed" || s === "reading") return "status-delayed";
    return "status-disconnected";
  }

  function formatPositionRef(lineNumber, recordIndex) {
    if (lineNumber !== null && lineNumber !== undefined) {
      return `Line ${lineNumber}`;
    }
    if (recordIndex !== null && recordIndex !== undefined) {
      return `Record #${recordIndex}`;
    }
    return "-";
  }

  function loadInitialUrlParams() {
    const qp = new URLSearchParams(window.location.search);
    if (qp.get("time_range")) state.time_range = qp.get("time_range");
    if (qp.get("custom_start")) state.custom_start = qp.get("custom_start");
    if (qp.get("custom_end")) state.custom_end = qp.get("custom_end");
    if (qp.get("file")) state.selected_file = qp.get("file");
    if (qp.get("location")) state.location_query = qp.get("location");
    if (qp.get("unknown") === "1") state.unknown_only = true;
    if (qp.get("source")) state.source_query = qp.get("source");
    if (qp.get("destination")) state.destination_query = qp.get("destination");
    if (qp.get("rules")) state.rules = qp.get("rules").split(",").filter(Boolean);
    if (qp.get("severities")) state.severities = qp.get("severities").split(",").filter(Boolean);
    if (qp.get("incident_id") && /^\d+$/.test(qp.get("incident_id"))) {
      state.selected_incident_id = Number(qp.get("incident_id"));
    }
    if (qp.get("tz")) state.tz = qp.get("tz");

    document.getElementById("filter-time-range").value = state.time_range;
    document.getElementById("filter-location").value = state.location_query;
    document.getElementById("filter-unknown-only").checked = state.unknown_only;
    document.getElementById("filter-source").value = state.source_query;
    document.getElementById("filter-destination").value = state.destination_query;
    document.getElementById("custom-start").value = state.custom_start;
    document.getElementById("custom-end").value = state.custom_end;
    toggleCustomTimeRow();
  }

  function syncUrlParams() {
    const qp = new URLSearchParams();
    qp.set("time_range", state.time_range);
    if (state.time_range === "Custom range") {
      if (state.custom_start) qp.set("custom_start", state.custom_start);
      if (state.custom_end) qp.set("custom_end", state.custom_end);
    }
    if (state.selected_file) qp.set("file", state.selected_file);
    if (state.location_query) qp.set("location", state.location_query);
    if (state.unknown_only) qp.set("unknown", "1");
    if (state.source_query) qp.set("source", state.source_query);
    if (state.destination_query) qp.set("destination", state.destination_query);
    if (state.rules.length) qp.set("rules", state.rules.join(","));
    if (state.severities.length) qp.set("severities", state.severities.join(","));
    if (state.selected_incident_id !== null) qp.set("incident_id", String(state.selected_incident_id));
    if (state.tz) qp.set("tz", state.tz);

    const newUrl = `${window.location.pathname}?${qp.toString()}${window.location.hash || ""}`;
    window.history.replaceState(null, "", newUrl);
  }

  function buildApiQuery() {
    const qp = new URLSearchParams();
    qp.set("time_range", state.time_range);
    if (state.time_range === "Custom range") {
      if (state.custom_start) qp.set("custom_start", state.custom_start);
      if (state.custom_end) qp.set("custom_end", state.custom_end);
    }
    if (state.selected_file) qp.set("selected_file", state.selected_file);
    if (state.location_query) qp.set("location_query", state.location_query);
    if (state.unknown_only) qp.set("unknown_only", "1");
    if (state.source_query) qp.set("source_query", state.source_query);
    if (state.destination_query) qp.set("destination_query", state.destination_query);
    if (state.rules.length) qp.set("rules", state.rules.join(","));
    if (state.severities.length) qp.set("severities", state.severities.join(","));
    if (state.file_search) qp.set("file_search", state.file_search);
    qp.set("file_sort", state.file_sort);
    qp.set("file_page", String(state.file_page));
    if (state.incident_search) qp.set("incident_search", state.incident_search);
    qp.set("incident_page", String(state.incident_page));
    qp.set("evidence_page", String(state.evidence_page));
    qp.set("malformed_page", String(state.malformed_page));
    if (state.selected_incident_id !== null) {
      qp.set("selected_incident_id", String(state.selected_incident_id));
    }
    if (state.tz) qp.set("tz", state.tz);
    return qp.toString();
  }

  function toggleCustomTimeRow() {
    const row = document.getElementById("custom-time-row");
    if (state.time_range === "Custom range") {
      row.classList.remove("hidden");
      const startEl = document.getElementById("custom-start");
      const endEl = document.getElementById("custom-end");
      if (!startEl.value || !endEl.value) {
        const now = new Date();
        const hourAgo = new Date(now.getTime() - 3600 * 1000);
        const toIsoLocal = (d) => d.toISOString().slice(0, 19);
        if (!startEl.value) startEl.value = toIsoLocal(hourAgo);
        if (!endEl.value) endEl.value = toIsoLocal(now);
        state.custom_start = startEl.value;
        state.custom_end = endEl.value;
      }
    } else {
      row.classList.add("hidden");
    }
  }

  function updatePlotlyIfChanged(divId, keyData, renderFn) {
    const sig = JSON.stringify(keyData);
    if (chartFingerprints[divId] === sig) {
      return;
    }
    chartFingerprints[divId] = sig;
    renderFn();
  }

  function renderPickers(filterOptions) {
    // Rules picker
    const ruleMenu = document.getElementById("rule-picker-menu");
    const ruleSummary = document.getElementById("rule-picker-summary");
    const ruleSig = JSON.stringify({ opts: filterOptions.rules, sel: state.rules });
    if (ruleMenu.dataset.sig !== ruleSig) {
      ruleMenu.dataset.sig = ruleSig;
      clearChildren(ruleMenu);
      for (const r of filterOptions.rules) {
        const lbl = el("label", "picker-option");
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.value = r.rule_id;
        cb.checked = state.rules.includes(r.rule_id);
        cb.addEventListener("change", () => {
          if (cb.checked) {
            if (!state.rules.includes(r.rule_id)) state.rules.push(r.rule_id);
          } else {
            state.rules = state.rules.filter((x) => x !== r.rule_id);
          }
          state.incident_page = 1;
          syncUrlParams();
          refreshSnapshot();
        });
        lbl.appendChild(cb);
        lbl.appendChild(document.createTextNode(`${r.rule_name} (v${r.version || "1.0.0"})`));
        ruleMenu.appendChild(lbl);
      }
    }
    ruleSummary.textContent = state.rules.length
      ? `${state.rules.length} rule(s) selected`
      : "All rules";

    // Severity picker
    const sevMenu = document.getElementById("severity-picker-menu");
    const sevSummary = document.getElementById("severity-picker-summary");
    const sevSig = JSON.stringify({ opts: filterOptions.severities, sel: state.severities });
    if (sevMenu.dataset.sig !== sevSig) {
      sevMenu.dataset.sig = sevSig;
      clearChildren(sevMenu);
      for (const sev of filterOptions.severities) {
        const lbl = el("label", "picker-option");
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.value = sev;
        cb.checked = state.severities.includes(sev);
        cb.addEventListener("change", () => {
          if (cb.checked) {
            if (!state.severities.includes(sev)) state.severities.push(sev);
          } else {
            state.severities = state.severities.filter((x) => x !== sev);
          }
          state.incident_page = 1;
          syncUrlParams();
          refreshSnapshot();
        });
        lbl.appendChild(cb);
        lbl.appendChild(document.createTextNode(severityLabel(sev)));
        sevMenu.appendChild(lbl);
      }
    }
    sevSummary.textContent = state.severities.length
      ? state.severities.map(severityLabel).join(", ")
      : "All severities";

    // Datalists for source and destination
    const srcDl = document.getElementById("source-suggestions");
    const srcSig = JSON.stringify(filterOptions.sources || []);
    if (srcDl.dataset.sig !== srcSig) {
      srcDl.dataset.sig = srcSig;
      clearChildren(srcDl);
      for (const s of filterOptions.sources || []) {
        const opt = document.createElement("option");
        opt.value = s;
        srcDl.appendChild(opt);
      }
    }

    const dstDl = document.getElementById("dest-suggestions");
    const dstSig = JSON.stringify(filterOptions.destinations || []);
    if (dstDl.dataset.sig !== dstSig) {
      dstDl.dataset.sig = dstSig;
      clearChildren(dstDl);
      for (const d of filterOptions.destinations || []) {
        const opt = document.createElement("option");
        opt.value = d;
        dstDl.appendChild(opt);
      }
    }
  }

  function renderHeaderAndSidebar(data) {
    document.getElementById("brand-title").textContent = data.app_name;
    document.title = `${data.app_name} — Security Analytics Dashboard`;

    const authPill = document.getElementById("auth-user-pill");
    if (data.auth_user) {
      authPill.textContent = `User: ${data.auth_user}`;
      authPill.classList.remove("hidden");
    } else {
      authPill.classList.add("hidden");
    }

    // Timezone select
    const tzSel = document.getElementById("tz-select");
    const tzSig = JSON.stringify({ avail: data.available_timezones, cur: data.timezone });
    if (tzSel.dataset.sig !== tzSig) {
      tzSel.dataset.sig = tzSig;
      clearChildren(tzSel);
      for (const tz of data.available_timezones) {
        const opt = document.createElement("option");
        opt.value = tz;
        opt.textContent = tz;
        opt.selected = tz === data.timezone;
        tzSel.appendChild(opt);
      }
    }
    if (!state.tz) state.tz = data.timezone;
    document.querySelectorAll(".active-tz-label").forEach((n) => {
      n.textContent = data.timezone;
    });
    document.getElementById("scope-tz-label").textContent = data.timezone;
    document.getElementById("kpi-freshness-tz").textContent = `Timezone: ${data.timezone}`;
    document.getElementById("scope-file-label").textContent = state.selected_file || "All files";
    document.getElementById("scope-window-label").textContent = state.time_range;

    // Feed status badges
    const fs = data.feed_status;
    for (const id of ["feed-status-badge", "sidebar-feed-badge"]) {
      const badge = document.getElementById(id);
      badge.textContent = fs.label;
      badge.className = `status-pill ${statusBadgeClass(fs.state)}`;
    }
    document.getElementById("feed-status-detail").textContent = `${fs.detail} · Server time: ${data.server_time_formatted}`;

    // Show browser import + 2-page demo controls when enabled
    const toggleBtn = document.getElementById("btn-toggle-import");
    const sbImportBtn = document.getElementById("btn-sidebar-import");
    const demoPageBtn = document.getElementById("btn-demo-page");
    const liveRunBtn = document.getElementById("btn-live-run-toggle");
    if (data.allow_browser_import) {
      toggleBtn.classList.remove("hidden");
      sbImportBtn.classList.remove("hidden");
      demoPageBtn.classList.remove("hidden");
      liveRunBtn.classList.remove("hidden");
      syncLiveRunButtonUI();
    } else {
      toggleBtn.classList.add("hidden");
      sbImportBtn.classList.add("hidden");
      demoPageBtn.classList.add("hidden");
      liveRunBtn.classList.add("hidden");
    }

    // Sidebar collector quick stats
    const col = data.health.collector;
    document.getElementById("sb-global-events").textContent = formatNumber(col.total_valid_events);
    document.getElementById("sb-global-incidents").textContent = formatNumber(col.total_incidents);
    document.getElementById("sb-global-malformed").textContent = formatNumber(col.total_malformed_entries);
    document.getElementById("sb-global-duplicates").textContent = formatNumber(col.total_duplicate_events);
    document.getElementById("sb-collector-meta").textContent =
      `Files: ${col.watched_files_count || 0} · Backlog: ${formatNumber(col.backlog_bytes)} B · Heartbeat: ${col.last_heartbeat_formatted}`;

    // Sidebar file list
    const sb = data.sidebar;
    state.file_page = sb.page;
    document.getElementById("sb-files-count").textContent = `${sb.total_items} file(s)`;

    const allBtn = document.getElementById("btn-all-files");
    const allEvTxt = sb.all_files_events === 1 ? "1 event" : `${formatNumber(sb.all_files_events)} events`;
    const allIncTxt = sb.all_files_incidents === 1 ? "1 incident" : `${formatNumber(sb.all_files_incidents)} incidents`;
    allBtn.textContent = `All files (${allEvTxt} · ${allIncTxt})`;
    allBtn.className = state.selected_file === null ? "file-btn file-btn-active" : "file-btn";

    const fPag = document.getElementById("file-pagination");
    if (sb.total_pages > 1) {
      fPag.classList.remove("hidden");
      document.getElementById("file-page-label").textContent = `Page ${sb.page}/${sb.total_pages}`;
      document.getElementById("file-prev-btn").disabled = sb.page <= 1;
      document.getElementById("file-next-btn").disabled = sb.page >= sb.total_pages;
    } else {
      fPag.classList.add("hidden");
    }

    const listEl = document.getElementById("file-list");
    clearChildren(listEl);
    if (!sb.items.length) {
      listEl.appendChild(el("div", "small muted", "No log files match the search/filter."));
    } else {
      for (const item of sb.items) {
        const isSel = state.selected_file === item.file_path;
        const btn = el("button", isSel ? "file-btn file-btn-active" : "file-btn");
        btn.type = "button";
        btn.appendChild(el("span", "file-btn-title", item.file_path));
        const evTxt = item.event_count === 1 ? "1 event" : `${formatNumber(item.event_count)} events`;
        const incTxt = item.incident_count === 1 ? "1 incident" : `${formatNumber(item.incident_count)} incidents`;
        btn.appendChild(el("span", "file-btn-sub", `${evTxt} · ${incTxt} · ${item.input_mode}`));
        btn.addEventListener("click", () => {
          state.selected_file = item.file_path;
          state.incident_page = 1;
          state.malformed_page = 1;
          syncUrlParams();
          refreshSnapshot();
        });
        listEl.appendChild(btn);
      }
    }
  }

  function renderStateBanner(data) {
    const banner = document.getElementById("state-banner");
    const es = data.empty_state;
    if (!es || es.kind === "ok") {
      banner.classList.add("hidden");
      return;
    }
    banner.classList.remove("hidden", "banner-unavailable", "banner-processing", "banner-zero", "banner-empty");
    if (es.kind === "source_unavailable") banner.classList.add("banner-unavailable");
    else if (es.kind === "still_processing") banner.classList.add("banner-processing");
    else if (es.kind === "zero_incidents") banner.classList.add("banner-zero");
    else banner.classList.add("banner-empty");

    document.getElementById("state-banner-title").textContent = `${es.title}: `;
    document.getElementById("state-banner-message").textContent = es.message;
    const allFilesBtn = document.getElementById("banner-all-files");
    if (state.selected_file !== null) {
      allFilesBtn.classList.remove("hidden");
    } else {
      allFilesBtn.classList.add("hidden");
    }
  }

  function renderOverview(data) {
    const ov = data.overview;
    const sum = ov.summary;
    document.getElementById("kpi-checked-events").textContent = formatNumber(sum.checked_events);
    document.getElementById("kpi-events-sub").textContent = `${sum.files_with_events} file(s) with matching events`;
    document.getElementById("kpi-incidents").textContent = formatNumber(sum.suspicious_incidents);
    document.getElementById("kpi-affected-files").textContent = formatNumber(sum.affected_files);
    document.getElementById("kpi-freshness").textContent = sum.last_update_formatted;
    document.getElementById("timeline-bucket-note").textContent =
      `${data.scope.bucket_seconds}s buckets · ${data.timezone}`;

    const plotlyTheme = {
      paper_bgcolor: "rgba(0,0,0,0)",
      plot_bgcolor: "#0b1220",
      font: { color: "#e2e8f0", size: 12 },
    };

    // 1. Timeline Chart
    const tlDiv = document.getElementById("chart-timeline");
    const tlEmpty = document.getElementById("chart-timeline-empty");
    if (!ov.timeline.length) {
      tlDiv.classList.add("hidden");
      tlEmpty.classList.remove("hidden");
    } else {
      tlDiv.classList.remove("hidden");
      tlEmpty.classList.add("hidden");
      updatePlotlyIfChanged("chart-timeline", ov.timeline, () => {
        const x = ov.timeline.map((r) => r.bucket_time);
        const yEv = ov.timeline.map((r) => r.event_count);
        const yInc = ov.timeline.map((r) => r.incident_count);
        const maxInc = Math.max(1, ...yInc);
        Plotly.react(
          tlDiv,
          [
            {
              type: "bar",
              x,
              y: yEv,
              name: "Checked Events",
              marker: { color: "#38bdf8", opacity: 0.85, line: { color: "#0284c7", width: 1 } },
              yaxis: "y",
            },
            {
              type: "scatter",
              mode: "lines+markers",
              x,
              y: yInc,
              name: "Flagged Incidents",
              line: { color: "#f43f5e", width: 3 },
              marker: { color: "#f43f5e", size: 9, symbol: "diamond" },
              yaxis: "y2",
            },
          ],
          {
            ...plotlyTheme,
            height: 300,
            bargap: 0.25,
            margin: { l: 55, r: 55, t: 38, b: 48 },
            legend: { orientation: "h", x: 0, y: 1.15 },
            hovermode: "x unified",
            xaxis: { title: `Time (${data.timezone})`, gridcolor: "rgba(148,163,184,0.12)" },
            yaxis: { title: "Checked Events", rangemode: "tozero", gridcolor: "rgba(148,163,184,0.12)" },
            yaxis2: {
              title: "Flagged Incidents",
              overlaying: "y",
              side: "right",
              rangemode: "tozero",
              range: [0, maxInc + 0.3],
              dtick: maxInc <= 8 ? 1 : undefined,
              showgrid: false,
            },
          },
          { displayModeBar: false, responsive: true }
        );
      });
    }

    // 2. File-by-Time Incident Heatmap
    const hmDiv = document.getElementById("chart-heatmap");
    const hmEmpty = document.getElementById("chart-heatmap-empty");
    const hm = ov.heatmap;
    if (!hm.files.length || !hm.bucket_labels.length) {
      hmDiv.classList.add("hidden");
      hmEmpty.classList.remove("hidden");
    } else {
      hmDiv.classList.remove("hidden");
      hmEmpty.classList.add("hidden");
      updatePlotlyIfChanged("chart-heatmap", hm, () => {
        const textMatrix = hm.z.map((row) => row.map((v) => (v > 0 ? String(v) : "")));
        const hoverMatrix = hm.z.map((row, rIdx) =>
          row.map(
            (v, cIdx) =>
              `<b>${escapeHtml(hm.files[rIdx])}</b><br>Bucket: ${escapeHtml(hm.bucket_labels[cIdx])}<br>Incidents: ${v}`
          )
        );
        Plotly.react(
          hmDiv,
          [
            {
              type: "heatmap",
              x: hm.bucket_labels,
              y: hm.files,
              z: hm.z,
              text: textMatrix,
              texttemplate: "%{text}",
              hovertext: hoverMatrix,
              hoverinfo: "text",
              colorscale: [
                [0, "#0b1220"],
                [0.25, "#1d4ed8"],
                [0.6, "#f59e0b"],
                [1, "#ef4444"],
              ],
              zmin: 0,
              showscale: true,
            },
          ],
          {
            ...plotlyTheme,
            height: 300,
            margin: { l: 130, r: 25, t: 20, b: 45 },
            xaxis: { title: `Time (${data.timezone})`, gridcolor: "#1e293b" },
            yaxis: { title: "Evidence File", automargin: true },
          },
          { displayModeBar: false, responsive: true }
        );
      });
    }

    // 3. Ranked Rules Chart
    const ruleDiv = document.getElementById("chart-rules");
    const ruleEmpty = document.getElementById("chart-rules-empty");
    const rulesRanked = ov.rules_ranked;
    if (!rulesRanked.length) {
      ruleDiv.classList.add("hidden");
      ruleEmpty.classList.remove("hidden");
    } else {
      ruleDiv.classList.remove("hidden");
      ruleEmpty.classList.add("hidden");
      updatePlotlyIfChanged("chart-rules", rulesRanked, () => {
        const rev = [...rulesRanked].reverse();
        const yLabels = rev.map((r) => `${r.rule_name} (v${r.rule_version})`);
        const xVals = rev.map((r) => r.incident_count);
        const hover = rev.map(
          (r) =>
            `<b>${escapeHtml(r.rule_name)}</b> (${escapeHtml(r.rule_id)} v${escapeHtml(r.rule_version)})<br>` +
            `Severity: ${escapeHtml(r.severity)}<br>` +
            `Flagged Incidents: ${r.incident_count}<br>` +
            `Evidence Events: ${r.flagged_event_count}`
        );
        Plotly.react(
          ruleDiv,
          [
            {
              type: "bar",
              orientation: "h",
              x: xVals,
              y: yLabels,
              text: xVals,
              textposition: "auto",
              hovertext: hover,
              hoverinfo: "text",
              marker: { color: "#f97316" },
            },
          ],
          {
            ...plotlyTheme,
            height: 300,
            margin: { l: 170, r: 25, t: 20, b: 45 },
            xaxis: { title: "Flagged Incidents", dtick: 1, rangemode: "tozero", gridcolor: "#1e293b" },
            yaxis: { automargin: true },
          },
          { displayModeBar: false, responsive: true }
        );
      });
    }

    // 4. Conditional Map (only when records have supported coordinates)
    const mapDiv = document.getElementById("chart-map");
    const mapEmpty = document.getElementById("chart-map-empty");
    const pts = ov.map_points;
    if (!pts.length) {
      mapDiv.classList.add("hidden");
      mapEmpty.classList.remove("hidden");
    } else {
      mapDiv.classList.remove("hidden");
      mapEmpty.classList.add("hidden");
      updatePlotlyIfChanged("chart-map", pts, () => {
        const inIndiaBox = pts.every(
          (p) => p.lon >= 66 && p.lon <= 98 && p.lat >= 6 && p.lat <= 38
        );
        const traces = [];
        if (inIndiaBox) {
          traces.push({
            type: "scatter",
            x: ov.offline_region_outline.lon,
            y: ov.offline_region_outline.lat,
            mode: "lines",
            fill: "toself",
            fillcolor: "#1e293b",
            line: { color: "#64748b", width: 1.5 },
            hoverinfo: "skip",
            showlegend: false,
          });
        }
        const ordPts = pts.filter((p) => p.incidents === 0);
        const incPts = pts.filter((p) => p.incidents > 0);
        for (const [name, grp, color, symbol] of [
          ["Coordinates (Events Only)", ordPts, "#38bdf8", "circle"],
          ["Coordinates (With Incidents)", incPts, "#ef4444", "diamond"],
        ]) {
          if (!grp.length) continue;
          traces.push({
            type: "scatter",
            x: grp.map((p) => p.lon),
            y: grp.map((p) => p.lat),
            text: grp.map((p) => p.city),
            textposition: "top center",
            mode: "markers+text",
            textfont: { size: 11, color: "#e2e8f0" },
            marker: {
              size: grp.map((p) => Math.max(10, Math.min(26, 11 + p.incidents * 5 + Math.floor(p.events / 10)))),
              color,
              symbol,
              line: { width: 1.5, color: "#f8fafc" },
            },
            hovertext: grp.map(
              (p) =>
                `<b>${escapeHtml(p.label)}</b><br>` +
                `Region: ${escapeHtml(p.city)}, ${escapeHtml(p.region)}<br>` +
                `Incidents: ${p.incidents}<br>` +
                `Checked Events: ${p.events}<br>` +
                `Destinations: ${escapeHtml(p.destinations.join(", "))}<br>` +
                `Files: ${escapeHtml(p.files.join(", "))}`
            ),
            hoverinfo: "text",
            name,
          });
        }
        Plotly.react(
          mapDiv,
          traces,
          {
            ...plotlyTheme,
            height: 360,
            margin: { l: 45, r: 15, t: 30, b: 40 },
            legend: { orientation: "h", x: 0, y: 1.08 },
            xaxis: {
              title: "Longitude (°E)",
              range: inIndiaBox ? [66, 98] : undefined,
              gridcolor: "#1e293b",
              zeroline: false,
            },
            yaxis: {
              title: "Latitude (°N)",
              range: inIndiaBox ? [6, 38] : undefined,
              scaleanchor: inIndiaBox ? "x" : undefined,
              scaleratio: inIndiaBox ? 1.05 : undefined,
              gridcolor: "#1e293b",
              zeroline: false,
            },
          },
          { displayModeBar: false, responsive: true }
        );
      });
    }

    renderLocationTable(ov.location_table);
  }

  function renderLocationTable(rows) {
    const q = state.location_table_search.trim().toLowerCase();
    const filtered = q
      ? rows.filter((r) =>
          [r.source_location, r.destination, r.file_path]
            .join(" ")
            .toLowerCase()
            .includes(q)
        )
      : rows;

    document.getElementById("location-table-count").textContent = `${filtered.length} row(s)`;
    const tbody = document.getElementById("location-table-body");
    clearChildren(tbody);
    if (!filtered.length) {
      const tr = document.createElement("tr");
      const td = el("td", "muted", "No location records match the current scope/table search.");
      td.colSpan = 7;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const r of filtered) {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", r.is_unknown_location ? "muted" : "", r.source_location));
      tr.appendChild(el("td", "", r.destination));
      tr.appendChild(el("td", "", r.file_path));
      tr.appendChild(el("td", "num", formatNumber(r.event_count)));
      tr.appendChild(el("td", "num", formatNumber(r.denial_count)));
      tr.appendChild(el("td", "num", formatNumber(r.incident_count)));
      tr.appendChild(el("td", "num", formatNumber(r.distinct_source_ips)));
      tbody.appendChild(tr);
    }
  }

  function renderIncidentDetail(detail, matchingItems) {
    const panel = document.getElementById("incident-detail-panel");
    if (state.selected_incident_id === null) {
      panel.classList.add("hidden");
      return;
    }

    panel.classList.remove("hidden");
    if (!detail) {
      document.getElementById("detail-title").textContent = "Incident Not Found";
      document.getElementById("detail-rule-ref").textContent =
        "The selected incident is no longer present in the database.";
      return;
    }

    const sevTxt = severityLabel(detail.severity);
    document.getElementById("detail-title").textContent =
      `Incident Evidence Detail — ${detail.incident_uid} ${sevTxt}`;
    const expl = detail.explanation || {};
    document.getElementById("detail-rule-ref").textContent =
      expl.rule_reference || `${detail.rule_name} (${detail.rule_id} v${detail.rule_version || "1.0.0"})`;

    document.getElementById("detail-rule").textContent =
      `${detail.rule_name} (${detail.rule_id} v${detail.rule_version || "1.0.0"})`;
    document.getElementById("detail-threshold").textContent =
      `${detail.threshold} within ${detail.window_seconds}s`;
    document.getElementById("detail-observed").textContent = `${detail.observed_count} entries`;
    document.getElementById("detail-severity").textContent = sevTxt;
    document.getElementById("detail-source-ip").textContent = detail.source_ip;
    document.getElementById("detail-source-location").textContent = detail.source_location;
    document.getElementById("detail-destination").textContent = detail.destination;
    document.getElementById("detail-file-paths").textContent = (detail.file_paths || []).join(", ");
    document.getElementById("detail-first-seen").textContent = detail.first_seen_formatted;
    document.getElementById("detail-last-seen").textContent = detail.last_seen_formatted;

    document.getElementById("detail-observed-facts").textContent =
      expl.observed_facts || expl.q2_sequence_and_detection || "";
    document.getElementById("detail-possible-interp").textContent =
      expl.possible_interpretation || expl.q3_security_concern_and_access || "";
    document.getElementById("detail-outcome-scope").textContent =
      expl.outcome_established || "";
    document.getElementById("detail-intent").textContent = expl.intent || "Unknown";
    document.getElementById("detail-method").textContent = expl.method || "Unknown";

    const allowedCount = Number(detail.subsequent_allowed_count || 0);
    const subAllowedEl = document.getElementById("detail-subsequent-allowed");
    if (allowedCount > 0 && detail.subsequent_allowed_range) {
      subAllowedEl.textContent =
        `Subsequent check across logs: ${allowedCount} allowed event(s) from ${detail.source_ip} ` +
        `to ${detail.destination} occurred between ${detail.subsequent_allowed_range[0]} and ${detail.subsequent_allowed_range[1]}.`;
    } else {
      subAllowedEl.textContent =
        "Subsequent check across logs: No allowed/successful events from this source IP to this destination appear after first seen.";
    }

    const evPag = document.getElementById("evidence-pagination");
    if (detail.evidence_total_pages > 1) {
      evPag.classList.remove("hidden");
      document.getElementById("ev-page-label").textContent =
        `Page ${detail.evidence_page}/${detail.evidence_total_pages} (${detail.evidence_total} entries)`;
      document.getElementById("ev-prev-btn").disabled = detail.evidence_page <= 1;
      document.getElementById("ev-next-btn").disabled =
        detail.evidence_page >= detail.evidence_total_pages;
    } else {
      evPag.classList.add("hidden");
    }

    const evBody = document.getElementById("detail-evidence-body");
    clearChildren(evBody);
    for (const ev of detail.evidence || []) {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "num", `#${ev.seq_order}`));
      tr.appendChild(el("td", "", ev.event_id));
      tr.appendChild(el("td", "", ev.event_ts_formatted));
      tr.appendChild(el("td", "", ev.source_ip));
      tr.appendChild(el("td", ev.is_unknown_location ? "muted" : "", ev.source_location));
      tr.appendChild(el("td", "", ev.destination));
      tr.appendChild(el("td", "", ev.action));
      tr.appendChild(el("td", "", ev.outcome));
      tr.appendChild(el("td", "", ev.file_path));
      tr.appendChild(el("td", "num", formatPositionRef(ev.line_number, ev.record_index)));
      evBody.appendChild(tr);
    }

    const rawList = document.getElementById("detail-raw-json-list");
    clearChildren(rawList);
    for (const ev of detail.evidence || []) {
      const item = el("div", "raw-json-item");
      item.appendChild(
        el(
          "div",
          "small muted",
          `Entry #${ev.seq_order} — ${ev.file_path} (${formatPositionRef(ev.line_number, ev.record_index)})`
        )
      );
      let pretty = ev.raw_json;
      try {
        pretty = JSON.stringify(JSON.parse(ev.raw_json), null, 2);
      } catch (_err) {}
      item.appendChild(el("pre", "raw-json-pre", pretty));
      rawList.appendChild(item);
    }

    // Warn gently if open incident is outside active filters
    const inCurrentList = (matchingItems || []).some((m) => Number(m.id) === Number(detail.id));
    if (!inCurrentList) {
      document.getElementById("detail-rule-ref").textContent +=
        " · Note: outside current filter/page view (kept open intentionally).";
    }
  }

  function renderInvestigation(data) {
    const incData = data.incidents;
    state.incident_page = incData.page;
    document.getElementById("incident-total-label").textContent =
      `${formatNumber(incData.total_items)} matching incident(s)`;
    document.getElementById("inc-page-label").textContent =
      `Page ${incData.page}/${incData.total_pages}`;
    document.getElementById("inc-prev-btn").disabled = incData.page <= 1;
    document.getElementById("inc-next-btn").disabled = incData.page >= incData.total_pages;

    const listEl = document.getElementById("incident-list");
    clearChildren(listEl);

    if (!incData.items.length) {
      listEl.appendChild(
        el("div", "empty-chart", "No flagged incidents match the current file, filters, and search query.")
      );
    } else {
      for (const item of incData.items) {
        const isOpen = Number(state.selected_incident_id) === Number(item.id);
        const card = el("article", isOpen ? "incident-card incident-card-open" : "incident-card");

        const body = el("div", "incident-card-body");
        const head = el("div", "incident-card-head");
        const sevSpan = el("span", `sev-badge ${severityClass(item.severity)}`, severityLabel(item.severity));
        head.appendChild(sevSpan);
        head.appendChild(el("code", "", item.incident_uid));
        head.appendChild(
          el("strong", "", `${item.rule_name} (v${item.rule_version || "1.0.0"})`)
        );
        body.appendChild(head);
        body.appendChild(el("div", "", item.summary));

        const fields = el("div", "incident-fields");
        fields.appendChild(el("span", "", `Source IP: ${item.source_ip}`));
        fields.appendChild(el("span", "", `Location: ${item.source_location}`));
        fields.appendChild(el("span", "", `Destination: ${item.destination}`));
        fields.appendChild(el("span", "", `File: ${item.primary_file_path}`));
        fields.appendChild(el("span", "", `First: ${item.first_seen_formatted}`));
        fields.appendChild(el("span", "", `Last: ${item.last_seen_formatted}`));
        fields.appendChild(el("span", "", `Observed: ${item.observed_count}`));
        body.appendChild(fields);

        const btn = el("button", isOpen ? "btn btn-primary" : "btn btn-secondary", isOpen ? "Viewing" : "Inspect evidence");
        btn.type = "button";
        btn.addEventListener("click", () => {
          state.selected_incident_id = isOpen ? null : Number(item.id);
          state.evidence_page = 1;
          syncUrlParams();
          refreshSnapshot();
        });

        card.appendChild(body);
        card.appendChild(btn);
        listEl.appendChild(card);
      }
    }

    renderIncidentDetail(incData.open_incident, incData.items);
  }

  function renderHealth(data) {
    const h = data.health;
    const col = h.collector;
    document.getElementById("health-processed").textContent = formatNumber(col.total_valid_events);
    document.getElementById("health-pending").textContent = formatNumber(col.pending_records || 0);
    document.getElementById("health-backlog-bytes").textContent =
      `${formatNumber(col.backlog_bytes || 0)} B buffered / incomplete`;
    document.getElementById("health-invalid").textContent = formatNumber(col.total_malformed_entries);
    document.getElementById("health-duplicates").textContent = formatNumber(col.total_duplicate_events);

    const lagMs = col.recent_ingest_latency_ms;
    const pollMs = col.last_poll_duration_ms;
    document.getElementById("health-latency").textContent =
      lagMs !== null && lagMs !== undefined ? `${Number(lagMs).toFixed(1)} ms` : "N/A";
    document.getElementById("health-poll-ms").textContent =
      pollMs !== null && pollMs !== undefined
        ? `Last collector poll: ${Number(pollMs).toFixed(2)} ms`
        : "Last collector poll: N/A";

    document.getElementById("health-heartbeat").textContent = col.last_heartbeat_formatted;
    document.getElementById("health-pid-status").textContent =
      `Status: ${col.status || "idle"} · PID: ${col.pid || "N/A"}`;

    // Per-source table
    const srcBody = document.getElementById("source-health-body");
    clearChildren(srcBody);
    if (!h.sources.length) {
      const tr = document.createElement("tr");
      const td = el("td", "muted", "No source telemetry recorded yet. Start the collector service.");
      td.colSpan = 11;
      tr.appendChild(td);
      srcBody.appendChild(tr);
    } else {
      for (const s of h.sources) {
        const tr = document.createElement("tr");
        const nameTd = document.createElement("td");
        nameTd.appendChild(el("strong", "", s.source_name));
        nameTd.appendChild(el("div", "small muted", s.source_id));
        tr.appendChild(nameTd);
        tr.appendChild(el("td", "", `${s.connector_type} / ${s.input_mode}`));
        tr.appendChild(el("td", "", s.location_label));

        const stTd = document.createElement("td");
        stTd.appendChild(el("span", `status-pill ${statusBadgeClass(s.status)}`, s.status));
        if (s.status_detail) {
          stTd.appendChild(el("div", "small muted", s.status_detail));
        }
        tr.appendChild(stTd);

        tr.appendChild(el("td", "", s.last_successful_read_formatted));
        tr.appendChild(el("td", "", s.last_event_at_formatted));
        tr.appendChild(el("td", "num", formatNumber(s.processed_records)));
        tr.appendChild(el("td", "num", `${formatNumber(s.pending_records)} (${formatNumber(s.backlog_bytes)} B)`));
        tr.appendChild(el("td", "num", formatNumber(s.invalid_records)));
        tr.appendChild(el("td", "num", formatNumber(s.duplicate_records)));
        const pollStr = s.last_poll_ms != null ? `${Number(s.last_poll_ms).toFixed(2)} ms` : "N/A";
        const ingStr = s.recent_ingest_latency_ms != null ? `${Number(s.recent_ingest_latency_ms).toFixed(1)} ms` : "N/A";
        tr.appendChild(el("td", "num", `${pollStr} / ${ingStr}`));
        srcBody.appendChild(tr);
      }
    }

    // Malformed table
    const mal = h.malformed;
    state.malformed_page = mal.page;
    document.getElementById("malformed-total-label").textContent = `${formatNumber(mal.total_items)} entries`;
    document.getElementById("mal-page-label").textContent = `Page ${mal.page}/${mal.total_pages}`;
    document.getElementById("mal-prev-btn").disabled = mal.page <= 1;
    document.getElementById("mal-next-btn").disabled = mal.page >= mal.total_pages;

    const malBody = document.getElementById("malformed-body");
    clearChildren(malBody);
    if (!mal.items.length) {
      const tr = document.createElement("tr");
      const td = el("td", "muted", "No malformed or schema-invalid log entries recorded.");
      td.colSpan = 7;
      tr.appendChild(td);
      malBody.appendChild(tr);
    } else {
      for (const m of mal.items) {
        const tr = document.createElement("tr");
        tr.appendChild(el("td", "", m.source_id));
        tr.appendChild(el("td", "", m.file_path));
        tr.appendChild(el("td", "num", formatPositionRef(m.line_number, m.record_index)));
        tr.appendChild(el("td", "", m.error_type));
        tr.appendChild(el("td", "", m.error_detail));
        tr.appendChild(el("td", "", m.detected_at_formatted));
        tr.appendChild(el("td", "", m.raw_line));
        malBody.appendChild(tr);
      }
    }
  }

  function renderAll(data) {
    const prevScrollY = window.scrollY;
    lastSnapshot = data;
    renderPickers(data.filter_options);
    renderHeaderAndSidebar(data);
    renderStateBanner(data);
    renderOverview(data);
    renderInvestigation(data);
    renderHealth(data);
    if (prevScrollY > 0 && Math.abs(window.scrollY - prevScrollY) > 4) {
      window.scrollTo(window.scrollX, prevScrollY);
    }
  }

  const LIVE_FLAG_KEY = "llm_live_running";
  const LIVE_TICK_KEY = "llm_live_tick";
  const LIVE_LOCK_KEY = "llm_live_last_tick_ms";
  const bc = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel("live_log_monitor") : null;

  let streamInitialized = false;
  let serverlessPollTimer = null;
  let liveTickTimer = null;
  let inLiveTick = false;
  let demoWindowRef = null;
  let selectedUploadFiles = [];
  let mergedImportedFiles = new Map();
  let importReplaceMode = false;
  let expectedImportedNames = new Set();
  let syncingServerless = false;

  function isLiveFeedRunning() {
    return localStorage.getItem(LIVE_FLAG_KEY) === "1";
  }

  function syncLiveRunButtonUI() {
    const btn = document.getElementById("btn-live-run-toggle");
    if (!btn) return;
    const active = isLiveFeedRunning();
    btn.textContent = active ? "Stop Live" : "Live Run";
    btn.className = active ? "btn btn-danger btn-sm" : "btn btn-success btn-sm";
  }

  function recordSyncedFiles(filesList, replace) {
    if (!lastSnapshot || lastSnapshot.deployment_mode !== "serverless") return;
    if (replace) {
      mergedImportedFiles = new Map();
      expectedImportedNames = new Set();
      importReplaceMode = true;
    }
    for (const f of filesList || []) {
      if (!f || !f.name) continue;
      const fname = f.name;
      expectedImportedNames.add(fname);
      const prev = mergedImportedFiles.get(fname);
      if (prev && f.mode !== "json_array") {
        const sep = prev.content.endsWith("\n") ? "" : "\n";
        prev.content += sep + (f.content || "");
      } else {
        mergedImportedFiles.set(fname, {
          name: fname,
          content: f.content || "",
          mode: f.mode || "auto",
        });
      }
    }
  }

  async function runLiveTickFromDashboard() {
    if (!isLiveFeedRunning() || inLiveTick) return;
    const nowMs = Date.now();
    const lastLock = Number(localStorage.getItem(LIVE_LOCK_KEY) || "0");
    if (nowMs - lastLock < 420) return;
    localStorage.setItem(LIVE_LOCK_KEY, String(nowMs));

    inLiveTick = true;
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
          params: queryParamsObj(),
        }),
      });
      if (res.ok) {
        const data = await res.json();
        recordSyncedFiles(data.files || [], false);
        if (data.snapshot) renderAll(data.snapshot);
        if (bc) {
          bc.postMessage({ type: "live_tick", files: data.files || [], snapshot: data.snapshot });
        }
      }
    } catch (_err) {
    } finally {
      inLiveTick = false;
    }
  }

  function applyLiveTimerState() {
    syncLiveRunButtonUI();
    if (isLiveFeedRunning()) {
      if (!liveTickTimer) {
        liveTickTimer = setInterval(runLiveTickFromDashboard, 500);
      }
    } else if (liveTickTimer) {
      clearInterval(liveTickTimer);
      liveTickTimer = null;
    }
  }

  function queryParamsObj() {
    const obj = {};
    for (const [k, v] of new URLSearchParams(buildApiQuery()).entries()) {
      obj[k] = v;
    }
    return obj;
  }

  function ensureLiveTransport(data) {
    if (streamInitialized) return;
    streamInitialized = true;
    if (data && data.deployment_mode === "serverless") {
      if (sse) {
        try { sse.close(); } catch (_e) {}
        sse = null;
      }
      serverlessPollTimer = setInterval(refreshSnapshot, 15000);
    } else {
      connectSSE();
    }
  }

  async function syncServerlessImportsIfNeeded(data) {
    if (
      syncingServerless ||
      !data ||
      data.deployment_mode !== "serverless" ||
      expectedImportedNames.size === 0 ||
      mergedImportedFiles.size === 0
    ) {
      return false;
    }
    const present = new Set(data.all_source_files || []);
    let missing = false;
    for (const name of expectedImportedNames) {
      if (!present.has(name)) {
        missing = true;
        break;
      }
    }
    if (!missing) return false;

    syncingServerless = true;
    try {
      const res = await fetch("api/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          files: Array.from(mergedImportedFiles.values()),
          replace: importReplaceMode,
          params: queryParamsObj(),
        }),
      });
      if (res.ok) {
        const payload = await res.json();
        if (payload.snapshot) {
          renderAll(payload.snapshot);
          return true;
        }
      }
      return false;
    } finally {
      syncingServerless = false;
    }
  }

  async function refreshSnapshot() {
    if (inFlight) {
      queuedRefresh = true;
      return;
    }
    inFlight = true;
    try {
      const res = await fetch(`api/snapshot?${buildApiQuery()}`, { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const resynced = await syncServerlessImportsIfNeeded(data);
      if (!resynced) {
        renderAll(data);
      }
      ensureLiveTransport(data);
    } catch (err) {
      const badge = document.getElementById("feed-status-badge");
      badge.textContent = "Disconnected";
      badge.className = "status-pill status-disconnected";
      document.getElementById("feed-status-detail").textContent =
        `Dashboard API unavailable (${err.message || err})`;
    } finally {
      inFlight = false;
      if (queuedRefresh) {
        queuedRefresh = false;
        refreshSnapshot();
      }
    }
  }

  function connectSSE() {
    if (sse) {
      try { sse.close(); } catch (_e) {}
    }
    sse = new EventSource("api/stream");
    sse.addEventListener("update", () => {
      refreshSnapshot();
    });
    sse.addEventListener("heartbeat", (evt) => {
      const nowMs = Date.now();
      let payload = {};
      try { payload = JSON.parse(evt.data || "{}"); } catch (_e) {}
      const statusChanged =
        lastSnapshot &&
        lastSnapshot.health &&
        lastSnapshot.health.collector &&
        payload.status &&
        lastSnapshot.health.collector.status !== payload.status;
      if (statusChanged || nowMs - lastHeartBeatCheckAt >= 4000) {
        lastHeartBeatCheckAt = nowMs;
        refreshSnapshot();
      }
    });
    sse.onerror = () => {
      for (const id of ["feed-status-badge", "sidebar-feed-badge"]) {
        const badge = document.getElementById(id);
        badge.textContent = "Disconnected";
        badge.className = "status-pill status-disconnected";
      }
      document.getElementById("feed-status-detail").textContent =
        "Live SSE connection lost — attempting automatic reconnect...";
    };
  }

  function clearTopFilters() {
    state.time_range = "Last 15 minutes";
    state.custom_start = "";
    state.custom_end = "";
    state.location_query = "";
    state.unknown_only = false;
    state.source_query = "";
    state.destination_query = "";
    state.rules = [];
    state.severities = [];
    state.incident_search = "";
    state.incident_page = 1;

    document.getElementById("filter-time-range").value = state.time_range;
    document.getElementById("filter-location").value = "";
    document.getElementById("filter-unknown-only").checked = false;
    document.getElementById("filter-source").value = "";
    document.getElementById("filter-destination").value = "";
    document.getElementById("incident-search-input").value = "";
    document.getElementById("custom-start").value = "";
    document.getElementById("custom-end").value = "";
    toggleCustomTimeRow();
    syncUrlParams();
    refreshSnapshot();
  }

  function bindDebouncedInput(id, onVal) {
    let timer = null;
    const input = document.getElementById(id);
    const trigger = () => {
      clearTimeout(timer);
      timer = setTimeout(() => onVal(input.value), 120);
    };
    input.addEventListener("input", trigger);
    input.addEventListener("change", () => {
      clearTimeout(timer);
      onVal(input.value);
    });
  }

  function bindEvents() {
    document.getElementById("filter-time-range").addEventListener("change", (e) => {
      state.time_range = e.target.value;
      state.incident_page = 1;
      toggleCustomTimeRow();
      syncUrlParams();
      if (state.time_range !== "Custom range") refreshSnapshot();
    });

    document.getElementById("btn-apply-custom-time").addEventListener("click", () => {
      state.custom_start = document.getElementById("custom-start").value;
      state.custom_end = document.getElementById("custom-end").value;
      state.incident_page = 1;
      syncUrlParams();
      refreshSnapshot();
    });

    bindDebouncedInput("filter-location", (val) => {
      state.location_query = val;
      state.incident_page = 1;
      syncUrlParams();
      refreshSnapshot();
    });

    document.getElementById("filter-unknown-only").addEventListener("change", (e) => {
      state.unknown_only = !!e.target.checked;
      state.incident_page = 1;
      syncUrlParams();
      refreshSnapshot();
    });

    bindDebouncedInput("filter-source", (val) => {
      state.source_query = val;
      state.incident_page = 1;
      syncUrlParams();
      refreshSnapshot();
    });

    bindDebouncedInput("filter-destination", (val) => {
      state.destination_query = val;
      state.incident_page = 1;
      syncUrlParams();
      refreshSnapshot();
    });

    document.getElementById("tz-select").addEventListener("change", (e) => {
      state.tz = e.target.value;
      syncUrlParams();
      refreshSnapshot();
    });

    document.getElementById("btn-clear-filters").addEventListener("click", clearTopFilters);
    document.getElementById("banner-clear-filters").addEventListener("click", clearTopFilters);

    document.getElementById("banner-all-files").addEventListener("click", () => {
      state.selected_file = null;
      state.incident_page = 1;
      state.malformed_page = 1;
      syncUrlParams();
      refreshSnapshot();
    });

    document.getElementById("btn-all-files").addEventListener("click", () => {
      state.selected_file = null;
      state.incident_page = 1;
      state.malformed_page = 1;
      syncUrlParams();
      refreshSnapshot();
    });

    bindDebouncedInput("file-search-input", (val) => {
      state.file_search = val;
      state.file_page = 1;
      refreshSnapshot();
    });

    document.getElementById("file-sort-select").addEventListener("change", (e) => {
      state.file_sort = e.target.value;
      state.file_page = 1;
      refreshSnapshot();
    });

    document.getElementById("file-prev-btn").addEventListener("click", () => {
      if (state.file_page > 1) {
        state.file_page -= 1;
        refreshSnapshot();
      }
    });
    document.getElementById("file-next-btn").addEventListener("click", () => {
      state.file_page += 1;
      refreshSnapshot();
    });

    bindDebouncedInput("location-table-search", (val) => {
      state.location_table_search = val;
      if (lastSnapshot) renderLocationTable(lastSnapshot.overview.location_table);
    });

    bindDebouncedInput("incident-search-input", (val) => {
      state.incident_search = val;
      state.incident_page = 1;
      refreshSnapshot();
    });

    document.getElementById("inc-prev-btn").addEventListener("click", () => {
      if (state.incident_page > 1) {
        state.incident_page -= 1;
        refreshSnapshot();
      }
    });
    document.getElementById("inc-next-btn").addEventListener("click", () => {
      state.incident_page += 1;
      refreshSnapshot();
    });

    document.getElementById("ev-prev-btn").addEventListener("click", () => {
      if (state.evidence_page > 1) {
        state.evidence_page -= 1;
        refreshSnapshot();
      }
    });
    document.getElementById("ev-next-btn").addEventListener("click", () => {
      state.evidence_page += 1;
      refreshSnapshot();
    });

    document.getElementById("mal-prev-btn").addEventListener("click", () => {
      if (state.malformed_page > 1) {
        state.malformed_page -= 1;
        refreshSnapshot();
      }
    });
    document.getElementById("mal-next-btn").addEventListener("click", () => {
      state.malformed_page += 1;
      refreshSnapshot();
    });

    document.getElementById("btn-close-detail").addEventListener("click", () => {
      state.selected_incident_id = null;
      state.evidence_page = 1;
      syncUrlParams();
      refreshSnapshot();
    });

    // Import Log Files controls
    const importPanel = document.getElementById("import-panel");
    const openImport = () => importPanel.classList.remove("hidden");
    const closeImport = () => importPanel.classList.add("hidden");
    document.getElementById("btn-toggle-import").addEventListener("click", () => {
      importPanel.classList.toggle("hidden");
    });
    document.getElementById("btn-sidebar-import").addEventListener("click", () => {
      openImport();
      window.scrollTo({ top: 0, behavior: "smooth" });
    });
    document.getElementById("btn-close-import").addEventListener("click", closeImport);

    const fileInput = document.getElementById("import-file-input");
    const dropzone = document.getElementById("import-dropzone");
    const selLabel = document.getElementById("import-selected-label");

    const setSelectedFiles = (fileList) => {
      selectedUploadFiles = Array.from(fileList || []);
      if (!selectedUploadFiles.length) {
        selLabel.textContent = "No files selected yet (supports multiple files up to 6 MB)";
      } else {
        selLabel.textContent = `Ready to analyze: ${selectedUploadFiles.map((f) => f.name).join(", ")}`;
      }
    };

    fileInput.addEventListener("change", (e) => setSelectedFiles(e.target.files));
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("drag-over");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag-over"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("drag-over");
      if (e.dataTransfer && e.dataTransfer.files) {
        setSelectedFiles(e.dataTransfer.files);
      }
    });

    async function submitImport(filesPayload, replaceExisting) {
      const msgEl = document.getElementById("import-status-msg");
      msgEl.textContent = "Processing imported logs...";
      try {
        if (replaceExisting) {
          state.selected_file = null;
          state.selected_incident_id = null;
          state.incident_page = 1;
          state.file_page = 1;
          importedBatches = [];
          expectedImportedNames = new Set();
        }

        const res = await fetch("api/import", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            files: filesPayload,
            replace: replaceExisting,
            params: queryParamsObj(),
          }),
        });
        const payload = await res.json();
        if (!res.ok) {
          msgEl.textContent = `Import failed: ${payload.error || res.statusText}`;
          return;
        }

        // Track imported content for serverless container continuity
        if (lastSnapshot && lastSnapshot.deployment_mode === "serverless") {
          const mappedFiles = (payload.imported_files || []).map((m, idx) => ({
            name: m.file_path,
            content: filesPayload[idx] ? filesPayload[idx].content : "",
            mode: m.input_mode,
          }));
          recordSyncedFiles(mappedFiles, replaceExisting);
        }

        // Auto-switch to "All time" if imported events fall outside current preset window
        const snap = payload.snapshot;
        let windowSwitched = false;
        if (
          payload.imported_events_in_db > 0 &&
          state.time_range !== "All time" &&
          snap &&
          snap.overview &&
          snap.overview.summary &&
          snap.overview.summary.checked_events === 0
        ) {
          state.time_range = "All time";
          document.getElementById("filter-time-range").value = "All time";
          toggleCustomTimeRow();
          windowSwitched = true;
        }

        const st = payload.stats || {};
        const names = (payload.imported_files || []).map((f) => f.file_path).join(", ");
        msgEl.textContent =
          `Imported ${names}: ${st.new_valid_events || 0} valid, ${st.new_incidents || 0} incident(s), ` +
          `${st.new_malformed || 0} invalid, ${st.new_duplicates || 0} duplicate(s).` +
          (windowSwitched ? " Switched window to 'All time' to show imported timestamps." : "");

        syncUrlParams();
        if (windowSwitched) {
          await refreshSnapshot();
        } else if (snap) {
          renderAll(snap);
        }
      } catch (err) {
        msgEl.textContent = `Import error: ${err.message || err}`;
      }
    }

    document.getElementById("btn-run-import").addEventListener("click", async () => {
      const mode = document.getElementById("import-mode-select").value;
      const replaceExisting = !!document.getElementById("import-replace-chk").checked;
      const pasteText = document.getElementById("import-paste-text").value;
      const pasteName = document.getElementById("import-paste-name").value.trim() || "pasted-events.jsonl";

      const filesPayload = [];
      for (const f of selectedUploadFiles) {
        const text = await f.text();
        filesPayload.push({ name: f.name, content: text, mode });
      }
      if (pasteText.trim()) {
        filesPayload.push({ name: pasteName, content: pasteText, mode });
      }
      if (!filesPayload.length) {
        document.getElementById("import-status-msg").textContent =
          "Select one or more .jsonl/.json files or paste log content first.";
        return;
      }
      await submitImport(filesPayload, replaceExisting);
      fileInput.value = "";
      setSelectedFiles([]);
    });

    document.getElementById("btn-load-sample-array").addEventListener("click", async () => {
      const nowMs = Date.now();
      const iso = (offsetSec) => new Date(nowMs - offsetSec * 1000).toISOString();
      const sampleArr = [
        { event_id: `arr-ok-1-${nowMs}`, timestamp: iso(45), source_ip: "192.0.2.15", source_location: "Simulated: Bengaluru, IN", destination_service: "partner-gateway.example.invalid", action: "api_access", outcome: "allowed" },
        { event_id: `arr-ok-2-${nowMs}`, timestamp: iso(40), source_ip: "192.0.2.91", source_location: null, destination_service: "partner-gateway.example.invalid", action: "session_check", outcome: "allowed" },
        { event_id: `arr-den-1-${nowMs}`, timestamp: iso(25), source_ip: "203.0.113.77", source_location: "Simulated: Chennai, IN", destination_service: "partner-gateway.example.invalid", action: "login", outcome: "denied" },
        { event_id: `arr-den-2-${nowMs}`, timestamp: iso(20), source_ip: "203.0.113.77", source_location: "Simulated: Chennai, IN", destination_service: "partner-gateway.example.invalid", action: "login", outcome: "denied" },
        { event_id: `arr-den-3-${nowMs}`, timestamp: iso(15), source_ip: "203.0.113.77", source_location: "Simulated: Chennai, IN", destination_service: "partner-gateway.example.invalid", action: "token_verify", outcome: "denied" },
        { event_id: `arr-den-4-${nowMs}`, timestamp: iso(10), source_ip: "203.0.113.77", source_location: "Simulated: Chennai, IN", destination_service: "partner-gateway.example.invalid", action: "login", outcome: "denied" },
        { event_id: `arr-den-5-${nowMs}`, timestamp: iso(5), source_ip: "203.0.113.77", source_location: "Simulated: Chennai, IN", destination_service: "partner-gateway.example.invalid", action: "api_access", outcome: "denied" },
        { invalid_record: "missing_timestamp_and_outcome" }
      ];
      await submitImport(
        [{ name: "sample-batch.json", content: JSON.stringify(sampleArr, null, 2), mode: "json_array" }],
        false
      );
    });

    document.getElementById("btn-reset-demo").addEventListener("click", async () => {
      const msgEl = document.getElementById("import-status-msg");
      msgEl.textContent = "Resetting workspace to 100-event synthetic demo...";
      localStorage.setItem(LIVE_FLAG_KEY, "0");
      applyLiveTimerState();
      mergedImportedFiles = new Map();
      importReplaceMode = false;
      expectedImportedNames = new Set();
      state.selected_file = null;
      state.selected_incident_id = null;
      state.incident_page = 1;
      state.file_page = 1;
      state.time_range = "Last 15 minutes";
      document.getElementById("filter-time-range").value = "Last 15 minutes";
      toggleCustomTimeRow();
      syncUrlParams();
      const res = await fetch("api/demo/reset", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ params: queryParamsObj() }),
      });
      const payload = await res.json();
      if (res.ok && payload.snapshot) {
        renderAll(payload.snapshot);
        msgEl.textContent = "Workspace reset to 100-event synthetic demo (1 incident, 5 evidence records).";
      } else {
        msgEl.textContent = `Reset failed: ${payload.error || res.statusText}`;
      }
    });

    // 2-Page Demo Source navigation & direct Live Run toggle
    document.getElementById("btn-demo-page").addEventListener("click", (e) => {
      if (demoWindowRef && !demoWindowRef.closed) {
        e.preventDefault();
        demoWindowRef.focus();
        return;
      }
      demoWindowRef = window.open("demo", "live_log_monitor_demo");
      if (demoWindowRef) {
        e.preventDefault();
        demoWindowRef.focus();
      }
    });

    document.getElementById("btn-live-run-toggle").addEventListener("click", () => {
      const next = !isLiveFeedRunning();
      localStorage.setItem(LIVE_FLAG_KEY, next ? "1" : "0");
      applyLiveTimerState();
      if (bc) bc.postMessage({ type: "live_state", running: next });
      if (next) runLiveTickFromDashboard();
    });

    if (bc) {
      bc.onmessage = (evt) => {
        const msg = evt.data || {};
        if (msg.type === "live_state") {
          applyLiveTimerState();
        } else if (msg.type === "live_tick" || msg.type === "demo_batch") {
          recordSyncedFiles(msg.files || [], false);
          refreshSnapshot();
        } else if (msg.type === "demo_reset") {
          mergedImportedFiles = new Map();
          importReplaceMode = false;
          expectedImportedNames = new Set();
          refreshSnapshot();
        }
      };
    }

    window.addEventListener("storage", (e) => {
      if (e.key === LIVE_FLAG_KEY) applyLiveTimerState();
    });
    applyLiveTimerState();

    // Close multi-pickers when clicking outside
    document.addEventListener("click", (e) => {
      for (const id of ["rule-picker", "severity-picker"]) {
        const d = document.getElementById(id);
        if (d.open && !d.contains(e.target)) {
          d.open = false;
        }
      }
    });
  }

  loadInitialUrlParams();
  bindEvents();
  refreshSnapshot();
})();
