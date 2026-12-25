#include "html_report.h"

#include <Windows.h>
#include <shellapi.h>
#include <cstdio>
#include <ctime>
#include <string>

namespace hwid::cli {

namespace {

[[nodiscard]] std::string esc(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '<':  out += "\\u003c"; break;
            default:   out += c;
        }
    }
    return out;
}

void json_id(std::string& js, const IdentifierEntry& e) {
    js += "{\"name\":\""; js += esc(e.name);
    js += "\",\"key\":\""; js += esc(e.key);
    js += "\",\"clean\":\""; js += esc(e.clean_value);
    js += "\",\"spoofed\":\""; js += esc(e.spoofed_value);
    js += "\",\"clean_us\":"; js += std::to_string(e.clean_us);
    js += ",\"spoofed_us\":"; js += std::to_string(e.spoofed_us);
    js += ",\"changed\":"; js += e.changed ? "true" : "false";
    js += "}";
}

void json_timing(std::string& js, const TimingEntry& t) {
    js += "{\"name\":\""; js += esc(t.name);
    js += "\",\"measured\":"; js += std::to_string(t.measured);
    js += ",\"baseline\":"; js += std::to_string(t.baseline);
    js += ",\"ratio\":"; js += std::to_string(t.ratio);
    js += ",\"flagged\":"; js += t.flagged ? "true" : "false";
    js += "}";
}

void json_xref(std::string& js, const CrossRefEntry& c) {
    js += "{\"name\":\""; js += esc(c.name);
    js += "\",\"detail\":\""; js += esc(c.detail);
    js += "\",\"flagged\":"; js += c.flagged ? "true" : "false";
    js += ",\"score\":"; js += std::to_string(c.score);
    js += "}";
}

void json_integrity(std::string& js, const IntegrityEntry& e) {
    js += "{\"dll\":\""; js += esc(e.dll_name);
    js += "\",\"func\":\""; js += esc(e.function_name);
    js += "\",\"address\":"; js += std::to_string(e.address);
    js += ",\"iat\":"; js += e.iat_modified ? "true" : "false";
    js += ",\"inline\":"; js += e.prologue_patched ? "true" : "false";
    js += "}";
}

void json_module(std::string& js, const ModuleEntry& m) {
    js += "{\"desc\":\""; js += esc(m.description);
    js += "\",\"address\":"; js += std::to_string(m.address);
    js += ",\"size\":"; js += std::to_string(m.size);
    js += ",\"hidden\":"; js += m.is_hidden ? "true" : "false";
    js += ",\"injected\":"; js += m.is_injected ? "true" : "false";
    js += "}";
}

void json_score(std::string& js, const ScoreSummary& s) {
    js += "{\"timing\":"; js += std::to_string(s.timing);
    js += ",\"cross_ref\":"; js += std::to_string(s.cross_ref);
    js += ",\"registry\":"; js += std::to_string(s.registry);
    js += ",\"integrity\":"; js += std::to_string(s.integrity);
    js += ",\"modules\":"; js += std::to_string(s.modules);
    js += ",\"total\":"; js += std::to_string(s.total);
    js += ",\"verdict\":\""; js += s.verdict;
    js += "\"}";
}

[[nodiscard]] std::string build_json(const ReportData& d) {
    std::string js = "{";
    js += "\"profile\":\""; js += esc(d.profile_name); js += "\",";
    js += "\"spoofed_targets\":[";
    for (size_t i = 0; i < d.spoofed_targets.size(); ++i) {
        if (i) js += ',';
        js += "\""; js += esc(d.spoofed_targets[i]); js += "\"";
    }
    js += "],";
    js += "\"timestamp\":\""; js += esc(d.timestamp); js += "\",";

    js += "\"identifiers\":[";
    for (size_t i = 0; i < d.identifiers.size(); ++i) {
        if (i) js += ',';
        json_id(js, d.identifiers[i]);
    }
    js += "],";

    js += "\"detection\":{\"clean\":";
    json_score(js, d.clean_score);
    js += ",\"spoofed\":";
    json_score(js, d.spoofed_score);
    js += "},";

    js += "\"timing_checks\":[";
    for (size_t i = 0; i < d.timing_checks.size(); ++i) {
        if (i) js += ',';
        json_timing(js, d.timing_checks[i]);
    }
    js += "],";

    js += "\"cross_ref_checks\":[";
    for (size_t i = 0; i < d.cross_ref_checks.size(); ++i) {
        if (i) js += ',';
        json_xref(js, d.cross_ref_checks[i]);
    }
    js += "],";

    js += "\"integrity_findings\":[";
    for (size_t i = 0; i < d.integrity_findings.size(); ++i) {
        if (i) js += ',';
        json_integrity(js, d.integrity_findings[i]);
    }
    js += "],";

    js += "\"module_anomalies\":[";
    for (size_t i = 0; i < d.module_anomalies.size(); ++i) {
        if (i) js += ',';
        json_module(js, d.module_anomalies[i]);
    }
    js += "]}";

    return js;
}

} // anonymous namespace

std::string generate_html_report(const ReportData& data) {
    std::string json = build_json(data);

    std::string html = R"(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>HWID Shield - Test Report</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#0d1117;--surface:#161b22;--surface2:#1c2128;--border:#30363d;
  --text:#e6edf3;--dim:#8b949e;--accent:#58a6ff;
  --green:#3fb950;--red:#f85149;--yellow:#d29922;--purple:#bc8cff;
  --mono:'Cascadia Code','Fira Code','Consolas','Courier New',monospace;
  --sans:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;
}
body{background:var(--bg);color:var(--text);font-family:var(--sans);line-height:1.5;padding:24px}
.container{max-width:1200px;margin:0 auto}
.header{display:flex;align-items:center;justify-content:space-between;padding:20px 0;border-bottom:1px solid var(--border);margin-bottom:24px}
.header h1{font-size:1.5rem;font-weight:600;display:flex;align-items:center;gap:10px}
.header h1 .icon{color:var(--accent);font-size:1.3rem}
.header .meta{color:var(--dim);font-size:0.85rem;text-align:right}
.badge{display:inline-block;padding:2px 10px;border-radius:12px;font-size:0.75rem;font-weight:600;text-transform:uppercase;letter-spacing:0.5px}
.badge-profile{background:rgba(88,166,255,0.15);color:var(--accent);border:1px solid rgba(88,166,255,0.3)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px;margin-bottom:24px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:20px}
.card .label{color:var(--dim);font-size:0.75rem;text-transform:uppercase;letter-spacing:1px;margin-bottom:8px}
.card .value{font-size:2rem;font-weight:700;font-family:var(--mono)}
.card .sub{color:var(--dim);font-size:0.8rem;margin-top:4px}
.verdict-clean .value{color:var(--green)}
.verdict-suspicious .value{color:var(--yellow)}
.verdict-spoofed .value{color:var(--red)}
.meter{height:6px;background:var(--surface2);border-radius:3px;margin-top:12px;overflow:hidden}
.meter-fill{height:100%;border-radius:3px;transition:width 0.6s ease}
.meter-green{background:var(--green)}.meter-yellow{background:var(--yellow)}.meter-red{background:var(--red)}
.section{margin-bottom:32px}
.section-title{font-size:1.1rem;font-weight:600;margin-bottom:16px;padding-bottom:8px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:8px}
.section-title .dot{width:8px;height:8px;border-radius:50%;display:inline-block}
.cmp-table{width:100%;border-collapse:separate;border-spacing:0;background:var(--surface);border:1px solid var(--border);border-radius:8px;overflow:hidden}
.cmp-table th{background:var(--surface2);color:var(--dim);font-size:0.75rem;text-transform:uppercase;letter-spacing:0.5px;padding:12px 16px;text-align:left;font-weight:600}
.cmp-table td{padding:10px 16px;border-top:1px solid var(--border);font-size:0.9rem}
.cmp-table tr:hover td{background:rgba(88,166,255,0.04)}
.cmp-table .mono{font-family:var(--mono);font-size:0.82rem;word-break:break-all}
.diff-changed{color:var(--red);font-weight:600}
.diff-same{color:var(--green)}
.diff-badge{display:inline-block;width:28px;text-align:center;font-weight:700;font-family:var(--mono);font-size:0.8rem}
.timing-row{display:flex;align-items:center;gap:12px;padding:8px 0;border-bottom:1px solid var(--border)}
.timing-row:last-child{border-bottom:none}
.timing-label{width:140px;font-size:0.85rem;color:var(--dim);flex-shrink:0}
.timing-bars{flex:1;display:flex;flex-direction:column;gap:4px}
.timing-bar{display:flex;align-items:center;gap:8px}
.timing-bar-label{width:60px;font-size:0.7rem;color:var(--dim);text-align:right;flex-shrink:0}
.timing-bar-track{flex:1;height:16px;background:var(--surface2);border-radius:3px;overflow:hidden}
.timing-bar-fill{height:100%;border-radius:3px;min-width:2px;transition:width 0.5s ease}
.timing-bar-fill.clean{background:var(--accent)}
.timing-bar-fill.spoofed{background:var(--purple)}
.timing-bar-value{font-family:var(--mono);font-size:0.72rem;width:70px;text-align:right;flex-shrink:0}
.timing-flag{color:var(--red);font-size:0.7rem;font-weight:600;width:50px;text-align:center;flex-shrink:0}
.det-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.det-card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:16px}
.det-card h4{font-size:0.85rem;color:var(--dim);margin-bottom:12px;text-transform:uppercase;letter-spacing:0.5px}
.det-row{display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border);font-size:0.85rem}
.det-row:last-child{border-bottom:none}
.det-row .check-name{color:var(--dim)}
.det-row .check-score{font-family:var(--mono);font-weight:600}
.det-row.flagged .check-score{color:var(--red)}
.summary{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:24px;margin-top:24px;text-align:center}
.summary .big{font-size:1.2rem;font-weight:600;margin-bottom:8px}
.summary .detail{color:var(--dim);font-size:0.9rem}
.summary.pass{border-color:var(--green);background:rgba(63,185,80,0.06)}
.summary.warn{border-color:var(--yellow);background:rgba(210,153,34,0.06)}
.summary.fail{border-color:var(--red);background:rgba(248,81,73,0.06)}
</style>
</head>
<body>
<div class="container" id="app"></div>
<script>
const DATA = )";

    html += json;

    html += R"(;
function render(){
  const app=document.getElementById('app');const d=DATA;
  const changed=d.identifiers.filter(i=>i.changed).length;
  const detected=d.timing_checks.filter(t=>t.flagged).length+d.cross_ref_checks.filter(c=>c.flagged).length;
  const maxT=Math.max(...d.timing_checks.map(t=>Math.max(t.measured,t.baseline)));
  function mc(s){return s<=25?'meter-green':s<=60?'meter-yellow':'meter-red'}
  function vc(v){return v==='CLEAN'?'verdict-clean':v==='SPOOFED'?'verdict-spoofed':'verdict-suspicious'}
  let h='';
  h+=`<div class="header"><h1><span class="icon">&#9632;</span> HWID Shield <span style="color:var(--dim);font-weight:400">Test Report</span></h1><div class="meta"><span class="badge badge-profile">${d.profile}</span><br><span style="margin-top:4px;display:inline-block">${d.timestamp}</span></div></div>`;
  h+=`<div class="cards"><div class="card"><div class="label">Identifiers Spoofed</div><div class="value" style="color:var(--accent)">${changed} / ${d.identifiers.length}</div><div class="sub">Targets: ${d.spoofed_targets.join(', ')}</div></div>`;
  h+=`<div class="card ${vc(d.detection.clean.verdict)}"><div class="label">Clean Score</div><div class="value">${d.detection.clean.total}</div><div class="sub">${d.detection.clean.verdict}</div><div class="meter"><div class="meter-fill ${mc(d.detection.clean.total)}" style="width:${d.detection.clean.total}%"></div></div></div>`;
  h+=`<div class="card ${vc(d.detection.spoofed.verdict)}"><div class="label">Spoofed Score</div><div class="value">${d.detection.spoofed.total}</div><div class="sub">${d.detection.spoofed.verdict}</div><div class="meter"><div class="meter-fill ${mc(d.detection.spoofed.total)}" style="width:${d.detection.spoofed.total}%"></div></div></div>`;
  h+=`<div class="card"><div class="label">Detection Flags</div><div class="value" style="color:${detected>0?'var(--green)':'var(--red)'}">${detected}</div><div class="sub">${detected>0?'Checks triggered':'No flags raised'}</div></div></div>`;
  h+=`<div class="section"><div class="section-title"><span class="dot" style="background:var(--accent)"></span>Identifier Comparison</div><table class="cmp-table"><thead><tr><th>Identifier</th><th>Clean Value</th><th>Spoofed Value</th><th style="width:50px">Diff</th></tr></thead><tbody>`;
  for(const id of d.identifiers){const b=id.changed?'<span class="diff-badge" style="color:var(--red)">!=</span>':'<span class="diff-badge" style="color:var(--green)">==</span>';h+=`<tr><td style="font-weight:500">${id.name}</td><td class="mono">${id.clean||'(empty)'}</td><td class="mono ${id.changed?'diff-changed':''}">${id.spoofed||'(empty)'}</td><td>${b}</td></tr>`;}
  h+=`</tbody></table></div>`;
  h+=`<div class="section"><div class="section-title"><span class="dot" style="background:var(--purple)"></span>Timing Analysis</div><div style="background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:16px"><div style="display:flex;gap:16px;margin-bottom:12px;font-size:0.75rem;color:var(--dim)"><span><span style="display:inline-block;width:12px;height:12px;background:var(--accent);border-radius:2px;vertical-align:middle;margin-right:4px"></span> Clean</span><span><span style="display:inline-block;width:12px;height:12px;background:var(--purple);border-radius:2px;vertical-align:middle;margin-right:4px"></span> Spoofed</span><span style="margin-left:auto">Flagged if &gt; 3x baseline</span></div>`;
  for(const t of d.timing_checks){const ci=d.identifiers.find(i=>i.key===t.name);const cu=ci?ci.clean_us:t.baseline;const cp=Math.min((cu/maxT)*100,100);const sp=Math.min((t.measured/maxT)*100,100);h+=`<div class="timing-row"><div class="timing-label">${t.name.replace(/_/g,' ')}</div><div class="timing-bars"><div class="timing-bar"><div class="timing-bar-label">Clean</div><div class="timing-bar-track"><div class="timing-bar-fill clean" style="width:${cp}%"></div></div><div class="timing-bar-value">${cu.toFixed(0)} us</div></div><div class="timing-bar"><div class="timing-bar-label">Spoof</div><div class="timing-bar-track"><div class="timing-bar-fill spoofed" style="width:${sp}%"></div></div><div class="timing-bar-value">${t.measured.toFixed(0)} us</div></div></div><div class="timing-flag">${t.flagged?'&#9888; FLAG':''}</div></div>`;}
  h+=`</div></div>`;
  h+=`<div class="section"><div class="section-title"><span class="dot" style="background:var(--green)"></span>Detection Breakdown</div><div class="det-grid"><div class="det-card"><h4>Timing Checks (Spoofed Run)</h4>`;
  for(const t of d.timing_checks){h+=`<div class="det-row${t.flagged?' flagged':''}"><span class="check-name">${t.name.replace(/_/g,' ')}</span><span class="check-score">${t.ratio.toFixed(1)}x ${t.flagged?'FLAGGED':'OK'}</span></div>`;}
  h+=`</div><div class="det-card"><h4>Cross-Reference Checks</h4>`;
  for(const c of d.cross_ref_checks){h+=`<div class="det-row${c.flagged?' flagged':''}"><span class="check-name">${c.name.replace(/_/g,' ')}</span><span class="check-score">${c.flagged?'+'+c.score+' FLAGGED':'OK'}</span></div>`;}
  h+=`</div></div></div>`;
  if(d.integrity_findings.length>0||d.module_anomalies.length>0){h+=`<div class="section"><div class="section-title"><span class="dot" style="background:var(--red)"></span>Code Integrity &amp; Module Scan</div><div class="det-grid">`;
  h+=`<div class="det-card"><h4>Hook Detection</h4>`;
  if(d.integrity_findings.length===0){h+=`<div class="det-row"><span class="check-name" style="color:var(--green)">No hooks detected</span></div>`;}
  for(const f of d.integrity_findings){h+=`<div class="det-row flagged"><span class="check-name">${f.dll}!${f.func}</span><span class="check-score">${f.iat?'IAT ':''}${f.inline?'INLINE ':''}</span></div>`;}
  h+=`</div><div class="det-card"><h4>Memory Anomalies</h4>`;
  if(d.module_anomalies.length===0){h+=`<div class="det-row"><span class="check-name" style="color:var(--green)">No anomalies</span></div>`;}
  for(const m of d.module_anomalies){h+=`<div class="det-row flagged"><span class="check-name">${m.desc}</span><span class="check-score">0x${m.address.toString(16).toUpperCase()}</span></div>`;}
  h+=`</div></div></div>`;}
  h+=`<div class="section"><div class="section-title"><span class="dot" style="background:var(--yellow)"></span>Score Breakdown</div><div class="det-grid"><div class="det-card"><h4>Clean Run</h4><div class="det-row"><span class="check-name">Timing</span><span class="check-score">${d.detection.clean.timing}</span></div><div class="det-row"><span class="check-name">Cross-reference</span><span class="check-score">${d.detection.clean.cross_ref}</span></div><div class="det-row"><span class="check-name">Registry</span><span class="check-score">${d.detection.clean.registry}</span></div><div class="det-row"><span class="check-name">Integrity</span><span class="check-score">${d.detection.clean.integrity}</span></div><div class="det-row"><span class="check-name">Modules</span><span class="check-score">${d.detection.clean.modules}</span></div><div class="det-row" style="font-weight:700;border-top:2px solid var(--border)"><span>Total</span><span class="check-score">${d.detection.clean.total} / 100</span></div></div>`;
  h+=`<div class="det-card"><h4>Spoofed Run</h4><div class="det-row${d.detection.spoofed.timing>0?' flagged':''}"><span class="check-name">Timing</span><span class="check-score">${d.detection.spoofed.timing}</span></div><div class="det-row${d.detection.spoofed.cross_ref>0?' flagged':''}"><span class="check-name">Cross-reference</span><span class="check-score">${d.detection.spoofed.cross_ref}</span></div><div class="det-row${d.detection.spoofed.registry>0?' flagged':''}"><span class="check-name">Registry</span><span class="check-score">${d.detection.spoofed.registry}</span></div><div class="det-row${d.detection.spoofed.integrity>0?' flagged':''}"><span class="check-name">Integrity</span><span class="check-score">${d.detection.spoofed.integrity}</span></div><div class="det-row${d.detection.spoofed.modules>0?' flagged':''}"><span class="check-name">Modules</span><span class="check-score">${d.detection.spoofed.modules}</span></div><div class="det-row" style="font-weight:700;border-top:2px solid var(--border)"><span>Total</span><span class="check-score">${d.detection.spoofed.total} / 100</span></div></div></div></div>`;
  const sv=d.detection.spoofed.verdict;const sc=sv==='CLEAN'?'fail':sv==='SPOOFED'?'pass':'warn';
  const sm=sv==='CLEAN'?'Spoofing was NOT detected. Your anti-cheat needs stronger checks.':sv==='SPOOFED'?'Spoofing was successfully detected. Your anti-cheat caught the spoof.':'Spoofing raised suspicion but did not reach SPOOFED threshold. Consider tuning check weights.';
  h+=`<div class="summary ${sc}"><div class="big">${sv==='CLEAN'?'&#10060;':sv==='SPOOFED'?'&#9989;':'&#9888;'} ${sm}</div><div class="detail">${changed} identifier(s) spoofed &middot; ${detected} detection flag(s) raised &middot; Score: ${d.detection.clean.total} &rarr; ${d.detection.spoofed.total}</div></div>`;
  app.innerHTML=h;
}
render();
</script>
</body>
</html>)";

    return html;
}

bool write_and_open_report(const std::string& html, const std::string& path) {
    FILE* f = nullptr;
    if (fopen_s(&f, path.c_str(), "w") != 0 || !f) return false;
    std::fwrite(html.data(), 1, html.size(), f);
    std::fclose(f);

    std::wstring wpath(path.begin(), path.end());
    ShellExecuteW(nullptr, L"open", wpath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    return true;
}

} // namespace hwid::cli
