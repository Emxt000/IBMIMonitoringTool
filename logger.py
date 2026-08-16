import json
import os
import socket
from datetime import datetime

HOURS = [
    "12AM", "1AM", "2AM", "3AM", "4AM", "5AM", "6AM", "7AM", "8AM", "9AM", "10AM", "11AM",
    "12PM", "1PM", "2PM", "3PM", "4PM", "5PM", "6PM", "7PM", "8PM", "9PM", "10PM", "11PM"
]

def get_daily_filename():
    """Generates an HTML filename based on the current date."""
    today_str = datetime.now().strftime("%Y-%m-%d")
    return f"lpar_metrics_log_{today_str}.html"

def get_daily_json_filename():
    """Generates a JSON data store filename for keeping track of hourly snapshots."""
    today_str = datetime.now().strftime("%Y-%m-%d")
    return f"hourly_summary_{today_str}.json"

def load_hourly_summary():
    """Loads the stored hourly values for today."""
    json_file = get_daily_json_filename()
    if os.path.exists(json_file):
        try:
            with open(json_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"ASP": {}, "CPU": {}}

def save_hourly_summary(data):
    """Saves the hourly values to a JSON file."""
    json_file = get_daily_json_filename()
    with open(json_file, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

def update_hourly_snapshot(cycle_rows):
    """Updates the hourly table data with the latest sample for the current hour."""
    if not cycle_rows:
        return

    now = datetime.now()
    hour_label = now.strftime("%I%p").lstrip("0")
    
    summary_data = load_hourly_summary()

    for row in cycle_rows:
        _, lpar_name, _, cpu, asp, _, _ = row
        
        if lpar_name not in summary_data["ASP"]:
            summary_data["ASP"][lpar_name] = {}
        if lpar_name not in summary_data["CPU"]:
            summary_data["CPU"][lpar_name] = {}

        summary_data["ASP"][lpar_name][hour_label] = asp
        summary_data["CPU"][lpar_name][hour_label] = cpu

    save_hourly_summary(summary_data)

def is_host_reachable(ip, port=23, timeout=2):
    """Verifies socket connectivity before attempting query to prevent stale reads on VPN drops."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except Exception:
        return False

def sanitize_cycle_rows(cycle_rows):
    """
    Enforces clean resets per LPAR row. If a host cannot be reached via socket/VPN,
    it forces CONN ERR / Offline status to eliminate stale data caching.
    """
    sanitized = []
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    for row in cycle_rows:
        r_ts = row[0] if len(row) > 0 else timestamp
        r_name = row[1] if len(row) > 1 else "UNKNOWN"
        r_ip = row[2] if len(row) > 2 else "0.0.0.0"
        r_cpu = row[3] if len(row) > 3 else "CONN ERR"
        r_asp = row[4] if len(row) > 4 else "CONN ERR"
        r_status = row[5] if len(row) > 5 else "Offline"
        r_svcs = row[6] if len(row) > 6 else "TEL, TELS, SMB, MAP, HTTP, NAV, SMTP, SSH, NETM, JOBM"

        reachable = is_host_reachable(r_ip)
        
        if not reachable or "CONN ERR" in str(r_cpu) or "CONN ERR" in str(r_asp):
            r_cpu = "CONN ERR"
            r_asp = "CONN ERR"
            r_status = "Offline"
            r_svcs = "TEL, TELS, SMB, MAP, HTTP, NAV, SMTP, SSH, NETM, JOBM"

        sanitized.append([r_ts, r_name, r_ip, r_cpu, r_asp, r_status, r_svcs])

    return sanitized

def generate_table_html(title, metric_key, summary_data):
    """Renders HTML for ASP or CPU hourly matrix tables with Copy actions."""
    all_lpars = sorted(list(summary_data.get(metric_key, {}).keys()))
    
    html = [f"<h3>{title}</h3>"]
    html.append('<table class="summary-table">')
    html.append('<thead><tr><th>LPAR</th>')
    
    for h in HOURS:
        html.append(f'<th>{h}</th>')
    html.append('<th>Action</th></tr></thead><tbody>')

    for lpar in all_lpars:
        row_data = summary_data[metric_key].get(lpar, {})
        copy_text = f"{lpar}\t" + "\t".join([str(row_data.get(h, "N/A%")) for h in HOURS])
        
        html.append(f'<tr><td><b>{lpar}</b></td>')
        for h in HOURS:
            val = row_data.get(h, "N/A%")
            html.append(f'<td>{val}</td>')
            
        html.append(f'''<td>
            <button class="btn-copy" onclick="copyRow('{copy_text}')">Copy</button>
        </td></tr>''')

    html.append('</tbody></table><br>')
    return "\n".join(html)

def render_full_html_log():
    """Creates or updates the daily HTML file base layout while preserving existing log stream rows."""
    daily_filename = get_daily_filename()
    summary_data = load_hourly_summary()

    existing_rows_html = ""
    if os.path.exists(daily_filename):
        with open(daily_filename, "r", encoding="utf-8") as f:
            content = f.read()
            if '<tbody id="log-body">' in content and "</tbody>" in content:
                start_idx = content.find('<tbody id="log-body">') + len('<tbody id="log-body">')
                end_idx = content.rfind('</tbody>')
                if start_idx < end_idx:
                    existing_rows_html = content[start_idx:end_idx]

    asp_table_html = generate_table_html("ASP Usage", "ASP", summary_data)
    cpu_table_html = generate_table_html("CPU Usage", "CPU", summary_data)

    html_content = f"""<!DOCTYPE html>
<html>
<head>
    <title>IBM i LPAR Metrics Log - {datetime.now().strftime('%Y-%m-%d')}</title>
    <!-- SheetJS CDN for direct HTML table to Excel (.xlsx) conversion -->
    <script src="https://cdn.jsdelivr.net/npm/xlsx@0.18.5/dist/xlsx.full.min.js"></script>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #121212; color: #E0E0E0; margin: 20px; }}
        .header-bar {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 15px; }}
        h2, h3 {{ color: #ffffff; margin-bottom: 5px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 5px; background-color: #1A1D21; }}
        th {{ background-color: #2A2D32; color: #CCCCCC; text-align: center; padding: 6px; font-size: 12px; border: 1px solid #333; }}
        td {{ padding: 6px; font-size: 12px; border: 1px solid #333; text-align: center; }}
        
        .summary-table td {{ background-color: #15181C; font-family: monospace; }}
        .btn-copy {{ background-color: #2B2D30; color: #FFF; border: 1px solid #555; padding: 2px 8px; border-radius: 4px; cursor: pointer; }}
        .btn-copy:hover {{ background-color: #3A3D40; }}
        
        .btn-excel {{ background-color: #2563EB; color: #FFF; border: none; padding: 8px 16px; font-weight: bold; font-size: 13px; border-radius: 6px; cursor: pointer; transition: background 0.2s; }}
        .btn-excel:hover {{ background-color: #1D4ED8; }}

        tr.batch-date-header td {{
            background-color: #23272E !important;
            color: #61AFEF;
            font-weight: bold;
            text-align: left;
            padding: 8px 12px;
            font-size: 13px;
            letter-spacing: 0.5px;
            border-top: 2px solid #3E4451;
            border-bottom: 1px solid #3E4451;
        }}

        tr.batch-spacer td {{
            height: 25px;
            background-color: transparent !important;
            border: none !important;
        }}

        .status-normal {{ background-color: #1E5631; color: white; padding: 2px 6px; border-radius: 4px; font-weight: bold; }}
        .status-critical {{ background-color: #D32F2F; color: white; padding: 2px 6px; border-radius: 4px; font-weight: bold; }}
        .status-warning {{ background-color: #B8860B; color: white; padding: 2px 6px; border-radius: 4px; font-weight: bold; }}
        .status-autherr {{ background-color: #D32F2F; color: white; padding: 2px 6px; border-radius: 4px; font-weight: bold; }}
        .status-eod {{ background-color: #6B21A8; color: white; padding: 3px 8px; border-radius: 4px; font-weight: bold; }}
        .status-offline {{ background-color: #5A1A1A; color: white; padding: 2px 6px; border-radius: 4px; font-weight: bold; }}
        
        .val-badge {{ background-color: #1E293B; color: #60A5FA; padding: 2px 6px; border-radius: 4px; font-weight: bold; }}
        .err-badge {{ background-color: #1E293B; color: #60A5FA; padding: 2px 6px; border-radius: 4px; font-weight: bold; }}
        .down-badge {{ background-color: #1E293B; color: #60A5FA; padding: 2px 6px; border-radius: 4px; font-weight: bold; }}
    </style>
    <script>
        function copyRow(text) {{
            navigator.clipboard.writeText(text).then(() => {{
                alert("Copied to clipboard: " + text);
            }});
        }}

        function exportToExcel() {{
            let wb = XLSX.utils.book_new();
            let tables = document.querySelectorAll("table");
            
            tables.forEach((table, idx) => {{
                let ws = XLSX.utils.table_to_sheet(table);
                
                // Auto-fit column widths to prevent '########' date errors in Excel
                let colWidths = [];
                let rows = table.rows;
                for (let r = 0; r < rows.length; r++) {{
                    let cells = rows[r].cells;
                    for (let c = 0; c < cells.length; c++) {{
                        let textLength = cells[c].innerText.length;
                        colWidths[c] = Math.max(colWidths[c] || 10, textLength + 3);
                    }}
                }}
                ws['!cols'] = colWidths.map(w => ({{ wch: w }}));

                let sheetNames = ["ASP_Usage_Hourly", "CPU_Usage_Hourly", "Realtime_Stream_Log"];
                let sheetName = sheetNames[idx] || "Sheet_" + (idx + 1);
                XLSX.utils.book_append_sheet(wb, ws, sheetName);
            }});

            let dateStr = new Date().toISOString().slice(0, 10);
            XLSX.writeFile(wb, "IBM_i_LPAR_Metrics_" + dateStr + ".xlsx");
        }}
    </script>
</head>
<body>
    <div class="header-bar">
        <h2>IBM i LPAR Daily Summary ({datetime.now().strftime('%Y-%m-%d')})</h2>
        <button class="btn-excel" onclick="exportToExcel()">📊 Save Log as Excel (.xlsx)</button>
    </div>
    
    {asp_table_html}
    {cpu_table_html}

    <hr style="border: 0; border-top: 1px solid #444; margin: 25px 0;">
    <h2>Real-time Refresh Log Stream</h2>
    <table>
        <thead>
            <tr>
                <th>Timestamp</th>
                <th>LPAR Name</th>
                <th>IP Address</th>
                <th>CPU Usage</th>
                <th>ASP Usage</th>
                <th>Status</th>
                <th>Services Down</th>
            </tr>
        </thead>
        <tbody id="log-body">
{existing_rows_html}
        </tbody>
    </table>
</body>
</html>
"""
    with open(daily_filename, "w", encoding="utf-8") as f:
        f.write(html_content)

def init_html_log():
    """Compatibility function called by app_gui.py during startup."""
    render_full_html_log()

def append_cycle_to_html(cycle_rows):
    """Appends current refresh batch with date header and spacing to the HTML file."""
    daily_filename = get_daily_filename()

    if not os.path.exists(daily_filename):
        render_full_html_log()

    badge_map = {
        "Normal": "status-normal",
        "Critical": "status-critical",
        "Warning": "status-warning",
        "AUTH ERR": "status-autherr",
        "EOD": "status-eod",
        "Offline": "status-offline",
    }

    current_time_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    new_rows_html = []
    new_rows_html.append('<tr class="batch-spacer"><td colspan="7"></td></tr>')
    new_rows_html.append(f'<tr class="batch-date-header"><td colspan="7">LOG BATCH &mdash; {current_time_str}</td></tr>')

    for row in cycle_rows:
        timestamp, name, ip, cpu, asp, status, svcs_down = row
        st_class = badge_map.get(status, "status-offline")
        
        cpu_cls = "val-badge" if "ERR" not in str(cpu) else "err-badge"
        asp_cls = "val-badge" if "ERR" not in str(asp) else "err-badge"
        svc_cls = "val-badge" if svcs_down == "None" else "down-badge"

        new_rows_html.append(f"""
            <tr>
                <td><span class="val-badge">{timestamp}</span></td>
                <td><span class="val-badge">{name}</span></td>
                <td><span class="val-badge">{ip}</span></td>
                <td><span class="{cpu_cls}">{cpu}</span></td>
                <td><span class="{asp_cls}">{asp}</span></td>
                <td><span class="{st_class}">{status}</span></td>
                <td><span class="{svc_cls}">{svcs_down}</span></td>
            </tr>""")

    formatted_rows = "\n".join(new_rows_html)

    with open(daily_filename, "r", encoding="utf-8") as f:
        full_html = f.read()

    target_tag = "</tbody>\n    </table>"
    if target_tag in full_html:
        updated_html = full_html.replace(target_tag, f"{formatted_rows}\n        </tbody>\n    </table>")
    else:
        target_tag = "</tbody>\n</table>"
        updated_html = full_html.replace(target_tag, f"{formatted_rows}\n</tbody>\n</table>")
        
    with open(daily_filename, "w", encoding="utf-8") as f:
        f.write(updated_html)

def log_cycle_batch_html(cycle_rows):
    """Primary entry point called by app_gui.py on every refresh cycle."""
    if not cycle_rows:
        return

    clean_cycle_rows = sanitize_cycle_rows(cycle_rows)

    daily_filename = get_daily_filename()

    if not os.path.exists(daily_filename):
        render_full_html_log()

    update_hourly_snapshot(clean_cycle_rows)
    render_full_html_log()
    append_cycle_to_html(clean_cycle_rows)

def close_html_log():
    """Cleanup handler when the application closes."""
    pass