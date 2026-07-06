import os
import streamlit as st
import pandas as pd
import time

st.set_page_config(page_title="Threat Detection Visualization", layout="wide")
st.title("Threat Detection — Log Visualization")

import os
import io
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.io as pio
import csv
from pandas.errors import ParserError

st.set_page_config(page_title="Threat Detection Visualization", layout="wide")


DATA_PATH = os.path.join("Project_Files", "weblog.csv")
LIVE_REFRESH_SECONDS = 2


@st.cache_data
def load_data(path):
    # Use the tolerant reader so malformed rows don't break the app
    return _safe_read_csv(path)


def read_data_nocache(path):
    """Read CSV without using Streamlit cache (used for live polling)."""
    return _safe_read_csv(path)


def _safe_read_csv(path):
    """Try pandas read_csv, but fall back to a tolerant parser for malformed lines."""
    if not os.path.exists(path):
        return None
    try:
        return pd.read_csv(path)
    except ParserError:
        # Fallback: parse manually with csv.reader and reconstruct rows
        rows = []
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            reader = csv.reader(f)
            for row in reader:
                if not row:
                    continue
                # If row has exactly 4 fields, take them as-is
                if len(row) == 4:
                    rows.append(row)
                elif len(row) > 4:
                    # Heuristic: first field = IP, last = status, middle joined as Time and URL
                    ip = row[0]
                    status = row[-1]
                    middle = row[1:-1]
                    # If middle contains a timestamp-like token (contains '/'), take first as Time
                    time_field = middle[0] if middle else ''
                    url_field = ','.join(middle[1:]) if len(middle) > 1 else (middle[0] if middle else '')
                    rows.append([ip, time_field, url_field, status])
                else:
                    # Not enough fields; skip
                    continue
        if not rows:
            return None
        df = pd.DataFrame(rows, columns=["IP", "Time", "URL", "Staus"])
        return df
    except Exception:
        try:
            return pd.read_csv(path, engine="python")
        except Exception:
            return None


def normalize_data(df):
    renamed = df.copy()
    # case-insensitive column lookup
    col_map = {c.lower(): c for c in renamed.columns}

    # parse timestamp from `Time`-like column
    if "time" in col_map and "timestamp" not in renamed.columns:
        raw = renamed[col_map["time"]].astype(str).str.strip()
        # remove surrounding brackets if present, and any trailing/leading garbage
        raw = raw.str.replace(r'^\[+', '', regex=True).str.replace(r'\]+$', '', regex=True)

        # Try to extract a common Apache-style timestamp (e.g. 15/May/2026:11:04:32)
        import re
        def extract_ts(s):
            if not isinstance(s, str):
                return None
            m = re.search(r"\d{1,2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}", s)
            if m:
                return m.group(0)
            # fallback: look for ISO-like timestamp
            m2 = re.search(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", s)
            if m2:
                return m2.group(0)
            # otherwise return the original trimmed string
            return s

        extracted = raw.apply(extract_ts)

        # Try parsing with known Apache format first, then fall back to generic parsing
        ts = pd.to_datetime(extracted, format="%d/%b/%Y:%H:%M:%S", errors="coerce")
        if ts.isna().all():
            ts = pd.to_datetime(extracted, infer_datetime_format=True, errors="coerce")

        renamed["timestamp"] = ts

    # extract method and endpoint from URL-like column
    if "url" in col_map and "url" not in renamed.columns:
        renamed["url"] = renamed[col_map["url"]].astype(str)
        parts = renamed["url"].str.split(n=2, expand=True)
        renamed["method"] = parts[0]
        renamed["endpoint"] = parts[1]

    # fix status column (typo `Staus`)
    if "staus" in col_map and "status_code" not in renamed.columns and "status" not in renamed.columns:
        renamed["status_code"] = pd.to_numeric(renamed[col_map["staus"]], errors="coerce")
    elif "status" in col_map and "status_code" not in renamed.columns:
        renamed["status_code"] = pd.to_numeric(renamed[col_map["status"]], errors="coerce")

    # IP
    if "ip" in col_map and "ip" not in renamed.columns:
        renamed["ip"] = renamed[col_map["ip"]]

    return renamed


def safe_preview(df):
    # Convert to string to avoid pyarrow type conversion issues during render
    return df.astype("string")


def load_live_snapshot(path=None, source_df=None, max_rows=250):
    live_df = source_df.copy() if source_df is not None else load_data(path)
    if live_df is None:
        return None

    live_df = normalize_data(live_df)
    return live_df.tail(max_rows)


def render_live_summary(df_live, full_df=None):
    st.header("Live Log Monitor")
    st.caption("Polling the latest rows from the log source while live mode is enabled.")

    # prefer totals from full_df when available (shows whole-file counts)
    total_rows = len(full_df) if (full_df is not None) else len(df_live)
    unique_ips = full_df["ip"].nunique() if (full_df is not None and "ip" in full_df.columns) else (df_live["ip"].nunique() if "ip" in df_live.columns else 0)
    unique_endpoints = full_df["endpoint"].nunique() if (full_df is not None and "endpoint" in full_df.columns) else (df_live["endpoint"].nunique() if "endpoint" in df_live.columns else 0)

    col1, col2, col3 = st.columns(3)
    col1.metric("Rows seen", total_rows)
    col2.metric("Unique IPs", unique_ips)
    col3.metric("Unique endpoints", unique_endpoints)

    recent_cols = [c for c in ["timestamp", "ip", "method", "endpoint", "status_code"] if c in df_live.columns]
    if recent_cols:
        st.dataframe(safe_preview(df_live[recent_cols].tail(25)), use_container_width=True)

    if "status_code" in df_live.columns:
        status_counts = df_live["status_code"].value_counts().rename_axis("status_code").reset_index(name="count")
        st.bar_chart(status_counts.set_index("status_code"))

    if "endpoint" in df_live.columns:
        top_endpoints = df_live["endpoint"].value_counts().head(10).rename_axis("endpoint").reset_index(name="count")
        st.dataframe(top_endpoints, use_container_width=True)


st.sidebar.header("Data")
uploaded = st.sidebar.file_uploader("Upload CSV to override (optional)", type=["csv"])

if uploaded is not None:
    try:
        df = pd.read_csv(uploaded)
        st.sidebar.success("Uploaded file loaded")
    except Exception:
        df = pd.read_csv(uploaded, engine="python")
        st.sidebar.success("Uploaded file loaded (fallback parser)")
else:
    # Use cached loader by default; if live monitoring is on we must bypass cache
    if st.session_state.get("live_monitoring", False):
        df = read_data_nocache(DATA_PATH)
    else:
        df = load_data(DATA_PATH)

if "live_monitoring" not in st.session_state:
    st.session_state.live_monitoring = False

st.sidebar.header("Live Mode")
if not st.session_state.live_monitoring:
    if st.sidebar.button("Start Live Logs"):
        st.session_state.live_monitoring = True
        st.rerun()
else:
    if st.sidebar.button("Stop Live Logs"):
        st.session_state.live_monitoring = False
        st.rerun()


if df is not None:
    df = normalize_data(df)
    source_label = "Uploaded CSV" if uploaded is not None else DATA_PATH

if df is None:
    st.error(f"No data found at {DATA_PATH}. Put your CSV there or upload one.")
    st.markdown("\nPlace the CSV exported from your pipeline at `Project_Files/weblog.csv` and reload.")
else:
    st.caption(f"Data source: {source_label}")

    if st.session_state.live_monitoring:
        # Read the full latest file contents (for totals) and a tail snapshot for details
        if uploaded is not None:
            full_df = df
            live_df = load_live_snapshot(None, source_df=df)
        else:
            full_df = read_data_nocache(DATA_PATH)
            live_df = load_live_snapshot(DATA_PATH)

        if live_df is None and full_df is None:
            st.warning("Live mode is on, but the log source is not available yet.")
        else:
            render_live_summary(live_df if live_df is not None else (full_df if full_df is not None else pd.DataFrame()), full_df)
            st.info(f"Refreshing every {LIVE_REFRESH_SECONDS} seconds. Use Stop Live Logs to pause.")
            time.sleep(LIVE_REFRESH_SECONDS)
            st.rerun()

    st.header("Data Preview")
    st.dataframe(safe_preview(df.head(100)), use_container_width=True)

    with st.expander("Dataset summary"):
        st.write(df.describe(include="all"))

    # Interactive filters
    st.sidebar.header("Filters")
    df_filter = df.copy()

    if "timestamp" in df_filter.columns:
        min_ts = pd.to_datetime(df_filter["timestamp"]).min()
        max_ts = pd.to_datetime(df_filter["timestamp"]).max()
        if pd.notna(min_ts) and pd.notna(max_ts):
            date_range = st.sidebar.date_input("Time range", [min_ts.date(), max_ts.date()])
            if len(date_range) == 2:
                start_dt = pd.to_datetime(str(date_range[0]))
                end_dt = pd.to_datetime(str(date_range[1])) + pd.Timedelta(days=1)
                df_filter = df_filter[pd.to_datetime(df_filter["timestamp"]).between(start_dt, end_dt)]

    if "status_code" in df_filter.columns:
        statuses = sorted(df_filter["status_code"].dropna().unique().astype(int).tolist())
        chosen_status = st.sidebar.multiselect("Status codes", statuses, default=statuses)
        if chosen_status:
            df_filter = df_filter[df_filter["status_code"].isin(chosen_status)]

    if "ip" in df_filter.columns:
        ips = df_filter["ip"].dropna().unique().tolist()
        chosen_ip = st.sidebar.selectbox("IP filter", options=["All"] + ips)
        if chosen_ip != "All":
            df_filter = df_filter[df_filter["ip"] == chosen_ip]

    url_query = st.sidebar.text_input("URL contains")
    if url_query:
        if "endpoint" in df_filter.columns:
            df_filter = df_filter[df_filter["endpoint"].str.contains(url_query, na=False)]
        elif "url" in df_filter.columns:
            df_filter = df_filter[df_filter["url"].str.contains(url_query, na=False)]

    # Requests Over Time visualization removed per user request.

    st.header("Status Code Distribution")
    if "status_code" in df_filter.columns:
        scounts = df_filter["status_code"].value_counts().rename_axis("status_code").reset_index(name="count")
        fig_status = px.bar(scounts, x="status_code", y="count", title="Status code distribution")
        st.plotly_chart(fig_status, use_container_width=True)
    else:
        st.warning("No `status` column available in dataset.")

    st.header("Top Requested Endpoints")
    if "endpoint" in df_filter.columns:
        top = df_filter["endpoint"].value_counts().head(20).rename_axis("endpoint").reset_index(name="count")
        fig_top = px.bar(top, x="endpoint", y="count", title="Top endpoints")
        st.plotly_chart(fig_top, use_container_width=True)
        st.table(top)
    elif "url" in df_filter.columns:
        top = df_filter["url"].value_counts().head(20)
        st.table(top)
    else:
        st.warning("No `url` column available in dataset.")

    st.header("Quick Filters & Export")
    cols = df_filter.columns.tolist()
    chosen = st.multiselect("Columns to show", cols, default=cols[:6])
    st.dataframe(safe_preview(df_filter[chosen].head(200)), use_container_width=True)

    # CSV export of filtered data
    csv_bytes = df_filter.to_csv(index=False).encode("utf-8")
    st.download_button("Download filtered CSV", data=csv_bytes, file_name="filtered_weblog.csv", mime="text/csv")

    # Export current time chart as PNG if available
    try:
        img_bytes = pio.to_image(fig_time, format="png")
        st.download_button("Download time chart (PNG)", data=img_bytes, file_name="requests_per_hour.png", mime="image/png")
    except Exception:
        pass
