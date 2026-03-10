import streamlit as st
import pandas as pd
import json
import os
import glob
from datetime import datetime
import plotly.express as px
import requests

st.set_page_config(page_title="Adaptive Honeypot Dashboard", layout="wide", initial_sidebar_state="expanded")

# Define log directories based on relative position to app.py
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SESSIONS_DIR = os.path.join(BASE_DIR, "logs", "sessions")
COMMANDS_DIR = os.path.join(BASE_DIR, "logs", "commands")
VULN_DIR = os.path.join(BASE_DIR, "logs", "vulnerabilities")
THREAT_INTEL_LOG = os.path.join(BASE_DIR, "logs", "threat_intel.json") # New: Threat Intel Log

# The original load_data function is no longer used as parse_loguru_json is more generic.
# Keeping it commented out or removing it based on the user's intent.
# Given the user's snippet for `load_data` was incomplete and `parse_loguru_json` is used,
# I will remove the old `load_data` function.

def parse_loguru_json(directory_or_file):
    """Parse loguru JSON lines from a directory or a single file."""
    records = []
    
    # Check if it's a directory or a single file
    if os.path.isdir(directory_or_file):
        files_to_process = glob.glob(f"{directory_or_file}/*.json")
    elif os.path.isfile(directory_or_file):
        files_to_process = [directory_or_file]
    else:
        return pd.DataFrame(records) # Path does not exist or is neither dir nor file

    for fpath in files_to_process:
        with open(fpath, 'r') as f:
            for line in f:
                try:
                    record = json.loads(line)
                    records.append(record)
                except json.JSONDecodeError:
                    # Handle cases where a line might not be valid JSON
                    pass
                except Exception:
                    # Catch other potential errors during line processing
                    pass
    return pd.DataFrame(records)

@st.cache_data(ttl=300)
def geolocate_ips(ips):
    """Fetch Lat/Long for a list of IPs using a free GeoIP service."""
    geo_data = []
    
    for ip in ips:
        if ip in ("127.0.0.1", "localhost", "0.0.0.0"):
            # Mock local testing IP as a random internet location
            geo_data.append({"ip": ip, "lat": 40.7128, "lon": -74.0060, "country": "Local Dev"})
            continue
            
        try:
            res = requests.get(f"http://ip-api.com/json/{ip}", timeout=2)
            if res.status_code == 200:
                data = res.json()
                if data.get("status") == "success":
                    geo_data.append({
                        "ip": ip,
                        "lat": data.get("lat"),
                        "lon": data.get("lon"),
                        "country": data.get("country", "Unknown")
                    })
        except Exception:
            pass
            
    return pd.DataFrame(geo_data)

def extract_extra(row):
    """Extracts the 'extra' dictionary from a loguru record and returns it as a Series."""
    try:
        return pd.Series(row.get('record', {}).get('extra', {}))
    except:
        return pd.Series({})

def main():
    st.title("🛡️ Adaptive Honeypot Analyst Dashboard")
    
    # Actually, we rely on the structured JSON logger. Let's write a generic log parser for Loguru output.
    # The current honeypot MVP logs to `logs/...` using JSON formatting.
    # Let's read `logs/sessions/sessions.json` directly.
    
    sessions_df = parse_loguru_json(SESSIONS_DIR)
    cmds_df = parse_loguru_json(COMMANDS_DIR)
    vuln_df = parse_loguru_json(VULN_DIR)
    threat_df = parse_loguru_json(THREAT_INTEL_LOG) # New: Load threat intel data
    
    if sessions_df.empty:
        st.warning("No session data found. Run attacks against the honeypot first.")
        return
        
    # Extract actual log data from loguru record
    # Structure: record["record"]["extra"] contains our structured fields
    # record["record"]["message"] contains the formatted message
    
    if not sessions_df.empty:
        extra_df = sessions_df.apply(extract_extra, axis=1)
        # Combine back
        sessions_df = pd.concat([sessions_df, extra_df], axis=1)
        # Parse timestamp
        sessions_df['ts_parsed'] = pd.to_datetime(sessions_df.apply(lambda r: r.get('record',{}).get('time',{}).get('repr', ''), axis=1))
        
        # Parse log message to infer action states
        sessions_df['message'] = sessions_df.apply(lambda r: r.get('record', {}).get('message', ''), axis=1)
        
        if 'action' not in sessions_df.columns:
            sessions_df['action'] = None
            
        sessions_df.loc[sessions_df['message'].str.contains('New session started', na=False), 'action'] = 'open'
        sessions_df.loc[sessions_df['message'].str.contains('Session closed', na=False), 'action'] = 'close'
        sessions_df.loc[sessions_df['message'].str.contains('Auth attempt', na=False), 'action'] = 'auth'

    # Layout
    col1, col2, col3, col4 = st.columns(4)
    # Total unique IPs
    unique_ips = sessions_df['source_ip'].nunique() if 'source_ip' in sessions_df.columns else 0
    # Total Sessions
    total_sessions = len(sessions_df[sessions_df['action'] == 'open']) if 'action' in sessions_df.columns else len(sessions_df)
    # Container Handoffs
    if 'action' in sessions_df.columns and 'interaction_level' in sessions_df.columns:
        handoffs = len(sessions_df[(sessions_df['action'] == 'close') & (sessions_df['interaction_level'] >= 3)])
    elif 'interaction_level' in sessions_df.columns:
        handoffs = len(sessions_df[sessions_df['interaction_level'] >= 3])
    else:
        handoffs = 0
    
    col1.metric("Unique Attacker IPs", unique_ips)
    col2.metric("Total Sessions", total_sessions)
    col3.metric("Container Handoffs (Lvl 3+)", handoffs)
    
    if 'action' in sessions_df.columns:
        active = total_sessions - len(sessions_df[sessions_df['action'] == 'close'])
    else:
        active = 0
    col4.metric("Active Sessions", active)

    st.markdown("---")
    
    # ----------------------------------------------------
    # Phase 5: Live Attacker GeoIP Map
    # ----------------------------------------------------
    st.subheader("Live Attacker Origins")
    
    if 'source_ip' in sessions_df.columns:
         unique_source_ips = sessions_df['source_ip'].unique()
         geo_df = geolocate_ips(unique_source_ips)
         if not geo_df.empty and 'lat' in geo_df.columns:
             # Plot map natively in Streamlit
             st.map(geo_df, zoom=1, use_container_width=True)
         else:
             st.info("No geolocatable IPs found yet.")
    else:
        st.info("No IP data available.")
        
    st.markdown("---")

    
    # Visualizations
    col_l, col_r = st.columns(2)
    
    with col_l:
        st.subheader("Attacks Over Time")
        if 'ts_parsed' in sessions_df.columns and 'service' in sessions_df.columns and 'action' in sessions_df.columns:
            open_sessions = sessions_df[sessions_df['action'] == 'open']
            if not open_sessions.empty:
                # Group by minute
                timeline = open_sessions.set_index('ts_parsed').groupby([pd.Grouper(freq="1Min"), 'service']).size().reset_index(name='count')
                fig = px.line(timeline, x="ts_parsed", y="count", color="service", title="Session Activity", labels={'ts_parsed':'Time', 'count':'New Sessions'})
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("Not enough data interval.")
        else:
            st.info("Waiting for session data to populate...")
                
    with col_r:
        st.subheader("Services Targeted")
        if 'service' in sessions_df.columns and 'action' in sessions_df.columns:
            service_counts = sessions_df[sessions_df['action'] == 'open']['service'].value_counts().reset_index()
            service_counts.columns = ['Service', 'Count']
            if not service_counts.empty:
                fig2 = px.pie(service_counts, values='Count', names='Service', hole=0.4)
                st.plotly_chart(fig2, use_container_width=True)
            else:
                st.info("No service interactions yet.")
        else:
            st.info("Waiting for service counts...")

    st.markdown("---")
    st.subheader("Recent Authentication Attempts")
    
    auth_events = sessions_df[sessions_df['action'] == 'auth'] if 'action' in sessions_df.columns else pd.DataFrame()
    if not auth_events.empty:
        requested_cols = ['ts_parsed', 'source_ip', 'service', 'username', 'password', 'success']
        valid_cols = [c for c in requested_cols if c in auth_events.columns]
        if valid_cols:
            display_auth = auth_events[valid_cols].sort_values(by="ts_parsed", ascending=False).head(15)
            st.dataframe(display_auth, use_container_width=True)
        else:
            st.info("No authentication fields found yet.")

    st.markdown("---")
    st.subheader("Command Analytics & Container Activity")
    if not cmds_df.empty:
        cmds_extra = cmds_df.apply(extract_extra, axis=1)
        cmds_df = pd.concat([cmds_df, cmds_extra], axis=1)
        if 'command' in cmds_df.columns:
            top_cmds = cmds_df['command'].value_counts().head(10).reset_index()
            top_cmds.columns = ['Command', 'Frequency']
            fig_cmds = px.bar(top_cmds, x='Command', y='Frequency', title="Top 10 Shell Commands")
            st.plotly_chart(fig_cmds, use_container_width=True)
        
        st.dataframe(cmds_df[['session_id', 'command']].tail(15), use_container_width=True)
        
        st.markdown("---")
        st.subheader("SSH Session Playback (High-Interaction)")
        
        # Filter sessions that have commands
        if 'session_id' in cmds_df.columns:
            active_ssh_sessions = cmds_df['session_id'].unique()
            if len(active_ssh_sessions) > 0:
                selected_session = st.selectbox("Select an SSH Session to replay:", active_ssh_sessions)
                
                # Filter commands for this session
                session_cmds = cmds_df[cmds_df['session_id'] == selected_session].sort_index()
                
                st.write(f"**Replaying {len(session_cmds)} commands for {selected_session}**")
                
                # Display chronologically like a terminal
                terminal_output = ""
                for idx, row in session_cmds.iterrows():
                    cmd = row.get('command', '')
                    terminal_output += f"root@sandbox:~# {cmd}\n"
                
                st.code(terminal_output, language="bash")
            else:
                st.info("No interactive SSH sessions recorded yet.")
                
        st.markdown("---")
        
        # ----------------------------------------------------
        # Phase 5: Malware Analysis (VirusTotal Integrations)
        # ----------------------------------------------------
        st.subheader("Malware Analysis & Threat Intelligence")
        
        # We parse the single log file using the generic Loguru parser
        threat_df = parse_loguru_json(THREAT_INTEL_LOG)
        
        if not threat_df.empty:
            threat_extra = threat_df.apply(extract_extra, axis=1)
            threat_df = pd.concat([threat_df, threat_extra], axis=1)
            
            # Keep only the relevant display columns
            display_cols = []
            for col in ['ts_parsed', 'session_id', 'file_hash', 'vt_threat_label', 'vt_malicious_count']:
                if col in threat_df.columns:
                    display_cols.append(col)
                    
            if display_cols:
                st.dataframe(threat_df[display_cols].sort_values(by="ts_parsed", ascending=False), use_container_width=True)
            else:
                st.info("Threat intelligence parsing error.")
        else:
            st.info("No malware samples have been captured and analyzed yet.")

if __name__ == "__main__":
    main()
