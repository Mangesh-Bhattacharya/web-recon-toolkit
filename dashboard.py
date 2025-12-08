#!/usr/bin/env python3
"""
Web Recon & Reporting Toolkit - Streamlit Dashboard
Interactive web interface for security scanning and reporting
"""

import streamlit as st
import pandas as pd
import json
import os
import subprocess
import threading
from datetime import datetime
from pathlib import Path
import plotly.express as px
import plotly.graph_objects as go
from recon_toolkit import ReconToolkit

# Page configuration
st.set_page_config(
    page_title="Web Recon Toolkit",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .main-header {
        font-size: 2.5rem;
        font-weight: bold;
        color: #1f77b4;
        text-align: center;
        padding: 1rem 0;
    }
    .metric-card {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        padding: 1.5rem;
        border-radius: 10px;
        color: white;
        text-align: center;
    }
    .severity-critical {
        background-color: #dc3545;
        color: white;
        padding: 0.25rem 0.5rem;
        border-radius: 4px;
        font-weight: bold;
    }
    .severity-high {
        background-color: #fd7e14;
        color: white;
        padding: 0.25rem 0.5rem;
        border-radius: 4px;
        font-weight: bold;
    }
    .severity-medium {
        background-color: #ffc107;
        color: black;
        padding: 0.25rem 0.5rem;
        border-radius: 4px;
        font-weight: bold;
    }
    .severity-low {
        background-color: #28a745;
        color: white;
        padding: 0.25rem 0.5rem;
        border-radius: 4px;
        font-weight: bold;
    }
    .severity-info {
        background-color: #17a2b8;
        color: white;
        padding: 0.25rem 0.5rem;
        border-radius: 4px;
        font-weight: bold;
    }
    .stProgress > div > div > div > div {
        background-color: #667eea;
    }
</style>
""", unsafe_allow_html=True)

# Initialize session state
if 'scan_results' not in st.session_state:
    st.session_state.scan_results = None
if 'scan_running' not in st.session_state:
    st.session_state.scan_running = False
if 'scan_history' not in st.session_state:
    st.session_state.scan_history = []

def load_scan_history():
    """Load previous scan reports"""
    reports_dir = Path("reports")
    if not reports_dir.exists():
        return []
    
    history = []
    for json_file in reports_dir.glob("report_*.json"):
        try:
            with open(json_file, 'r') as f:
                data = json.load(f)
                history.append({
                    'file': json_file.name,
                    'target': data.get('target'),
                    'scan_time': data.get('scan_time'),
                    'findings_count': len(data.get('findings', []))
                })
        except:
            pass
    
    return sorted(history, key=lambda x: x['scan_time'], reverse=True)

def run_scan(target, ports, wordlist, templates, skip_nmap, skip_ffuf, skip_nuclei, http_only):
    """Run the reconnaissance scan"""
    st.session_state.scan_running = True
    
    try:
        toolkit = ReconToolkit(target, "reports")
        
        if http_only:
            toolkit.results['findings'].extend(toolkit.run_http_check())
        else:
            toolkit.results['findings'].extend(toolkit.run_http_check())
            
            if not skip_nmap:
                toolkit.results['findings'].extend(toolkit.run_nmap(ports))
            
            if not skip_ffuf and wordlist:
                toolkit.results['findings'].extend(toolkit.run_ffuf(wordlist))
            
            if not skip_nuclei:
                toolkit.results['findings'].extend(toolkit.run_nuclei(templates))
        
        toolkit.generate_reports()
        st.session_state.scan_results = toolkit.results
        
    except Exception as e:
        st.error(f"Scan failed: {str(e)}")
    finally:
        st.session_state.scan_running = False

def display_severity_badge(severity):
    """Display colored severity badge"""
    severity_class = f"severity-{severity.lower()}"
    return f'<span class="{severity_class}">{severity}</span>'

def create_severity_chart(findings):
    """Create severity distribution pie chart"""
    severity_counts = {}
    for finding in findings:
        severity = finding.get('severity', 'UNKNOWN')
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
    
    colors = {
        'CRITICAL': '#dc3545',
        'HIGH': '#fd7e14',
        'MEDIUM': '#ffc107',
        'LOW': '#28a745',
        'INFO': '#17a2b8',
        'UNKNOWN': '#6c757d'
    }
    
    fig = go.Figure(data=[go.Pie(
        labels=list(severity_counts.keys()),
        values=list(severity_counts.values()),
        marker=dict(colors=[colors.get(s, '#6c757d') for s in severity_counts.keys()]),
        hole=0.4
    )])
    
    fig.update_layout(
        title="Findings by Severity",
        showlegend=True,
        height=400
    )
    
    return fig

def create_tool_chart(findings):
    """Create tool distribution bar chart"""
    tool_counts = {}
    for finding in findings:
        tool = finding.get('tool', 'unknown')
        tool_counts[tool] = tool_counts.get(tool, 0) + 1
    
    fig = go.Figure(data=[go.Bar(
        x=list(tool_counts.keys()),
        y=list(tool_counts.values()),
        marker_color='#667eea'
    )])
    
    fig.update_layout(
        title="Findings by Tool",
        xaxis_title="Tool",
        yaxis_title="Count",
        height=400
    )
    
    return fig

def create_timeline_chart(findings):
    """Create findings timeline"""
    # Group by tool and severity
    data = []
    for finding in findings:
        data.append({
            'Tool': finding.get('tool', 'unknown'),
            'Severity': finding.get('severity', 'UNKNOWN'),
            'Type': finding.get('type', 'unknown')
        })
    
    df = pd.DataFrame(data)
    
    if not df.empty:
        severity_order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN']
        df['Severity'] = pd.Categorical(df['Severity'], categories=severity_order, ordered=True)
        
        fig = px.histogram(
            df, 
            x='Tool', 
            color='Severity',
            color_discrete_map={
                'CRITICAL': '#dc3545',
                'HIGH': '#fd7e14',
                'MEDIUM': '#ffc107',
                'LOW': '#28a745',
                'INFO': '#17a2b8',
                'UNKNOWN': '#6c757d'
            },
            title="Findings Distribution by Tool and Severity"
        )
        
        fig.update_layout(height=400)
        return fig
    
    return None

# Main Dashboard
st.markdown('<div class="main-header">🔍 Web Recon & Reporting Toolkit</div>', unsafe_allow_html=True)

# Sidebar - Scan Configuration
with st.sidebar:
    st.header("⚙️ Scan Configuration")
    
    target = st.text_input("🎯 Target", placeholder="example.com or 192.168.1.1")
    
    st.subheader("Scan Options")
    
    http_only = st.checkbox("HTTP Check Only", value=False)
    
    if not http_only:
        skip_nmap = st.checkbox("Skip Nmap", value=False)
        skip_ffuf = st.checkbox("Skip ffuf", value=False)
        skip_nuclei = st.checkbox("Skip Nuclei", value=False)
        
        st.subheader("Advanced Settings")
        
        if not skip_nmap:
            ports = st.text_input("Port Range", value="1-1000")
        else:
            ports = "1-1000"
        
        if not skip_ffuf:
            wordlist = st.text_input("Wordlist Path", placeholder="/path/to/wordlist.txt")
        else:
            wordlist = None
        
        if not skip_nuclei:
            templates = st.text_input("Nuclei Templates", placeholder="/path/to/templates (optional)")
        else:
            templates = None
    else:
        skip_nmap = True
        skip_ffuf = True
        skip_nuclei = True
        ports = "1-1000"
        wordlist = None
        templates = None
    
    st.divider()
    
    if st.button("🚀 Start Scan", type="primary", disabled=st.session_state.scan_running or not target):
        if target:
            with st.spinner("Scanning in progress..."):
                run_scan(target, ports, wordlist, templates, skip_nmap, skip_ffuf, skip_nuclei, http_only)
            st.success("Scan completed!")
            st.rerun()
    
    if st.session_state.scan_running:
        st.warning("⏳ Scan in progress...")
    
    st.divider()
    
    # Scan History
    st.subheader("📜 Scan History")
    history = load_scan_history()
    
    if history:
        selected_report = st.selectbox(
            "Load Previous Scan",
            options=[h['file'] for h in history],
            format_func=lambda x: f"{x.split('_')[1]} - {[h for h in history if h['file'] == x][0]['target']}"
        )
        
        if st.button("📂 Load Report"):
            try:
                with open(f"reports/{selected_report}", 'r') as f:
                    st.session_state.scan_results = json.load(f)
                st.success("Report loaded!")
                st.rerun()
            except Exception as e:
                st.error(f"Failed to load report: {str(e)}")
    else:
        st.info("No previous scans found")

# Main Content Area
if st.session_state.scan_results:
    results = st.session_state.scan_results
    findings = results.get('findings', [])
    
    # Header Metrics
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("🎯 Target", results.get('target', 'N/A'))
    
    with col2:
        st.metric("📊 Total Findings", len(findings))
    
    with col3:
        severity_counts = {}
        for f in findings:
            sev = f.get('severity', 'UNKNOWN')
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
        critical_high = severity_counts.get('CRITICAL', 0) + severity_counts.get('HIGH', 0)
        st.metric("⚠️ Critical/High", critical_high)
    
    with col4:
        scan_time = results.get('scan_time', 'N/A')
        if scan_time != 'N/A':
            scan_time = datetime.fromisoformat(scan_time).strftime("%Y-%m-%d %H:%M")
        st.metric("🕐 Scan Time", scan_time)
    
    st.divider()
    
    # Tabs for different views
    tab1, tab2, tab3, tab4 = st.tabs(["📊 Overview", "🔍 Findings", "📈 Analytics", "💾 Export"])
    
    with tab1:
        st.header("Scan Overview")
        
        if findings:
            col1, col2 = st.columns(2)
            
            with col1:
                st.plotly_chart(create_severity_chart(findings), use_container_width=True)
            
            with col2:
                st.plotly_chart(create_tool_chart(findings), use_container_width=True)
            
            # Timeline chart
            timeline = create_timeline_chart(findings)
            if timeline:
                st.plotly_chart(timeline, use_container_width=True)
            
            # Severity breakdown
            st.subheader("Severity Breakdown")
            severity_counts = {}
            for finding in findings:
                severity = finding.get('severity', 'UNKNOWN')
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
            
            cols = st.columns(len(severity_counts))
            for idx, (severity, count) in enumerate(sorted(severity_counts.items())):
                with cols[idx]:
                    st.markdown(f"""
                    <div style='text-align: center; padding: 1rem; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); border-radius: 10px; color: white;'>
                        <h3>{count}</h3>
                        <p>{severity}</p>
                    </div>
                    """, unsafe_allow_html=True)
        else:
            st.info("No findings to display")
    
    with tab2:
        st.header("Detailed Findings")
        
        if findings:
            # Filters
            col1, col2, col3 = st.columns(3)
            
            with col1:
                severity_filter = st.multiselect(
                    "Filter by Severity",
                    options=['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN'],
                    default=['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'UNKNOWN']
                )
            
            with col2:
                tool_filter = st.multiselect(
                    "Filter by Tool",
                    options=list(set([f.get('tool', 'unknown') for f in findings])),
                    default=list(set([f.get('tool', 'unknown') for f in findings]))
                )
            
            with col3:
                search_term = st.text_input("🔍 Search", placeholder="Search in findings...")
            
            # Filter findings
            filtered_findings = [
                f for f in findings
                if f.get('severity', 'UNKNOWN') in severity_filter
                and f.get('tool', 'unknown') in tool_filter
                and (not search_term or search_term.lower() in str(f).lower())
            ]
            
            st.info(f"Showing {len(filtered_findings)} of {len(findings)} findings")
            
            # Display findings
            for idx, finding in enumerate(filtered_findings):
                with st.expander(
                    f"{idx+1}. [{finding.get('severity', 'UNKNOWN')}] {finding.get('description', 'No description')[:100]}...",
                    expanded=False
                ):
                    col1, col2 = st.columns([1, 3])
                    
                    with col1:
                        st.markdown(f"**Severity:** {display_severity_badge(finding.get('severity', 'UNKNOWN'))}", unsafe_allow_html=True)
                        st.markdown(f"**Tool:** `{finding.get('tool', 'unknown')}`")
                        st.markdown(f"**Type:** `{finding.get('type', 'unknown')}`")
                    
                    with col2:
                        st.markdown(f"**Description:** {finding.get('description', 'No description')}")
                        
                        # Display additional fields
                        excluded_keys = ['tool', 'type', 'severity', 'description']
                        additional_data = {k: v for k, v in finding.items() if k not in excluded_keys}
                        
                        if additional_data:
                            st.json(additional_data)
        else:
            st.info("No findings to display")
    
    with tab3:
        st.header("Analytics & Statistics")
        
        if findings:
            # Create DataFrame
            df = pd.DataFrame(findings)
            
            col1, col2 = st.columns(2)
            
            with col1:
                st.subheader("Top Finding Types")
                type_counts = df['type'].value_counts().head(10)
                fig = px.bar(
                    x=type_counts.values,
                    y=type_counts.index,
                    orientation='h',
                    labels={'x': 'Count', 'y': 'Type'},
                    color=type_counts.values,
                    color_continuous_scale='Viridis'
                )
                fig.update_layout(showlegend=False, height=400)
                st.plotly_chart(fig, use_container_width=True)
            
            with col2:
                st.subheader("Severity Distribution")
                severity_counts = df['severity'].value_counts()
                fig = px.pie(
                    values=severity_counts.values,
                    names=severity_counts.index,
                    color=severity_counts.index,
                    color_discrete_map={
                        'CRITICAL': '#dc3545',
                        'HIGH': '#fd7e14',
                        'MEDIUM': '#ffc107',
                        'LOW': '#28a745',
                        'INFO': '#17a2b8',
                        'UNKNOWN': '#6c757d'
                    }
                )
                fig.update_layout(height=400)
                st.plotly_chart(fig, use_container_width=True)
            
            # Statistics table
            st.subheader("Summary Statistics")
            
            stats_data = {
                'Metric': ['Total Findings', 'Unique Tools', 'Unique Types', 'Critical Findings', 'High Findings', 'Medium Findings'],
                'Value': [
                    len(findings),
                    df['tool'].nunique(),
                    df['type'].nunique(),
                    len(df[df['severity'] == 'CRITICAL']),
                    len(df[df['severity'] == 'HIGH']),
                    len(df[df['severity'] == 'MEDIUM'])
                ]
            }
            
            st.dataframe(pd.DataFrame(stats_data), use_container_width=True, hide_index=True)
            
        else:
            st.info("No data available for analytics")
    
    with tab4:
        st.header("Export Reports")
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.subheader("📄 JSON Export")
            json_str = json.dumps(results, indent=2)
            st.download_button(
                label="Download JSON Report",
                data=json_str,
                file_name=f"recon_report_{results.get('target', 'unknown')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json"
            )
        
        with col2:
            st.subheader("📊 CSV Export")
            if findings:
                df = pd.DataFrame(findings)
                csv = df.to_csv(index=False)
                st.download_button(
                    label="Download CSV Report",
                    data=csv,
                    file_name=f"recon_report_{results.get('target', 'unknown')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                    mime="text/csv"
                )
        
        st.divider()
        
        # Preview data
        st.subheader("📋 Data Preview")
        if findings:
            df = pd.DataFrame(findings)
            st.dataframe(df, use_container_width=True)
        else:
            st.info("No data to preview")

else:
    # Welcome screen
    st.markdown("""
    ## 👋 Welcome to Web Recon Toolkit Dashboard
    
    This interactive dashboard provides a comprehensive interface for web reconnaissance and security scanning.
    
    ### 🚀 Getting Started
    
    1. **Configure your scan** in the sidebar
    2. **Enter a target** domain or IP address
    3. **Select scan options** (Nmap, ffuf, Nuclei, or HTTP-only)
    4. **Click "Start Scan"** to begin reconnaissance
    5. **View results** in interactive charts and tables
    
    ### 🛠️ Features
    
    - **Real-time scanning** with multiple security tools
    - **Interactive visualizations** of findings
    - **Severity-based filtering** and analysis
    - **Export capabilities** (JSON, CSV)
    - **Scan history** management
    
    ### 📊 Supported Tools
    
    - **Nmap**: Port scanning and service detection
    - **ffuf**: Web directory fuzzing
    - **Nuclei**: Vulnerability scanning
    - **HTTP Check**: Basic connectivity testing
    
    ### ⚠️ Important Notes
    
    - Only scan systems you own or have permission to test
    - Ensure required tools are installed (nmap, ffuf, nuclei)
    - Review findings carefully before taking action
    
    ---
    
    **Ready to start?** Configure your scan in the sidebar! 👈
    """)
    
    # Display example metrics
    col1, col2, col3 = st.columns(3)
    
    with col1:
        st.info("🎯 **Target Selection**\nEnter domain or IP")
    
    with col2:
        st.info("⚙️ **Configure Tools**\nSelect scan options")
    
    with col3:
        st.info("🚀 **Start Scanning**\nClick to begin")

# Footer
st.divider()
st.markdown("""
<div style='text-align: center; color: #666; padding: 1rem;'>
    <p>Web Recon & Reporting Toolkit v1.0 | Built with Streamlit | 
    <a href='https://github.com/Mangesh-Bhattacharya/web-recon-toolkit' target='_blank'>GitHub</a></p>
</div>
""", unsafe_allow_html=True)
