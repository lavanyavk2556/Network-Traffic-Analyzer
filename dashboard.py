
import streamlit as st
import pandas as pd
import plotly.express as px
import subprocess
import sys
import os
# Page configuration
st.set_page_config(
    page_title="Network Traffic Analyzer",
    page_icon="🌐",
    layout="wide"
)

# Custom CSS
st.markdown("""
<style>

.stApp {
    background-color: #0e1117;
    color: white;
}

h1 {
    color: #00d4ff;
    font-weight: bold;
}

h2, h3 {
    color: #e6edf3;
}

[data-testid="stMetric"] {
    background-color: #1c2533;
    padding: 20px;
    border-radius: 12px;
    border: 1px solid #26384d;
}

[data-testid="stMetricValue"] {
    color: #00d4ff;
    font-weight: bold;
}

[data-testid="stMetricLabel"] {
    color: #c9d1d9;
}

.stSidebar {
    background-color: #151c28;
}

.stButton > button {
    background-color: #0077b6;
    color: white;
    border-radius: 8px;
    border: none;
}

.stButton > button:hover {
    background-color: #00a8e8;
    color: white;
}

</style>
""", unsafe_allow_html=True)
# Dashboard title
st.title("🌐 Network Traffic Analyzer")

st.markdown("### PCAP-Based Network Monitoring & Traffic Analysis")
st.caption("Analyze network packets, monitor protocols, inspect ports and identify unusual traffic.")
st.divider()

# Sidebar
st.sidebar.title("Navigation")
page = st.sidebar.radio(
    "Select Section",
    [
        "Overview",
        "Protocol Analysis",
        "IP Analysis",
        "Port Analysis",
        "Unusual Traffic"
    ]
)

st.sidebar.divider()
st.sidebar.info("Network Traffic Analyzer | Python Project")
# PCAPNG File Upload
st.sidebar.divider()
st.sidebar.subheader("Upload Network Capture")

uploaded_file = st.sidebar.file_uploader(
    "Choose a PCAPNG file",
    type=["pcapng"]
)

if uploaded_file is not None:

    if st.sidebar.button("Analyze Uploaded File"):

        project_dir = os.path.dirname(os.path.abspath(__file__))

        uploaded_path = os.path.join(
            project_dir,
            "uploaded_capture.pcapng"
        )

        with open(uploaded_path, "wb") as file:
            file.write(uploaded_file.getbuffer())

        with st.spinner("Analyzing network traffic..."):

            result = subprocess.run(
                [
                    sys.executable,
                    os.path.join(project_dir, "main.py"),
                    uploaded_path
                ],
                cwd=project_dir,
                capture_output=True,
                text=True
            )

        if "Analysis Completed Successfully!" in result.stdout:

            st.success("Uploaded PCAPNG file analyzed successfully!")

            with st.expander("View Analysis Output"):
                st.text(result.stdout)

        else:

            st.error("Analysis failed. Please check the error.")

            with st.expander("View Error Details"):
                st.text(result.stdout)
                st.text(result.stderr)
# Overview page
if page == "Overview":

    st.subheader("Network Overview")

    # Read updated protocol data
    df = pd.read_csv("output/protocol_analysis.csv")

    # Calculate packet counts
    total_packets = int(df["Packet Count"].sum())

    tcp_packets = int(
        df.loc[df["Protocol"] == "TCP", "Packet Count"].sum()
    )

    udp_packets = int(
        df.loc[df["Protocol"] == "UDP", "Packet Count"].sum()
    )

    # Read updated alert data
    alert_df = pd.read_csv("output/unusual_traffic.csv")

    total_alerts = len(alert_df)

    # Display metrics
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Total Packets", f"{total_packets:,}")

    with col2:
        st.metric("TCP Packets", f"{tcp_packets:,}")

    with col3:
        st.metric("UDP Packets", f"{udp_packets:,}")

    with col4:
        st.metric("Unusual Alerts", total_alerts)

    st.divider()

    st.success("Network analysis data loaded successfully!")
    st.divider()

    st.success("Dashboard layout loaded successfully!")

elif page == "Protocol Analysis":

    st.subheader("Protocol Analysis")

    # Read actual CSV data
    df = pd.read_csv("output/protocol_analysis.csv")

    # Display total packets
    total = df["Packet Count"].sum()

    st.metric("Total Packets Analyzed", f"{total:,}")

    # Create two columns
    col1, col2 = st.columns(2)

    with col1:
        st.markdown("### Protocol Distribution")
        fig = px.pie(
            df,
            names="Protocol",
            values="Packet Count",
            hole=0.4,
            title="Network Protocol Distribution"
        )

        fig.update_layout(
            template="plotly_dark",
            paper_bgcolor="#0e1117",
            plot_bgcolor="#0e1117",
            font_color="white"
        )

        st.plotly_chart(fig, use_container_width=True)
        fig2 = px.bar(
            df,
            x="Protocol",
            y="Packet Count",
            color="Protocol",
            title="Protocol Packet Comparison"
        )

        fig2.update_layout(
            template="plotly_dark",
            paper_bgcolor="#0e1117",
            plot_bgcolor="#0e1117",
            font_color="white"
        )

        st.plotly_chart(fig2, use_container_width=True)
    # Display data table
    st.markdown("### Protocol Details")

    st.dataframe(df, use_container_width=True)


elif page == "IP Analysis":

    st.subheader("Source IP Analysis")

    # Read source IP data
    ip_df = pd.read_csv("output/source_ip_analysis.csv")

    # Calculate total packets represented
    total_ip_packets = ip_df["Packet Count"].sum()

    st.metric(
        "Packets Represented in IP Report",
        f"{total_ip_packets:,}"
    )

    # Top 5 source IP addresses
    st.markdown("### Top 5 Source IP Addresses")

    top_ips = ip_df.head(5)
    fig = px.bar(
        top_ips,
        x="Packet Count",
        y="Source IP",
        orientation="h",
        color="Packet Count",
        color_continuous_scale="teal",
        title="Top 5 Source IP Traffic"
    )

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#0e1117",
        plot_bgcolor="#1c2533",
        font_color="white",
        title_font_size=20,
        xaxis_title="Number of Packets",
        yaxis_title="Source IP Address",
        yaxis={"categoryorder": "total ascending"},
        margin=dict(l=20, r=20, t=60, b=30)
    )

    st.plotly_chart(fig, use_container_width=True)

    # Complete source IP table
    st.markdown("### Source IP Details")

    st.dataframe(
        ip_df,
        use_container_width=True
    )


elif page == "Port Analysis":

    st.subheader("Network Port Analysis")

    # Read port analysis CSV
    port_df = pd.read_csv("output/port_analysis.csv")

    # Find total occurrences
    total_occurrences = port_df["Occurrences"].sum()

    # Find most frequently observed port
    top_port = port_df.iloc[0]

    col1, col2 = st.columns(2)

    with col1:
        st.metric(
            "Total Port Occurrences",
            f"{total_occurrences:,}"
        )

    with col2:
        st.metric(
            "Most Observed Port",
            int(top_port["Port"]),
            f'{int(top_port["Occurrences"])} occurrences'
        )

    st.divider()

    # Top 10 ports
    st.markdown("### Top 10 Network Ports")

    top_ports = port_df.head(10)

    fig = px.bar(
        top_ports,
        x="Occurrences",
        y="Port",
        orientation="h",
        color="Occurrences",
        color_continuous_scale="teal",
        title="Top 10 Frequently Used Network Ports"
    )

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="#0e1117",
        plot_bgcolor="#1c2533",
        font_color="white",
        title_font_size=20,
        xaxis_title="Number of Occurrences",
        yaxis_title="Port Number",
        yaxis={
            "categoryorder": "total ascending",
            "type": "category"
        },
        margin=dict(l=20, r=20, t=60, b=30)
    )

    st.plotly_chart(fig, use_container_width=True)
    # Complete port details
    st.markdown("### Port Details")

    st.dataframe(
        port_df,
        use_container_width=True
    )

elif page == "Unusual Traffic":

    st.subheader("Unusual Traffic Detection")

    # Read unusual traffic CSV
    alert_df = pd.read_csv("output/unusual_traffic.csv")

    # Display alert count
    total_alerts = len(alert_df)

    st.metric("Total Alerts Detected", total_alerts)

    st.divider()

    if total_alerts > 0:

        st.warning("Unusual network traffic indicators detected!")

        st.markdown("### Detected Alerts")

        for index, alert in alert_df.iterrows():

            st.error(
                f"Source IP: {alert['Source IP']}\n\n"
                f"Alert Type: {alert['Alert Type']}\n\n"
                f"Details: {alert['Details']}"
            )

        st.markdown("### Alert Details")

        st.dataframe(
            alert_df,
            use_container_width=True
        )

    else:

        st.success("No unusual traffic indicators found.")
