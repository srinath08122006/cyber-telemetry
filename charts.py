import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import json

# Global chart style theme
CYBER_BG = "rgba(18, 30, 49, 0.8)"  # Dark navy blue translucent
CYBER_GRID = "#253b5a"
TEXT_COLOR = "#00d2ff"  # Cyan

def draw_risk_gauge(score: float, level: str):
    """Draw a modern cyberpunk-themed risk gauge meter."""
    # Define color based on risk level
    color = "#00e676"  # Green
    if level == "CRITICAL":
        color = "#ff1744"  # Red
    elif level == "HIGH":
        color = "#ff9100"  # Orange
    elif level == "MEDIUM":
        color = "#ffea00"  # Yellow

    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        title={'text': "SYSTEM RISK INDEX", 'font': {'color': TEXT_COLOR, 'size': 16, 'family': 'Courier New'}},
        domain={'x': [0, 1], 'y': [0, 1]},
        number={'font': {'color': '#ffffff', 'size': 50, 'family': 'Impact'}, 'suffix': "%"},
        gauge={
            'axis': {'range': [0, 100], 'tickwidth': 1, 'tickcolor': TEXT_COLOR},
            'bar': {'color': color, 'thickness': 0.3},
            'bgcolor': "rgba(30, 50, 80, 0.3)",
            'borderwidth': 2,
            'bordercolor': CYBER_GRID,
            'steps': [
                {'range': [0, 30], 'color': 'rgba(0, 230, 118, 0.15)'},
                {'range': [30, 50], 'color': 'rgba(255, 234, 0, 0.15)'},
                {'range': [50, 75], 'color': 'rgba(255, 145, 0, 0.15)'},
                {'range': [75, 100], 'color': 'rgba(255, 23, 68, 0.15)'}
            ],
            'threshold': {
                'line': {'color': "#ffffff", 'width': 3},
                'thickness': 0.8,
                'value': score
            }
        }
    ))

    fig.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font={'color': "#ffffff"},
        height=280,
        margin=dict(l=20, r=20, t=40, b=20)
    )
    return fig

def draw_app_risk_bar(apps: list):
    """Draw a bar chart ranking high-risk applications."""
    if not apps:
        return None

    # Filter apps with risk_score > 0 and sort
    df_apps = pd.DataFrame([
        {"App": app.app_name or app.package_name, "Risk Score": app.risk_score, "Level": app.risk_level}
        for app in apps
    ])
    df_apps = df_apps[df_apps["Risk Score"] >= 3.0].sort_values(by="Risk Score", ascending=True)

    if df_apps.empty:
        return None

    colors = {
        "LOW": "#00e676",
        "MEDIUM": "#ffea00",
        "HIGH": "#ff9100",
        "CRITICAL": "#ff1744"
    }
    
    fig = px.bar(
        df_apps,
        x="Risk Score",
        y="App",
        color="Level",
        color_discrete_map=colors,
        orientation='h',
        title="Flagged App Threat Rankings",
        template="plotly_dark"
    )

    fig.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font={'color': '#ffffff', 'family': 'Arial'},
        xaxis=dict(range=[0, 10], gridcolor=CYBER_GRID, linecolor=CYBER_GRID),
        yaxis=dict(gridcolor=CYBER_GRID, linecolor=CYBER_GRID),
        margin=dict(l=10, r=10, t=40, b=10),
        height=250
    )
    return fig

def draw_permission_distribution(apps: list):
    """Draw pie chart of permissions requested by flagged apps."""
    perm_counts = {}
    for app in apps:
        if app.risk_score < 3.0:
            continue
        perms = [p.strip() for p in (app.permissions or "").split(",") if p.strip()]
        for p in perms:
            short_p = p.split(".")[-1]
            perm_counts[short_p] = perm_counts.get(short_p, 0) + 1

    if not perm_counts:
        return None

    df_perms = pd.DataFrame(list(perm_counts.items()), columns=["Permission", "Count"]).sort_values(by="Count", ascending=False).head(8)

    fig = px.pie(
        df_perms,
        values="Count",
        names="Permission",
        title="High-Risk Sensor Access Breakdown",
        color_discrete_sequence=px.colors.sequential.Cyan_r,
        hole=0.4
    )

    fig.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font={'color': '#ffffff'},
        margin=dict(l=10, r=10, t=40, b=10),
        height=250
    )
    return fig

def draw_drift_timeline(scan_history: list):
    """Draw time-series trend line for device vulnerability score over time."""
    if not scan_history or len(scan_history) < 2:
        return None

    df_history = pd.DataFrame([
        {"Date": scan.timestamp, "Vulnerability %": scan.risk_score}
        for scan in sorted(scan_history, key=lambda x: x.timestamp)
    ])

    fig = go.Figure()
    
    # Line
    fig.add_trace(go.Scatter(
        x=df_history["Date"],
        y=df_history["Vulnerability %"],
        mode='lines+markers',
        name='Risk Level',
        line=dict(color=TEXT_COLOR, width=3),
        marker=dict(size=8, color="#ff1744", symbol="diamond"),
        fill='tozeroy',
        fillcolor='rgba(0, 210, 255, 0.1)'
    ))

    fig.update_layout(
        title="Device Security Profile Drift over Time",
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font={'color': '#ffffff'},
        xaxis=dict(gridcolor=CYBER_GRID, showgrid=True, title="Scan History Date"),
        yaxis=dict(range=[0, 105], gridcolor=CYBER_GRID, showgrid=True, title="Vulnerability Score (%)"),
        margin=dict(l=10, r=10, t=40, b=10),
        height=250
    )
    return fig

def draw_shap_contributions(shap_values_json: str):
    """Draw horizontal bar chart displaying SHAP contributions for anomaly score."""
    if not shap_values_json:
        return None
        
    try:
        contributions = json.loads(shap_values_json)
    except Exception:
        return None

    if not contributions:
        return None

    # Format dataframe
    df_shap = pd.DataFrame(list(contributions.items()), columns=["Permission", "Impact %"]).sort_values(by="Impact %", ascending=True)

    fig = px.bar(
        df_shap,
        x="Impact %",
        y="Permission",
        orientation='h',
        color="Impact %",
        color_continuous_scale="Reds",
        title="AI Anomaly Indicators (SHAP Risk Driver Contribution)",
        labels={"Permission": "Requested Sensor", "Impact %": "Anomaly Driver Weight (%)"},
        template="plotly_dark"
    )

    fig.update_layout(
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        font={'color': '#ffffff'},
        xaxis=dict(range=[0, 105], gridcolor=CYBER_GRID),
        yaxis=dict(gridcolor=CYBER_GRID),
        coloraxis_showscale=False,
        margin=dict(l=10, r=10, t=45, b=10),
        height=200
    )
    return fig
