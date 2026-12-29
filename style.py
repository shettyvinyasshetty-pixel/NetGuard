"""Colours and charts for NetGuard. Works in light and dark themes."""
import altair as alt
import streamlit as st

COLORS = {"High": "#e5484d", "Medium": "#f5a524", "Low": "#30a46c"}

CSS = """
<style>
h1 {background: linear-gradient(90deg, #2563eb, #9333ea, #db2777);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;}
h2, h3 {border-left: 6px solid #7c3aed; padding-left: 12px !important;}
[data-testid="stSidebar"] {background-image: linear-gradient(180deg,
    rgba(37,99,235,.18), rgba(219,39,119,.12));}
[data-testid="stMetric"] {padding: 16px; border-radius: 14px;
    border: 1px solid rgba(124,58,237,.35); border-top: 5px solid #7c3aed;
    background: rgba(124,58,237,.08);}
.stButton button, .stDownloadButton button {border: 0; border-radius: 10px;
    color: white; background: linear-gradient(90deg, #2563eb, #9333ea);}
.stButton button:hover, .stDownloadButton button:hover {color: white; filter: brightness(1.15);}
.stButton button:disabled {opacity: .45;}
[data-testid="stExpander"] {border-radius: 12px; background: rgba(37,99,235,.06);}
</style>
"""


def apply():
    st.markdown(CSS, unsafe_allow_html=True)


def risk_chart(table):
    """Donut shows the share of each risk; bars show the ports behind it."""
    data = table["Risk"].value_counts().rename_axis("Risk").reset_index(name="Ports")
    data["Share"] = data["Ports"] / data["Ports"].sum()
    color = alt.Color("Risk:N", scale=alt.Scale(domain=list(COLORS), range=list(COLORS.values())))
    tips = ["Risk:N", "Ports:Q", alt.Tooltip("Share:Q", format=".0%")]

    donut = alt.Chart(data).mark_arc(innerRadius=70).encode(
        theta="Ports:Q", color=color, tooltip=tips
    ).properties(height=300, title="Share of open ports by risk")

    base = alt.Chart(data).encode(
        y=alt.Y("Risk:N", sort=list(COLORS), title="Risk level"),
        x=alt.X("Ports:Q", title="Number of open ports", axis=alt.Axis(tickMinStep=1)),
        tooltip=tips,
    )
    bars = base.mark_bar(cornerRadiusEnd=8).encode(color=color)
    labels = base.mark_text(align="left", dx=6, fontSize=15, color="gray").encode(text="Ports:Q")

    st.altair_chart((bars + labels).properties(height=300, title="Open ports per risk level"),
                    use_container_width=True)