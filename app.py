
import os
import joblib
import numpy as np
import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go

# =========================================================
# 1. APPLICATION CONFIGURATION
# =========================================================

st.set_page_config(
    page_title="Security Log & Threat Intelligence Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

from pathlib import Path
BASE = str(Path(__file__).resolve().parent)

EVENTS_PATH = f"{BASE}/data/security_events_deployment.csv"
FEATURES_PATH = f"{BASE}/data/user_behavior_features.csv"
HYBRID_PATH = f"{BASE}/results/hybrid_detection_results.csv"
EVALUATION_PATH = f"{BASE}/results/evaluation_summary.csv"
MODEL_PATH = f"{BASE}/models/isolation_forest_pipeline.pkl"
MODEL_FEATURES_PATH = f"{BASE}/models/model_features.pkl"

NAVY = "#14283F"
TEAL = "#477D83"
SLATE = "#52677D"
LIGHT = "#E9EFF3"

# =========================================================
# 2. PROFESSIONAL INTERFACE STYLING
# =========================================================

st.markdown("""
<style>
    .stApp {
        background-color: #F4F6F8;
    }

    [data-testid="stSidebar"] {
        background-color: #14283F;
    }

    [data-testid="stSidebar"] * {
        color: #F1F5F8;
    }

    [data-testid="stSidebar"] [data-testid="stRadio"] label {
        padding: 7px 5px;
    }

    .block-container {
        padding-top: 1.2rem;
        padding-bottom: 1rem;
        max-width: 1600px;
    }

    [data-testid="stMetric"] {
        background: #FFFFFF;
        border: 1px solid #DCE4EA;
        border-radius: 9px;
        padding: 12px;
    }

    div[data-testid="stDataFrame"] {
        border: 1px solid #DCE4EA;
        border-radius: 8px;
    }

    h1, h2, h3 {
        color: #14283F;
    }

    .subtitle {
        color: #64748B;
        font-size: 14px;
        margin-top: -10px;
    }

    .section-note {
        color: #52677D;
        font-size: 13px;
    }
</style>
""", unsafe_allow_html=True)


# =========================================================
# 3. LOAD PROJECT DATA
# =========================================================

@st.cache_data
def load_data():
    events = pd.read_csv(EVENTS_PATH)
    features = pd.read_csv(FEATURES_PATH)
    hybrid = pd.read_csv(HYBRID_PATH)

    evaluation = (
        pd.read_csv(EVALUATION_PATH)
        if os.path.exists(EVALUATION_PATH)
        else pd.DataFrame()
    )

    if "timestamp" in events.columns:
        events["timestamp"] = pd.to_datetime(
            events["timestamp"], errors="coerce"
        )

    # Keep one copy of the profile features.
    detection_columns = [
        "user_id",
        "rule_alert",
        "ml_anomaly",
        "anomaly_score",
        "hybrid_status",
        "investigation_priority",
        "rules_triggered"
    ]

    available = [
        c for c in detection_columns if c in hybrid.columns
    ]

    profiles = features.merge(
        hybrid[available],
        on="user_id",
        how="left",
        validate="one_to_one"
    )

    return events, features, hybrid, profiles, evaluation


required_files = [
    EVENTS_PATH,
    FEATURES_PATH,
    HYBRID_PATH,
    MODEL_PATH,
    MODEL_FEATURES_PATH
]

missing_files = [p for p in required_files if not os.path.exists(p)]

if missing_files:
    st.error("Some required project files are missing.")
    for file in missing_files:
        st.write(f"- {file}")
    st.stop()

try:
    events, features, hybrid, profiles, evaluation = load_data()
except Exception as error:
    st.error(f"Unable to load project data: {error}")
    st.stop()


# =========================================================
# 4. DATA PREPARATION
# =========================================================

def as_bool(series):
    return (
        series.fillna(False)
        .astype(str)
        .str.lower()
        .isin(["true", "1", "yes"])
    )


if "rule_alert" in profiles:
    profiles["rule_alert"] = as_bool(profiles["rule_alert"])

if "ml_anomaly" in profiles:
    profiles["ml_anomaly"] = as_bool(profiles["ml_anomaly"])

if "timestamp" in events:
    events["timestamp"] = pd.to_datetime(
        events["timestamp"], errors="coerce"
    )

if "action" in events:
    events["action"] = events["action"].fillna("Unknown").astype(str)

if "is_login_action" not in events.columns:
    events["is_login_action"] = (
        events["action"].str.contains(
            r"login|log_in|logon|auth",
            case=False,
            na=False
        )
    )

if "is_password_action" not in events.columns:
    events["is_password_action"] = (
        events["action"].str.contains(
            r"password|reset",
            case=False,
            na=False
        )
    )

if "is_admin_action" not in events.columns:
    events["is_admin_action"] = (
        events["action"].str.contains(
            r"admin|assign_role|permission|role",
            case=False,
            na=False
        )
    )

# =========================================================
# 5. REUSABLE HELPERS
# =========================================================

def metric(label, value, help_text=None):
    st.metric(label, value, help=help_text)


def chart_style(fig, height=320):
    fig.update_layout(
        height=height,
        margin=dict(l=15, r=15, t=35, b=15),
        paper_bgcolor="white",
        plot_bgcolor="white",
        font=dict(color=NAVY),
        legend_title_text=""
    )
    return fig


def download_csv(data, filename, label="Download CSV"):
    content = data.to_csv(index=False).encode("utf-8")
    st.download_button(
        label=label,
        data=content,
        file_name=filename,
        mime="text/csv",
        use_container_width=True
    )


def safe_count(series):
    return int(series.sum()) if series is not None else 0


def profile_filter(data, priority, detection):
    result = data.copy()

    if priority != "All" and "investigation_priority" in result:
        result = result[
            result["investigation_priority"].astype(str) == priority
        ]

    if detection != "All" and "hybrid_status" in result:
        if detection == "Rule-Based":
            result = result[result["rule_alert"] == True]
        elif detection == "Isolation Forest":
            result = result[result["ml_anomaly"] == True]
        elif detection == "Hybrid":
            result = result[
                result["hybrid_status"].astype(str) == "Both Methods"
            ]

    return result


# =========================================================
# 6. SIDEBAR NAVIGATION AND GLOBAL FILTERS
# =========================================================

st.sidebar.markdown("## 🛡️ SECURITY ANALYTICS")
st.sidebar.caption("Research & Investigation Platform")
st.sidebar.divider()

pages = [
    "Executive Overview",
    "Authentication Analytics",
    "User Behaviour Intelligence",
    "ML Anomaly Analytics",
    "Model Comparison",
    "Threat Investigation",
    "Research & Reports"
]

page = st.sidebar.radio(
    "WORKSPACE NAVIGATION",
    pages,
    index=0,
    label_visibility="visible"
)

st.sidebar.divider()
st.sidebar.markdown("### ANALYSIS FILTERS")

priority_options = ["All", "High", "Review", "Low"]

selected_priority = st.sidebar.selectbox(
    "Investigation priority",
    priority_options,
    key="priority_filter"
)

detection_options = [
    "All",
    "Rule-Based",
    "Isolation Forest",
    "Hybrid"
]

selected_detection = st.sidebar.selectbox(
    "Detection method",
    detection_options,
    key="detection_filter"
)

if st.sidebar.button("Reset all filters", use_container_width=True):
    st.session_state["priority_filter"] = "All"
    st.session_state["detection_filter"] = "All"
    st.rerun()

filtered_profiles = profile_filter(
    profiles,
    selected_priority,
    selected_detection
)

st.sidebar.divider()
st.sidebar.caption("Dataset: IAM-UEBA")
st.sidebar.caption("Detection: Rules + Isolation Forest")
st.sidebar.caption("Research prototype | Version 1.0")


# =========================================================
# 7. PAGE HEADER
# =========================================================

st.title("Security Log & Threat Intelligence Analyzer")

st.markdown(
    '<p class="subtitle">Hybrid behavioural analytics for '
    'authentication security monitoring and investigation.</p>',
    unsafe_allow_html=True
)

st.divider()


# =========================================================
# PAGE 1 — EXECUTIVE OVERVIEW
# =========================================================

if page == "Executive Overview":

    st.header("Executive Overview")
    st.caption(
        "A consolidated view of security events, behavioural indicators "
        "and investigation priorities."
    )

    total_events = len(events)
    total_users = profiles["user_id"].nunique()

    rule_count = safe_count(
        filtered_profiles["rule_alert"]
        if "rule_alert" in filtered_profiles else None
    )

    ml_count = safe_count(
        filtered_profiles["ml_anomaly"]
        if "ml_anomaly" in filtered_profiles else None
    )

    flagged = (
        filtered_profiles["hybrid_status"].astype(str)
        != "No Indicator"
    ).sum() if "hybrid_status" in filtered_profiles else 0

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Security Events", f"{total_events:,}")
    c2.metric("User Profiles", f"{total_users:,}")
    c3.metric("Rule Indicators", f"{rule_count:,}")
    c4.metric("ML Anomalies", f"{ml_count:,}")

    st.caption(
        f"Current investigation filter: {len(filtered_profiles):,} profiles | "
        f"{flagged:,} profiles with at least one indicator."
    )

    left, right = st.columns(2)

    with left:
        st.subheader("Security Event Activity")

        if "timestamp" in events and events["timestamp"].notna().any():
            daily = (
                events.dropna(subset=["timestamp"])
                .set_index("timestamp")
                .resample("D")
                .size()
                .reset_index(name="Event Count")
            )

            fig = px.line(
                daily,
                x="timestamp",
                y="Event Count",
                title="Daily event volume"
            )
            st.plotly_chart(
                chart_style(fig),
                use_container_width=True
            )
        else:
            st.info("No usable timestamp data is available.")

    with right:
        st.subheader("Hybrid Detection Categories")

        if "hybrid_status" in filtered_profiles:
            categories = (
                filtered_profiles["hybrid_status"]
                .fillna("Unclassified")
                .value_counts()
                .rename_axis("Category")
                .reset_index(name="Profiles")
            )

            fig = px.pie(
                categories,
                names="Category",
                values="Profiles",
                hole=0.55,
                title="Detection indicator distribution"
            )

            st.plotly_chart(
                chart_style(fig),
                use_container_width=True
            )
        else:
            st.info("Hybrid detection categories are unavailable.")

    st.subheader("Investigation Priority")

    if "investigation_priority" in filtered_profiles:
        priority_data = (
            filtered_profiles["investigation_priority"]
            .value_counts()
            .reindex(["High", "Review", "Low"], fill_value=0)
            .rename_axis("Priority")
            .reset_index(name="Profiles")
        )

        fig = px.bar(
            priority_data,
            x="Priority",
            y="Profiles",
            text="Profiles",
            title="Profiles by investigation priority"
        )

        st.plotly_chart(
            chart_style(fig, 260),
            use_container_width=True
        )

    st.info(
        "Interpretation: these are behavioural indicators for further "
        "investigation. They are not confirmed cyberattacks."
    )


# =========================================================
# PAGE 2 — AUTHENTICATION ANALYTICS
# =========================================================

elif page == "Authentication Analytics":

    st.header("Authentication & Security Event Analytics")

    st.caption(
        "Exploration of login-related, password-related and "
        "administrative event activity."
    )

    action_options = ["All actions"] + sorted(
        events["action"].dropna().astype(str).unique().tolist()
    )

    selected_action = st.selectbox(
        "Filter by event action",
        action_options
    )

    event_view = events.copy()

    if selected_action != "All actions":
        event_view = event_view[
            event_view["action"].astype(str) == selected_action
        ]

    login_count = safe_count(event_view["is_login_action"])
    password_count = safe_count(event_view["is_password_action"])
    admin_count = safe_count(event_view["is_admin_action"])

    a, b, c = st.columns(3)

    a.metric("Login-related events", f"{login_count:,}")
    b.metric("Password-related events", f"{password_count:,}")
    c.metric("Administrative events", f"{admin_count:,}")

    left, right = st.columns(2)

    with left:
        st.subheader("Event Action Distribution")

        action_data = (
            event_view["action"]
            .value_counts()
            .head(12)
            .rename_axis("Action")
            .reset_index(name="Events")
        )

        fig = px.bar(
            action_data,
            x="Events",
            y="Action",
            orientation="h",
            title="Most frequent event actions"
        )

        st.plotly_chart(
            chart_style(fig, 360),
            use_container_width=True
        )

    with right:
        st.subheader("Event Source Distribution")

        if "event_source" in event_view:
            source_data = (
                event_view["event_source"]
                .fillna("Unknown")
                .value_counts()
                .head(10)
                .rename_axis("Source")
                .reset_index(name="Events")
            )

            fig = px.bar(
                source_data,
                x="Source",
                y="Events",
                title="Events by source"
            )

            st.plotly_chart(
                chart_style(fig, 360),
                use_container_width=True
            )

    st.subheader("Filtered Security Events")

    display_columns = [
        c for c in [
            "timestamp", "event_source", "actor", "action",
            "geo_country", "geo_city", "os_family", "browser_family"
        ]
        if c in event_view.columns
    ]

    st.dataframe(
        event_view[display_columns].head(1000),
        use_container_width=True,
        height=300
    )

    download_csv(
        event_view[display_columns],
        "filtered_security_events.csv",
        "Export filtered events"
    )

    st.warning(
        "Login-related actions are identified from event action names. "
        "The dataset does not establish successful or failed authentication "
        "outcomes."
    )


# =========================================================
# PAGE 3 — USER BEHAVIOUR INTELLIGENCE
# =========================================================

elif page == "User Behaviour Intelligence":

    st.header("User Behaviour Intelligence")

    st.caption(
        "User-level profiling through activity volume, session diversity, "
        "source diversity and administrative behaviour."
    )

    feature_options = [
        "actor_event_count",
        "actor_unique_sessions",
        "actor_unique_sources",
        "actor_unique_ips",
        "actor_unique_actions",
        "login_action_count",
        "password_action_count",
        "admin_action_count",
        "activity_duration_hours",
        "events_per_hour"
    ]

    available_features = [
        f for f in feature_options if f in filtered_profiles.columns
    ]

    if not available_features:
        st.warning("No expected behavioural features were found.")
    else:
        selected_feature = st.selectbox(
            "Select behavioural feature",
            available_features
        )

        left, right = st.columns(2)

        with left:
            st.subheader("Feature Distribution")

            fig = px.histogram(
                filtered_profiles,
                x=selected_feature,
                nbins=35,
                title=f"Distribution of {selected_feature}"
            )

            st.plotly_chart(
                chart_style(fig),
                use_container_width=True
            )

        with right:
            st.subheader("Behavioural Profile Comparison")

            if "investigation_priority" in filtered_profiles:
                fig = px.box(
                    filtered_profiles,
                    x="investigation_priority",
                    y=selected_feature,
                    category_orders={
                        "investigation_priority": ["High", "Review", "Low"]
                    },
                    title=f"{selected_feature} by priority"
                )

                st.plotly_chart(
                    chart_style(fig),
                    use_container_width=True
                )
            else:
                st.info("Priority information is unavailable.")

    st.subheader("Top User Activity Profiles")

    if "actor_event_count" in filtered_profiles:
        top_users = filtered_profiles.nlargest(
            20, "actor_event_count"
        )

        columns = [
            c for c in [
                "user_id",
                "actor_event_count",
                "actor_unique_sessions",
                "actor_unique_sources",
                "actor_unique_ips",
                "admin_action_count",
                "investigation_priority",
                "hybrid_status"
            ]
            if c in top_users.columns
        ]

        st.dataframe(
            top_users[columns],
            use_container_width=True,
            height=300
        )

        download_csv(
            top_users[columns],
            "top_user_behaviour_profiles.csv",
            "Export user profiles"
        )


# =========================================================
# PAGE 4 — MACHINE LEARNING ANALYTICS
# =========================================================

elif page == "ML Anomaly Analytics":

    st.header("Isolation Forest Anomaly Analytics")

    st.caption(
        "Unsupervised machine learning for identifying unusual "
        "user-level behavioural profiles."
    )

    if "ml_anomaly" in filtered_profiles:
        ml_count = safe_count(filtered_profiles["ml_anomaly"])
        normal_count = len(filtered_profiles) - ml_count

        a, b, c = st.columns(3)

        a.metric("ML Anomalies", f"{ml_count:,}")
        b.metric("Other Profiles", f"{normal_count:,}")
        c.metric("Profiles Analysed", f"{len(filtered_profiles):,}")

    left, right = st.columns(2)

    with left:
        st.subheader("Anomaly Score Distribution")

        if "anomaly_score" in filtered_profiles:
            fig = px.histogram(
                filtered_profiles,
                x="anomaly_score",
                color="ml_anomaly",
                nbins=35,
                title="Isolation Forest decision scores"
            )

            st.plotly_chart(
                chart_style(fig),
                use_container_width=True
            )
        else:
            st.info("Anomaly score column is unavailable.")

    with right:
        st.subheader("Most Unusual Profiles")

        if "anomaly_score" in filtered_profiles:
            unusual = filtered_profiles.nsmallest(
                15, "anomaly_score"
            )

            columns = [
                c for c in [
                    "user_id",
                    "anomaly_score",
                    "ml_anomaly",
                    "investigation_priority"
                ]
                if c in unusual.columns
            ]

            st.dataframe(
                unusual[columns],
                use_container_width=True,
                height=300
            )

    st.divider()
    st.subheader("Run Saved Machine Learning Model")

    st.write(
        "This action loads the saved Isolation Forest pipeline and "
        "applies it to the prepared user-level feature profiles."
    )

    if st.button(
        "Run Isolation Forest",
        type="primary",
        use_container_width=False
    ):

        try:
            model = joblib.load(MODEL_PATH)
            model_features = joblib.load(MODEL_FEATURES_PATH)

            missing = [
                f for f in model_features
                if f not in profiles.columns
            ]

            if missing:
                st.error(f"Required model features missing: {missing}")
            else:
                X = (
                    profiles[model_features]
                    .replace([np.inf, -np.inf], np.nan)
                    .fillna(0)
                )

                predictions = model.predict(X)
                scores = model.decision_function(X)

                result = profiles[["user_id"]].copy()
                result["model_prediction"] = predictions
                result["model_anomaly_score"] = scores
                result["model_anomaly"] = predictions == -1

                st.success("Saved model executed successfully.")

                m1, m2 = st.columns(2)
                m1.metric(
                    "Recomputed anomalies",
                    f"{int((predictions == -1).sum()):,}"
                )
                m2.metric(
                    "Model input profiles",
                    f"{len(result):,}"
                )

                if "ml_anomaly" in profiles:
                    saved_predictions = profiles["ml_anomaly"].to_numpy()
                    agreement = np.mean(
                        saved_predictions == (predictions == -1)
                    )
                    st.metric(
                        "Agreement with saved predictions",
                        f"{agreement:.2%}"
                    )

                st.dataframe(
                    result.head(100),
                    use_container_width=True,
                    height=260
                )

                download_csv(
                    result,
                    "recomputed_isolation_forest_results.csv",
                    "Download model results"
                )

        except Exception as error:
            st.error(f"Model execution failed: {error}")

    st.info(
        "Isolation Forest identifies statistical anomalies, not verified "
        "attacks. The model uses the saved feature configuration and "
        "previously trained pipeline."
    )


# =========================================================
# PAGE 5 — MODEL COMPARISON
# =========================================================

elif page == "Model Comparison":

    st.header("Detection Method Comparison")

    st.caption(
        "Comparison of rule-based indicators, unsupervised ML anomalies "
        "and hybrid detection agreement."
    )

    if all(c in profiles.columns for c in ["rule_alert", "ml_anomaly"]):

        rule_mask = profiles["rule_alert"]
        ml_mask = profiles["ml_anomaly"]

        rule_count = int(rule_mask.sum())
        ml_count = int(ml_mask.sum())
        both_count = int((rule_mask & ml_mask).sum())
        either_count = int((rule_mask | ml_mask).sum())

        comparison = pd.DataFrame({
            "Method": [
                "Rule-Based",
                "Isolation Forest",
                "Both Methods",
                "Either Method"
            ],
            "Profiles": [
                rule_count,
                ml_count,
                both_count,
                either_count
            ]
        })

        comparison["Percentage of profiles"] = (
            comparison["Profiles"] / max(len(profiles), 1) * 100
        ).round(2)

        a, b, c, d = st.columns(4)
        a.metric("Rule Indicators", f"{rule_count:,}")
        b.metric("ML Anomalies", f"{ml_count:,}")
        c.metric("Detection Overlap", f"{both_count:,}")
        d.metric("Combined Coverage", f"{either_count:,}")

        left, right = st.columns(2)

        with left:
            fig = px.bar(
                comparison,
                x="Method",
                y="Profiles",
                text="Profiles",
                title="Detection coverage comparison"
            )

            st.plotly_chart(
                chart_style(fig),
                use_container_width=True
            )

        with right:
            jaccard = both_count / either_count if either_count else 0

            fig = go.Figure(go.Indicator(
                mode="gauge+number",
                value=jaccard * 100,
                title={"text": "Jaccard detection agreement"},
                number={"suffix": "%"},
                gauge={"axis": {"range": [0, 100]}}
            ))

            st.plotly_chart(
                chart_style(fig),
                use_container_width=True
            )

        st.subheader("Methodology Comparison")

        st.dataframe(
            comparison,
            use_container_width=True,
            hide_index=True
        )

        st.markdown("""
        **Rule-Based Detection:** Uses predefined behavioural thresholds
        to identify unusual activity patterns.

        **Isolation Forest:** Uses unsupervised learning to identify
        statistically unusual user profiles.

        **Hybrid Detection:** Combines the indicators from both methods
        to support investigation prioritisation.
        """)

        download_csv(
            comparison,
            "detection_method_comparison.csv"
        )

    else:
        st.error("Required detection result columns are unavailable.")

    st.warning(
        "These figures describe detection coverage and agreement. "
        "They are not accuracy, precision, recall or F1-score."
    )


# =========================================================
# PAGE 6 — THREAT INVESTIGATION
# =========================================================

elif page == "Threat Investigation":

    st.header("Threat Investigation Workspace")

    st.caption(
        "Search, filter and examine user-level behavioural indicators."
    )

    search_value = st.text_input(
        "Search anonymised user ID",
        placeholder="Enter a user ID"
    )

    investigation = filtered_profiles.copy()

    if search_value.strip():
        investigation = investigation[
            investigation["user_id"]
            .astype(str)
            .str.contains(search_value.strip(), case=False, na=False)
        ]

    if "investigation_priority" in investigation:
        investigation = investigation.sort_values(
            by="investigation_priority",
            key=lambda x: x.map({
                "High": 0,
                "Review": 1,
                "Low": 2
            }).fillna(3)
        )

    st.metric(
        "Matching user profiles",
        f"{len(investigation):,}"
    )

    display_columns = [
        c for c in [
            "user_id",
            "investigation_priority",
            "hybrid_status",
            "rule_alert",
            "ml_anomaly",
            "anomaly_score",
            "rules_triggered",
            "actor_event_count",
            "actor_unique_sessions",
            "actor_unique_ips",
            "admin_action_count"
        ]
        if c in investigation.columns
    ]

    st.dataframe(
        investigation[display_columns],
        use_container_width=True,
        height=360
    )

    download_csv(
        investigation[display_columns],
        "filtered_investigation_results.csv",
        "Export investigation results"
    )

    st.divider()
    st.subheader("Individual User Investigation")

    if len(investigation) > 0:
        user_ids = investigation["user_id"].dropna().astype(str).tolist()

        selected_user = st.selectbox(
            "Select a user profile",
            user_ids
        )

        selected_row = investigation[
            investigation["user_id"].astype(str) == selected_user
        ].iloc[0]

        st.markdown(f"**Selected profile:** `{selected_user}`")

        detail_columns = st.columns(3)

        details = [
            ("Priority", "investigation_priority"),
            ("Hybrid Status", "hybrid_status"),
            ("Anomaly Score", "anomaly_score"),
            ("Total Events", "actor_event_count"),
            ("Unique Sessions", "actor_unique_sessions"),
            ("Unique IPs", "actor_unique_ips")
        ]

        for index, (label, column) in enumerate(details):
            if column in selected_row.index:
                detail_columns[index % 3].metric(
                    label,
                    str(selected_row[column])
                )

        if "rules_triggered" in selected_row.index:
            st.write("**Triggered rule indicators**")
            st.write(selected_row["rules_triggered"])

    else:
        st.info("No user profiles match the current search and filters.")

    st.warning(
        "Investigation priority is a screening aid. Analysts must review "
        "the underlying evidence before treating a profile as malicious."
    )


# =========================================================
# PAGE 7 — RESEARCH AND REPORTS
# =========================================================

elif page == "Research & Reports":

    st.header("Research Methodology & Reports")

    st.caption(
        "Research design, analytical outputs, evaluation evidence "
        "and reproducibility resources."
    )

    st.subheader("Research Focus")

    st.markdown("""
    **Research title**

    *A Hybrid Rule-Based and Machine Learning Framework for
    Authentication Anomaly Detection and Security Log Analytics.*

    **Central contribution**

    A hybrid behavioural analytics framework for identity security
    monitoring using rule-based indicators and unsupervised machine learning.
    """)

    left, right = st.columns(2)

    with left:
        st.subheader("Research Questions")

        st.markdown("""
        1. How effectively do rule-based indicators identify unusual
           authentication-related behaviour?
        2. Can Isolation Forest identify unusual user-level profiles?
        3. How much agreement exists between rule-based and ML methods?
        4. What additional insights do behavioural visualisations provide?
        """)

    with right:
        st.subheader("Research Methodology")

        st.markdown("""
        - Dataset acquisition and inspection
        - Exploratory data analysis
        - Authentication behaviour profiling
        - Feature engineering
        - Rule-based detection
        - Isolation Forest anomaly scoring
        - Hybrid indicator analysis
        - Evaluation and visualisation
        """)

    st.divider()
    st.subheader("Evaluation Summary")

    if not evaluation.empty:
        st.dataframe(
            evaluation,
            use_container_width=True,
            height=220
        )

        download_csv(
            evaluation,
            "research_evaluation_summary.csv",
            "Download evaluation summary"
        )
    else:
        st.info("Evaluation summary file was not found.")

    st.subheader("Generated Research Visualisations")

    chart_files = [
        ("Detection Comparison", "01_detection_comparison.png"),
        ("Hybrid Categories", "02_hybrid_categories.png"),
        ("Investigation Priority", "03_investigation_priority.png"),
        ("Anomaly Score Distribution", "04_anomaly_score_distribution.png"),
        ("Top Security Events", "05_top_security_events.png")
    ]

    for start in range(0, len(chart_files), 2):
        columns = st.columns(2)

        for col, (title, filename) in zip(
            columns, chart_files[start:start + 2]
        ):
            path = f"{BASE}/reports/{filename}"

            with col:
                st.markdown(f"**{title}**")
                if os.path.exists(path):
                    st.image(path, use_container_width=True)
                else:
                    st.caption(f"Report image not found: {filename}")

    st.divider()
    st.subheader("Download Project Results")

    downloadable_files = [
        ("User Behaviour Features", FEATURES_PATH),
        ("Hybrid Detection Results", HYBRID_PATH),
        ("Evaluation Summary", EVALUATION_PATH),
        (
            "Rule-Based Detection Results",
            f"{BASE}/results/rule_detection_results.csv"
        ),
        (
            "ML Anomaly Results",
            f"{BASE}/results/ml_anomaly_results.csv"
        ),
        (
            "Security Analytics KPIs",
            f"{BASE}/reports/security_analytics_kpis.csv"
        )
    ]

    for title, path in downloadable_files:
        if os.path.exists(path):
            with open(path, "rb") as file:
                st.download_button(
                    label=f"Download {title}",
                    data=file.read(),
                    file_name=os.path.basename(path),
                    mime="text/csv",
                    key=f"download_{os.path.basename(path)}"
                )

    st.info(
        "Dataset limitation: the selected dataset does not provide "
        "ground-truth attack labels. The results therefore represent "
        "behavioural anomalies and investigation indicators, not "
        "verified attack classifications."
    )


# =========================================================
# 8. FOOTER
# =========================================================

st.divider()

st.caption(
    "Security Log & Threat Intelligence Analyzer | "
    "Research prototype | Hybrid Rule-Based and Unsupervised ML"
)
