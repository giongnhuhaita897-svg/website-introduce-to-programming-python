
import streamlit as st
import numpy as np
import matplotlib.pyplot as plt


def safe_text(value, fallback=""):
    if value is None:
        return fallback
    return str(value)


def safe_list(value):
    if isinstance(value, list):
        return value
    return []


def format_version_subtitle(version_info):
    if not isinstance(version_info, dict):
        return ""
    version = safe_text(version_info.get("version"), "N/A")
    modified = safe_text(version_info.get("modified"), "N/A")
    return f"Dataset Version: {version} | Modified: {modified}"



# 1. DISPLAY TECHNIQUE DETAILS

def render_technique_detail(tech):

    if tech is None:
        st.warning("Technique not found.")
        return

    st.title(safe_text(tech.get("name"), "Unknown Technique"))

    st.write("**Technique ID:**", tech.get("id", "N/A"))

    st.subheader("Description")
    st.write(tech.get("description", "No description available."))

    st.subheader("Platforms")
    platforms = safe_list(tech.get("platforms"))
    platform_names = []
    for platform in platforms:
        if platform is not None:
            platform_names.append(str(platform))
    st.write(", ".join(platform_names) if platform_names else "No platform information available.")

    st.subheader("Tactics")
    tactics = safe_list(tech.get("tactics"))
    tactic_names = []
    for tactic in tactics:
        if tactic is not None:
            tactic_names.append(str(tactic))
    st.write(", ".join(tactic_names) if tactic_names else "No tactic information available.")

    st.subheader("Mitigations")

    mitigations = safe_list(tech.get("mitigations"))

    if mitigations:
        for mitigation in mitigations:
            if not isinstance(mitigation, dict):
                continue
            mit_id = safe_text(mitigation.get("id")).strip()
            mit_name = safe_text(mitigation.get("name"), "Unknown")
            heading = f"{mit_id} - {mit_name}" if mit_id and mit_id != "N/A" else mit_name
            st.markdown(f"**{heading}**")
            st.write(
                mitigation.get(
                    "description", "No description available."
                )
            )
    else:
        st.info("No mitigation information available.")

    st.subheader("References")

    url = safe_text(tech.get("url"))

    if url:
        st.markdown(f"[View on MITRE ATT&CK]({url})")
    else:
        st.write("No reference available.")



# 2. COUNT TECHNIQUES BY TACTIC

def count_by_tactic(techniques):

    all_tactics = []

    for technique in techniques:
        tactics = safe_list(technique.get("tactics")) if isinstance(technique, dict) else []
        clean_tactics = []
        for tactic in tactics:
            if tactic is not None:
                clean_tactics.append(str(tactic))

        for tactic in set(clean_tactics):
            all_tactics.append(tactic)

    if not all_tactics:
        return np.array([]), np.array([])

    tactic_names, counts = np.unique(
        all_tactics,
        return_counts=True
    )

    return tactic_names, counts



# 3. COUNT TECHNIQUES BY PLATFORM

def count_by_platform(techniques):

    all_platforms = []

    for technique in techniques:
        platforms = safe_list(technique.get("platforms")) if isinstance(technique, dict) else []
        clean_platforms = []
        for platform in platforms:
            if platform is not None:
                clean_platforms.append(str(platform))

        for platform in set(clean_platforms):
            all_platforms.append(platform)

    if not all_platforms:
        return np.array([]), np.array([])

    platform_names, counts = np.unique(
        all_platforms,
        return_counts=True
    )

    return platform_names, counts



# 4. COUNT SINGLE AND MULTIPLE TACTICS

def count_tactic_types(techniques):

    single_tactic = 0
    multiple_tactics = 0
    no_tactic = 0

    for technique in techniques:
        tactics = safe_list(technique.get("tactics")) if isinstance(technique, dict) else []

        if len(tactics) == 1:
            single_tactic += 1

        elif len(tactics) >= 2:
            multiple_tactics += 1

        else:
            no_tactic += 1

    labels = ["Single-Tactic", "Multiple-Tactic"]

    counts = np.array([
        single_tactic,
        multiple_tactics
    ])

    return labels, counts, no_tactic


# 5. PLOT TACTIC CHART

def plot_tactic_chart(tactic_names, counts, version_info=None):

    fig, ax = plt.subplots(figsize=(10, 5))

    ax.bar(tactic_names, counts)

    subtitle = format_version_subtitle(version_info)
    title = "Number of Techniques by Tactic"
    ax.set_title(f"{title}\n{subtitle}" if subtitle else title)
    ax.set_xlabel("Tactic")
    ax.set_ylabel("Number of Techniques")

    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()

    st.pyplot(fig)
    plt.close(fig)



# 6. PLOT PLATFORM CHART

def plot_platform_chart(platform_names, counts, version_info=None):

    fig, ax = plt.subplots(figsize=(10, 5))

    ax.bar(platform_names, counts)

    subtitle = format_version_subtitle(version_info)
    title = "Number of Techniques by Platform"
    ax.set_title(f"{title}\n{subtitle}" if subtitle else title)
    ax.set_xlabel("Platform")
    ax.set_ylabel("Number of Techniques")

    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()

    st.pyplot(fig)
    plt.close(fig)



# 7. PLOT TACTIC TYPE CHART

def plot_tactic_type_chart(labels, counts, version_info=None):

    fig, ax = plt.subplots(figsize=(7, 5))

    ax.pie(
        counts,
        labels=labels,
        autopct="%1.1f%%",
        startangle=90
    )

    subtitle = format_version_subtitle(version_info)
    title = "Single-Tactic vs Multiple-Tactic"
    ax.set_title(f"{title}\n{subtitle}" if subtitle else title)

    plt.tight_layout()

    st.pyplot(fig)
    plt.close(fig)



# 8. RENDER ALL SUMMARY PLOTS

def render_summary_plots(techniques, version_info=None):

    if not techniques:
        st.info("No technique data available.")
        return

    # Statistics by Tactic
    st.subheader("Techniques by Tactic")

    tactic_names, tactic_counts = count_by_tactic(techniques)

    if len(tactic_names) > 0:
        plot_tactic_chart(tactic_names, tactic_counts, version_info=version_info)

        st.write("Tactic statistics:")

        for name, count in zip(tactic_names, tactic_counts):
            st.write(f"{name}: {count}")
    else:
        st.info("No tactic data available.")

    # Statistics by Platform
    st.subheader("Techniques by Platform")

    platform_names, platform_counts = count_by_platform(techniques)

    if len(platform_names) > 0:
        plot_platform_chart(platform_names, platform_counts, version_info=version_info)
    else:
        st.info("No platform data available.")

    # Single-Tactic vs Multiple-Tactic
    st.subheader("Single-Tactic vs Multiple-Tactic")

    labels, tactic_type_counts, no_tactic = count_tactic_types(techniques)

    if sum(tactic_type_counts) > 0:
        plot_tactic_type_chart(labels, tactic_type_counts, version_info=version_info)
    else:
        st.info("No tactic data available for classification.")

    st.write("Single-Tactic:", tactic_type_counts[0])
    st.write("Multiple-Tactic:", tactic_type_counts[1])
    st.write("Techniques without Tactic:", no_tactic)
