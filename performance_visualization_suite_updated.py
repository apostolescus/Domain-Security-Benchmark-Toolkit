#!/usr/bin/env python3
"""
Enhanced Data Analyzer for Domain Security Detection Systems - Updated Version

This comprehensive analysis tool evaluates and compares the performance of multiple domain
security detection systems (Scamy, Google Safe Browsing, VirusTotal, etc.) using advanced
statistical metrics and professional visualizations.

UPDATED FEATURES:
================
• Reads data from result_tier_*.csv and result_*_malicious.csv files
• Automatically processes individual domain classifications
• Calculates aggregate statistics from individual results
• Maintains compatibility with existing visualization functions

INPUT FILES:
============
• result_tier_A.csv - Tier A legitimate domains
• result_tier_B.csv - Tier B legitimate domains
• result_tier_C.csv - Tier C legitimate domains
• result_tier_D.csv - Tier D legitimate domains
• result_well_known_malicious.csv - Well-known malicious domains
• result_niche_malicious.csv - Niche malicious domains

Each file format:
Domain,Real_Classification,Scamy_Classification,VirusTotal_Classification,GoogleSafeBrowsing_Classification[,ScamAdviser]

NOTE: False Positive analysis is limited to 3 systems (excludes ScamAdviser due to lack of FP rate data)

OUTPUT GENERATED:
================
📁 GRAPHS FOLDER:
   • overall_comparison.png - System accuracy comparison
   • legitimate_vs_malicious.png - Detection type breakdown
   • tier_breakdown.png - Performance across domain tiers
   • performance_summary.png - Comprehensive dashboard
   • confusion_matrix.png - TP/TN/FP/FN heatmaps
   • metrics_comparison.png - Precision/Recall/F1 analysis
   • radar_chart.png - Multi-dimensional performance radar chart
   • user_friendly_malicious_protection.png - Simple malicious protection effectiveness
   • simple_threat_detection_summary.png - Easy-to-understand threat detection overview

📄 CSV EXPORTS:
   • confusion_matrix_metrics.csv - Detailed statistical metrics
   • domain_analysis_results.csv - Aggregated results for compatibility

USAGE:
======
python3 performance_visualization_suite_updated.py

The script automatically:
1. Loads all result_*.csv files
2. Aggregates individual domain results into tier statistics
3. Calculates accuracy and confusion matrix metrics
4. Generates comprehensive visualization charts
5. Exports detailed metrics to CSV
"""

import pandas as pd
import matplotlib.pyplot as plt
import numpy as np
from pathlib import Path
import glob

# Disable interactive mode to prevent blocking
plt.ioff()


def load_result_files() -> pd.DataFrame:
    """Load and process all result_*.csv files into aggregated statistics."""

    # Define file mappings
    file_mappings = {
        "result_tier_A.csv": ("A", "legitimate"),
        "result_tier_B.csv": ("B", "legitimate"),
        "result_tier_C.csv": ("C", "legitimate"),
        "result_tier_D.csv": ("D", "legitimate"),
        "result_well_known_malicious.csv": ("Malicious1", "malicious"),
        "result_niche_malicious.csv": ("Malicious2", "malicious"),
    }

    aggregated_data = []

    for filename, (tier, domain_type) in file_mappings.items():
        if not Path(filename).exists():
            print(f"Warning: {filename} not found, skipping...")
            continue

        print(f"Processing {filename}...")
        df = pd.read_csv(filename)

        if df.empty:
            print(f"Warning: {filename} is empty, skipping...")
            continue

        total_domains = len(df)

        # Count correct classifications for each system
        systems = {}

        # Process Scamy
        if "Scamy_Classification" in df.columns:
            if domain_type == "legitimate":
                scamy_correct = len(df[df["Scamy_Classification"] == "legitimate"])
            else:  # malicious
                scamy_correct = len(
                    df[df["Scamy_Classification"].isin(["malicious", "suspicious"])]
                )
            systems["Scamy"] = scamy_correct

        # Process VirusTotal
        if "VirusTotal_Classification" in df.columns:
            if domain_type == "legitimate":
                vt_correct = len(df[df["VirusTotal_Classification"] == "legitimate"])
            else:  # malicious
                vt_correct = len(df[df["VirusTotal_Classification"] == "malicious"])
            systems["VirusTotal"] = vt_correct

        # Process Google Safe Browsing
        if "GoogleSafeBrowsing_Classification" in df.columns:
            if domain_type == "legitimate":
                gsb_correct = len(
                    df[df["GoogleSafeBrowsing_Classification"] == "legitimate"]
                )
            else:  # malicious
                gsb_correct = len(
                    df[df["GoogleSafeBrowsing_Classification"] == "malicious"]
                )
            systems["Google Safe Browsing"] = gsb_correct

        # Process ScamAdviser
        if "ScamAdviser" in df.columns:
            if domain_type == "legitimate":
                sa_correct = len(df[df["ScamAdviser"] == "legitimate"])
            else:  # malicious
                sa_correct = len(
                    df[df["ScamAdviser"].isin(["malicious", "suspicious"])]
                )
            systems["ScamAdviser"] = sa_correct

        # Create aggregated row
        row_data = {
            "tier": tier,
            "total_domains": total_domains,
            "domain_type": domain_type,
        }
        row_data.update(systems)

        aggregated_data.append(row_data)

        print(f"  - {tier}: {total_domains} domains, {domain_type}")
        for system, correct in systems.items():
            accuracy = (correct / total_domains) * 100 if total_domains > 0 else 0
            print(f"    {system}: {correct}/{total_domains} ({accuracy:.1f}%)")

    if not aggregated_data:
        raise FileNotFoundError("No result files found to process")

    return pd.DataFrame(aggregated_data)


def reorder_systems(systems: list) -> list:
    """Reorder systems to put Scamy last instead of first, ensuring no duplicates."""
    # Remove duplicates while preserving order
    unique_systems = []
    seen = set()
    for system in systems:
        if system not in seen:
            unique_systems.append(system)
            seen.add(system)

    reordered = []
    scamy_system = None

    for system in unique_systems:
        if "scamy" in system.lower():
            scamy_system = system
        else:
            reordered.append(system)

    # Add Scamy at the end if it exists
    if scamy_system:
        reordered.append(scamy_system)

    return reordered


def get_fp_analysis_systems(system_cols: list) -> list:
    """Get systems for False Positive analysis (excludes ScamAdviser)."""
    fp_systems = [sys for sys in system_cols if sys != "ScamAdviser"]
    return fp_systems[:3]  # Limit to first 3 systems


def get_legitimate_detection_systems(system_cols: list) -> list:
    """Get systems for legitimate detection analysis (excludes ScamAdviser due to high FP rate)."""
    return [sys for sys in system_cols if sys != "ScamAdviser"]


def get_system_colors(systems: list) -> list:
    """Get consistent colors for each system across all charts."""
    colors = []
    for system in systems:
        if "scamy" in system.lower():
            colors.append("#3E66F3")  # Main Scamy blue
        elif "google" in system.lower() or "safe browsing" in system.lower():
            colors.append("#1BAA3E")  # Green for Google Safe Browsing
        elif "scamadviser" in system.lower():
            colors.append("#D61616")  # Red for ScamAdviser
        elif "virustotal" in system.lower():
            colors.append("#141D38")  # Dark blue for VirusTotal
        else:
            colors.append("#0B6022")  # Fallback color
    return colors


def calculate_confusion_matrix_metrics(df: pd.DataFrame) -> pd.DataFrame:
    """Calculate TP, TN, FP, FN and derived metrics for each system."""
    # Find system columns (excluding tier, total_domains, domain_type)
    exclude_cols = ["tier", "total_domains", "domain_type"]
    system_cols = [
        col
        for col in df.columns
        if col not in exclude_cols and not col.endswith("_accuracy")
    ]

    # Reorder systems to put Scamy last
    system_cols = reorder_systems(system_cols)

    metrics_data = []

    for system in system_cols:
        # Calculate metrics for each system
        tp = tn = fp = fn = 0

        for _, row in df.iterrows():
            total_domains = row["total_domains"]
            correct_predictions = row[system] if pd.notna(row[system]) else 0
            incorrect_predictions = total_domains - correct_predictions
            domain_type = row["domain_type"]

            if domain_type == "malicious":
                # For malicious domains: correct = TP, incorrect = FN
                tp += correct_predictions
                fn += incorrect_predictions
            else:  # legitimate
                # For legitimate domains: correct = TN, incorrect = FP
                tn += correct_predictions
                fp += incorrect_predictions

        # Calculate derived metrics
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0
        specificity = tn / (tn + fp) if (tn + fp) > 0 else 0
        f1_score = (
            2 * (precision * recall) / (precision + recall)
            if (precision + recall) > 0
            else 0
        )
        accuracy = (tp + tn) / (tp + tn + fp + fn) if (tp + tn + fp + fn) > 0 else 0

        # Mark if system is included in FP analysis
        fp_analysis_systems = get_fp_analysis_systems(system_cols)
        include_in_fp = system in fp_analysis_systems

        metrics_data.append(
            {
                "system": system,
                "tp": tp,
                "tn": tn,
                "fp": fp,
                "fn": fn,
                "precision": precision * 100,
                "recall": recall * 100,
                "specificity": specificity * 100,
                "f1_score": f1_score * 100,
                "accuracy": accuracy * 100,
                "include_in_fp_analysis": include_in_fp,
            }
        )

    return pd.DataFrame(metrics_data)


def load_and_calculate_accuracy() -> tuple[pd.DataFrame, pd.DataFrame]:
    """Load results from result_*.csv files and calculate accuracy and confusion matrix metrics."""
    try:
        # Load and aggregate data from result files
        df = load_result_files()
        print("Successfully loaded and aggregated data from result files")

        # Fill NaN values with 0 for systems that don't have data for certain tiers
        system_cols = [
            col
            for col in df.columns
            if col not in ["tier", "total_domains", "domain_type"]
        ]
        df[system_cols] = df[system_cols].fillna(0)

        # Calculate accuracy for each system
        for col in system_cols:
            accuracy_col = f"{col}_accuracy"
            df[accuracy_col] = (df[col] / df["total_domains"]) * 100

        print("Calculated accuracy for all systems")

        # Calculate confusion matrix metrics
        metrics_df = calculate_confusion_matrix_metrics(df)
        print("Calculated TP, TN, FP, FN and derived metrics")

        # Save aggregated results for compatibility
        df.to_csv("domain_analysis_results.csv", index=False)
        print("Saved aggregated results to domain_analysis_results.csv")

        return df, metrics_df

    except Exception as e:
        print(f"Error loading data: {e}")
        raise


def create_overall_comparison_chart(metrics_df: pd.DataFrame):
    """Create overall system comparison chart."""
    plt.figure(figsize=(12, 8))

    # Exclude ScamAdviser from overall accuracy comparison
    filtered_metrics = metrics_df[metrics_df["system"] != "ScamAdviser"]
    systems = filtered_metrics["system"].tolist()
    accuracies = filtered_metrics["accuracy"].tolist()

    # Get consistent system colors
    colors = get_system_colors(systems)

    bars = plt.bar(systems, accuracies, color=colors)

    plt.title(
        "Overall System Accuracy Comparison", fontsize=16, fontweight="bold", pad=20
    )
    plt.xlabel("Detection System", fontsize=12, fontweight="bold")
    plt.ylabel("Accuracy (%)", fontsize=12, fontweight="bold")
    plt.ylim(0, 100)

    # Add value labels on bars
    for bar, accuracy in zip(bars, accuracies):
        plt.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 1,
            f"{accuracy:.1f}%",
            ha="center",
            va="bottom",
            fontweight="bold",
        )

    plt.xticks(rotation=45, ha="right")
    plt.grid(axis="y", alpha=0.3)
    plt.tight_layout()

    # Create graphs directory if it doesn't exist
    Path("graphs").mkdir(exist_ok=True)
    plt.savefig("graphs/overall_comparison.png", dpi=300, bbox_inches="tight")
    plt.close()
    print("✓ Created overall_comparison.png")


def create_legitimate_vs_malicious_chart(df: pd.DataFrame):
    """Create legitimate vs malicious detection breakdown chart."""
    # Find system columns (exclude ScamAdviser for legitimate detection)
    exclude_cols = ["tier", "total_domains", "domain_type"]
    all_system_cols = [
        col
        for col in df.columns
        if col not in exclude_cols and not col.endswith("_accuracy")
    ]
    system_cols = get_legitimate_detection_systems(reorder_systems(all_system_cols))

    # Calculate performance for legitimate vs malicious
    legitimate_data = df[df["domain_type"] == "legitimate"]
    malicious_data = df[df["domain_type"] == "malicious"]

    legitimate_performance = {}
    malicious_performance = {}

    for system in system_cols:
        # Legitimate performance
        leg_total = legitimate_data["total_domains"].sum()
        leg_correct = legitimate_data[system].sum()
        legitimate_performance[system] = (
            (leg_correct / leg_total * 100) if leg_total > 0 else 0
        )

        # Malicious performance
        mal_total = malicious_data["total_domains"].sum()
        mal_correct = malicious_data[system].sum()
        malicious_performance[system] = (
            (mal_correct / mal_total * 100) if mal_total > 0 else 0
        )

    # Create chart
    fig, ax = plt.subplots(figsize=(12, 8))

    x = np.arange(len(system_cols))
    width = 0.35

    legitimate_scores = [legitimate_performance[system] for system in system_cols]
    malicious_scores = [malicious_performance[system] for system in system_cols]

    bars1 = ax.bar(
        x - width / 2,
        legitimate_scores,
        width,
        label="Legitimate Domains",
        color="#2E86AB",
        alpha=0.8,
    )
    bars2 = ax.bar(
        x + width / 2,
        malicious_scores,
        width,
        label="Malicious Domains",
        color="#C73E1D",
        alpha=0.8,
    )

    ax.set_xlabel("Detection System", fontweight="bold")
    ax.set_ylabel("Accuracy (%)", fontweight="bold")
    ax.set_title(
        "Legitimate vs Malicious Domain Detection Performance",
        fontsize=16,
        fontweight="bold",
        pad=20,
    )
    ax.set_xticks(x)
    ax.set_xticklabels(system_cols, rotation=45, ha="right")
    ax.legend()
    ax.set_ylim(0, 100)
    ax.grid(axis="y", alpha=0.3)

    # Add value labels
    for bars in [bars1, bars2]:
        for bar in bars:
            height = bar.get_height()
            ax.text(
                bar.get_x() + bar.get_width() / 2.0,
                height + 1,
                f"{height:.1f}%",
                ha="center",
                va="bottom",
                fontsize=9,
            )

    plt.tight_layout()
    plt.savefig("graphs/legitimate_vs_malicious.png", dpi=300, bbox_inches="tight")
    plt.close()
    print("✓ Created legitimate_vs_malicious.png")


def create_tier_breakdown_chart(df: pd.DataFrame):
    """Create tier performance breakdown chart."""
    exclude_cols = ["tier", "total_domains", "domain_type"]
    all_system_cols = [
        col
        for col in df.columns
        if col not in exclude_cols and not col.endswith("_accuracy")
    ]
    system_cols = get_legitimate_detection_systems(reorder_systems(all_system_cols))

    # Get unique tiers
    tiers = df["tier"].unique()

    fig, ax = plt.subplots(figsize=(14, 8))

    x = np.arange(len(tiers))
    width = 0.8 / len(system_cols) if len(system_cols) > 0 else 0.2
    colors = ["#3E66F3", "#1BAA3E", "#D61616", "#141D38", "#0B6022"]

    for i, system in enumerate(system_cols):
        tier_scores = []
        for tier in tiers:
            tier_data = df[df["tier"] == tier]
            if not tier_data.empty:
                total = tier_data["total_domains"].iloc[0]
                correct = (
                    tier_data[system].iloc[0]
                    if pd.notna(tier_data[system].iloc[0])
                    else 0
                )
                score = (correct / total * 100) if total > 0 else 0
                tier_scores.append(score)
            else:
                tier_scores.append(0)

        bars = ax.bar(
            x + i * width,
            tier_scores,
            width,
            label=system,
            color=colors[i % len(colors)],
            alpha=0.8,
        )

        # Add value labels
        for bar, score in zip(bars, tier_scores):
            if score > 0:
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height() + 1,
                    f"{score:.0f}%",
                    ha="center",
                    va="bottom",
                    fontsize=8,
                )

    ax.set_xlabel("Domain Tier", fontweight="bold")
    ax.set_ylabel("Accuracy (%)", fontweight="bold")
    ax.set_title(
        "Performance Breakdown by Domain Tier", fontsize=16, fontweight="bold", pad=20
    )
    ax.set_xticks(x + width * (len(system_cols) - 1) / 2)
    ax.set_xticklabels(tiers)
    ax.legend()
    ax.set_ylim(0, 100)
    ax.grid(axis="y", alpha=0.3)

    plt.tight_layout()
    plt.savefig("graphs/tier_breakdown.png", dpi=300, bbox_inches="tight")
    plt.close()
    print("✓ Created tier_breakdown.png")


def create_performance_summary_dashboard(metrics_df: pd.DataFrame):
    """Create comprehensive performance summary dashboard."""
    fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(16, 12))
    fig.suptitle(
        "Performance Summary Dashboard", fontsize=20, fontweight="bold", y=0.98
    )

    # Use all systems for overall metrics, but exclude ScamAdviser for precision/recall
    all_systems = metrics_df["system"].tolist()
    legitimate_systems = get_legitimate_detection_systems(all_systems)
    colors = ["#3E66F3", "#1BAA3E", "#D61616", "#141D38", "#0B6022"]
    if len(all_systems) > len(colors):
        colors = colors * (len(all_systems) // len(colors) + 1)

    # 1. Overall Accuracy (exclude ScamAdviser)
    filtered_metrics = metrics_df[metrics_df["system"] != "ScamAdviser"]
    filtered_systems = filtered_metrics["system"].tolist()
    accuracies = filtered_metrics["accuracy"].tolist()
    filtered_colors = get_system_colors(filtered_systems)
    bars1 = ax1.bar(filtered_systems, accuracies, color=filtered_colors)
    ax1.set_title("Overall Accuracy (Excluding ScamAdviser)", fontweight="bold")
    ax1.set_ylabel("Accuracy (%)")
    ax1.set_ylim(0, 100)
    ax1.tick_params(axis="x", rotation=45)
    for bar, acc in zip(bars1, accuracies):
        ax1.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 1,
            f"{acc:.1f}%",
            ha="center",
            va="bottom",
            fontsize=9,
        )

    # 2. Precision vs Recall (exclude ScamAdviser)
    legit_metrics = metrics_df[metrics_df["system"].isin(legitimate_systems)]
    precisions = legit_metrics["precision"].tolist()
    recalls = legit_metrics["recall"].tolist()
    x = np.arange(len(legitimate_systems))
    width = 0.35
    ax2.bar(
        x - width / 2, precisions, width, label="Precision", color="#3E66F3", alpha=0.8
    )
    ax2.bar(x + width / 2, recalls, width, label="Recall", color="#D61616", alpha=0.8)
    ax2.set_title("Precision vs Recall (Excluding ScamAdviser)", fontweight="bold")
    ax2.set_ylabel("Score (%)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(legitimate_systems, rotation=45)
    ax2.legend()
    ax2.set_ylim(0, 100)

    # 3. F1 Score (exclude ScamAdviser)
    f1_scores = legit_metrics["f1_score"].tolist()
    bars3 = ax3.bar(
        legitimate_systems, f1_scores, color=colors[: len(legitimate_systems)]
    )
    ax3.set_title("F1 Score (Excluding ScamAdviser)", fontweight="bold")
    ax3.set_ylabel("F1 Score (%)")
    ax3.set_ylim(0, 100)
    ax3.tick_params(axis="x", rotation=45)
    for bar, f1 in zip(bars3, f1_scores):
        ax3.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 1,
            f"{f1:.1f}%",
            ha="center",
            va="bottom",
            fontsize=9,
        )

    # 4. Specificity (exclude ScamAdviser)
    specificities = legit_metrics["specificity"].tolist()
    bars4 = ax4.bar(
        legitimate_systems, specificities, color=colors[: len(legitimate_systems)]
    )
    ax4.set_title(
        "Specificity - True Negative Rate (Excluding ScamAdviser)", fontweight="bold"
    )
    ax4.set_ylabel("Specificity (%)")
    ax4.set_ylim(0, 100)
    ax4.tick_params(axis="x", rotation=45)
    for bar, spec in zip(bars4, specificities):
        ax4.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 1,
            f"{spec:.1f}%",
            ha="center",
            va="bottom",
            fontsize=9,
        )

    plt.tight_layout()
    plt.savefig("graphs/performance_summary.png", dpi=300, bbox_inches="tight")
    plt.close()
    print("✓ Created performance_summary.png")


def create_confusion_matrix_heatmap(metrics_df: pd.DataFrame):
    """Create confusion matrix heatmap visualization."""
    systems = metrics_df["system"].tolist()
    n_systems = len(systems)

    # Adjust layout based on number of systems
    if n_systems <= 2:
        fig, axes = plt.subplots(2, 2, figsize=(12, 10))
    elif n_systems == 3:
        fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    else:  # 4 or more systems
        fig, axes = plt.subplots(2, 2, figsize=(16, 10))

    fig.suptitle("Confusion Matrix Components", fontsize=16, fontweight="bold")

    # Prepare data for heatmaps
    tp_data = metrics_df["tp"].values.reshape(1, -1)
    tn_data = metrics_df["tn"].values.reshape(1, -1)
    fp_data = metrics_df["fp"].values.reshape(1, -1)
    fn_data = metrics_df["fn"].values.reshape(1, -1)

    # True Positives
    im1 = axes[0, 0].imshow(tp_data, cmap="Greens", aspect="auto")
    axes[0, 0].set_title("True Positives (TP)", fontweight="bold")
    axes[0, 0].set_xticks(range(len(systems)))
    axes[0, 0].set_xticklabels(systems, rotation=45)
    axes[0, 0].set_yticks([])
    for i, val in enumerate(metrics_df["tp"]):
        axes[0, 0].text(
            i, 0, str(int(val)), ha="center", va="center", fontweight="bold"
        )

    # True Negatives
    im2 = axes[0, 1].imshow(tn_data, cmap="Blues", aspect="auto")
    axes[0, 1].set_title("True Negatives (TN)", fontweight="bold")
    axes[0, 1].set_xticks(range(len(systems)))
    axes[0, 1].set_xticklabels(systems, rotation=45)
    axes[0, 1].set_yticks([])
    for i, val in enumerate(metrics_df["tn"]):
        axes[0, 1].text(
            i, 0, str(int(val)), ha="center", va="center", fontweight="bold"
        )

    # False Positives
    im3 = axes[1, 0].imshow(fp_data, cmap="Reds", aspect="auto")
    axes[1, 0].set_title("False Positives (FP)", fontweight="bold")
    axes[1, 0].set_xticks(range(len(systems)))
    axes[1, 0].set_xticklabels(systems, rotation=45)
    axes[1, 0].set_yticks([])
    for i, val in enumerate(metrics_df["fp"]):
        axes[1, 0].text(
            i, 0, str(int(val)), ha="center", va="center", fontweight="bold"
        )

    # False Negatives
    im4 = axes[1, 1].imshow(fn_data, cmap="Oranges", aspect="auto")
    axes[1, 1].set_title("False Negatives (FN)", fontweight="bold")
    axes[1, 1].set_xticks(range(len(systems)))
    axes[1, 1].set_xticklabels(systems, rotation=45)
    axes[1, 1].set_yticks([])
    for i, val in enumerate(metrics_df["fn"]):
        axes[1, 1].text(
            i, 0, str(int(val)), ha="center", va="center", fontweight="bold"
        )

    plt.tight_layout()
    plt.savefig("graphs/confusion_matrix.png", dpi=300, bbox_inches="tight")
    plt.close()
    print("✓ Created confusion_matrix.png")


def create_metrics_comparison_chart(metrics_df: pd.DataFrame):
    """Create advanced metrics comparison chart."""
    fig, ax = plt.subplots(figsize=(14, 8))

    systems = metrics_df["system"].tolist()
    x = np.arange(len(systems))
    width = 0.2

    precisions = metrics_df["precision"].tolist()
    recalls = metrics_df["recall"].tolist()
    f1_scores = metrics_df["f1_score"].tolist()
    specificities = metrics_df["specificity"].tolist()

    bars1 = ax.bar(
        x - 1.5 * width,
        precisions,
        width,
        label="Precision",
        color="#2E86AB",
        alpha=0.8,
    )
    bars2 = ax.bar(
        x - 0.5 * width, recalls, width, label="Recall", color="#A23B72", alpha=0.8
    )
    bars3 = ax.bar(
        x + 0.5 * width, f1_scores, width, label="F1 Score", color="#F18F01", alpha=0.8
    )
    bars4 = ax.bar(
        x + 1.5 * width,
        specificities,
        width,
        label="Specificity",
        color="#C73E1D",
        alpha=0.8,
    )

    ax.set_xlabel("Detection System", fontweight="bold")
    ax.set_ylabel("Score (%)", fontweight="bold")
    ax.set_title("Advanced Metrics Comparison", fontsize=16, fontweight="bold", pad=20)
    ax.set_xticks(x)
    ax.set_xticklabels(systems, rotation=45, ha="right")
    ax.legend()
    ax.set_ylim(0, 100)
    ax.grid(axis="y", alpha=0.3)

    # Add value labels
    for bars in [bars1, bars2, bars3, bars4]:
        for bar in bars:
            height = bar.get_height()
            if height > 0:
                ax.text(
                    bar.get_x() + bar.get_width() / 2.0,
                    height + 1,
                    f"{height:.0f}%",
                    ha="center",
                    va="bottom",
                    fontsize=8,
                )

    plt.tight_layout()
    plt.savefig("graphs/metrics_comparison.png", dpi=300, bbox_inches="tight")
    plt.close()
    print("✓ Created metrics_comparison.png")


def create_radar_chart(metrics_df: pd.DataFrame):
    """Create radar chart comparing all systems across multiple metrics."""
    import math

    # Metrics to include in radar chart
    metrics = ["accuracy", "precision", "recall", "specificity", "f1_score"]
    metric_labels = ["Accuracy", "Precision", "Recall", "Specificity", "F1 Score"]

    systems = metrics_df["system"].tolist()
    colors = ["#3E66F3", "#1BAA3E", "#D61616", "#141D38", "#0B6022"]

    # Number of metrics
    N = len(metrics)

    # Compute angle for each metric
    angles = [n / float(N) * 2 * math.pi for n in range(N)]
    angles += angles[:1]  # Complete the circle

    # Create the figure
    fig, ax = plt.subplots(figsize=(12, 12), subplot_kw=dict(projection="polar"))

    # Draw the radar chart for each system
    for i, system in enumerate(systems):
        values = []
        for metric in metrics:
            values.append(metrics_df[metrics_df["system"] == system][metric].iloc[0])

        values += values[:1]  # Complete the circle

        color = colors[i % len(colors)]
        ax.plot(angles, values, "o-", linewidth=2, label=system, color=color)
        ax.fill(angles, values, alpha=0.25, color=color)

    # Add labels
    ax.set_xticks(angles[:-1])
    ax.set_xticklabels(metric_labels, fontsize=12, fontweight="bold")

    # Set y-axis limits and labels
    ax.set_ylim(0, 100)
    ax.set_yticks([20, 40, 60, 80, 100])
    ax.set_yticklabels(["20%", "40%", "60%", "80%", "100%"], fontsize=10)
    ax.grid(True)

    # Add title and legend
    plt.title(
        "Performance Radar Chart - All Detection Systems",
        size=16,
        fontweight="bold",
        pad=30,
    )
    plt.legend(loc="upper right", bbox_to_anchor=(1.2, 1.0), fontsize=11)

    # Save the chart
    plt.tight_layout()
    plt.savefig("graphs/radar_chart.png", dpi=300, bbox_inches="tight")
    plt.close()
    print("✓ Created radar_chart.png")


def create_user_friendly_malicious_protection_chart(
    df: pd.DataFrame, metrics_df: pd.DataFrame
):
    """Create user-friendly malicious domain protection effectiveness chart."""
    # Filter only malicious data
    malicious_data = df[df["domain_type"] == "malicious"]

    if malicious_data.empty:
        print("⚠ No malicious data found for user-friendly chart")
        return

    # Calculate protection rates for malicious domains
    exclude_cols = ["tier", "total_domains", "domain_type"]
    system_cols = [
        col
        for col in df.columns
        if col not in exclude_cols and not col.endswith("_accuracy")
    ]

    # Custom ordering for user-friendly chart - put Scamy in middle/bottom position
    def reorder_for_user_chart(systems):
        ordered = []
        scamy_system = None
        other_systems = []

        # Separate Scamy from other systems
        for system in systems:
            if "scamy" in system.lower():
                scamy_system = system
            else:
                other_systems.append(system)

        # Put first system, then Scamy, then remaining systems
        # This moves Scamy from top position in horizontal bar chart
        if len(other_systems) > 0:
            ordered.append(other_systems[0])  # First competitor
        if scamy_system:
            ordered.append(scamy_system)  # Scamy in second position
        if len(other_systems) > 1:
            ordered.extend(other_systems[1:])  # Remaining competitors

        return ordered

    system_cols = reorder_for_user_chart(system_cols)

    protection_rates = {}
    total_malicious = malicious_data["total_domains"].sum()

    for system in system_cols:
        detected = malicious_data[system].sum()
        protection_rate = (
            (detected / total_malicious * 100) if total_malicious > 0 else 0
        )
        protection_rates[system] = protection_rate

    # Create user-friendly chart
    fig, ax = plt.subplots(figsize=(14, 8))

    systems = list(protection_rates.keys())
    rates = list(protection_rates.values())

    # Get consistent system colors
    system_colors = get_system_colors(systems)

    # Create horizontal bar chart for better readability
    bars = ax.barh(systems, rates, color=system_colors, alpha=0.8, height=0.6)

    # Add percentage labels
    for i, (bar, rate) in enumerate(zip(bars, rates)):
        ax.text(
            rate + 1,
            bar.get_y() + bar.get_height() / 2,
            f"{rate:.0f}%",
            ha="left",
            va="center",
            fontweight="bold",
            fontsize=12,
            color="#141D38",
        )

    # Styling for non-technical users
    ax.set_xlabel(
        "Malicious Websites Detected (%)",
        fontsize=14,
        fontweight="bold",
        color="#141D38",
    )
    ax.set_title(
        "How Well Each System Protects You From Malicious Websites",
        fontsize=16,
        fontweight="bold",
        color="#141D38",
        pad=20,
    )

    ax.set_xlim(0, 105)
    ax.grid(axis="x", alpha=0.3, linestyle="--")
    ax.set_facecolor("#f8f9fa")

    # Remove spines for cleaner look
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#dee2e6")
    ax.spines["bottom"].set_color("#dee2e6")

    # Add explanation text
    explanation = "Higher percentages mean better protection from dangerous websites"
    ax.text(
        0.5,
        -0.15,
        explanation,
        transform=ax.transAxes,
        ha="center",
        fontsize=11,
        style="italic",
        color="#6c757d",
    )

    plt.tight_layout()
    plt.savefig(
        "graphs/user_friendly_malicious_protection.png",
        dpi=300,
        bbox_inches="tight",
        facecolor="white",
        edgecolor="none",
    )
    plt.close()
    print("✓ Created user_friendly_malicious_protection.png")


def create_simple_threat_detection_summary(metrics_df: pd.DataFrame):
    """Create simple threat detection summary for non-technical users."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16, 8))
    fig.suptitle(
        "Threat Detection Performance Summary",
        fontsize=18,
        fontweight="bold",
        color="#141D38",
        y=0.95,
    )

    systems = metrics_df["system"].tolist()
    colors = get_system_colors(systems)

    # Chart 1: Detection Success Rate (Recall)
    recalls = metrics_df["recall"].tolist()
    bars1 = ax1.bar(systems, recalls, color=colors, alpha=0.8, width=0.6)

    # Add value labels
    for bar, recall in zip(bars1, recalls):
        ax1.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 1,
            f"{recall:.0f}%",
            ha="center",
            va="bottom",
            fontweight="bold",
            fontsize=11,
            color="#141D38",
        )

    ax1.set_title(
        "Threat Detection Success Rate\n(How many threats are caught)",
        fontsize=14,
        fontweight="bold",
        color="#141D38",
        pad=15,
    )
    ax1.set_ylabel("Success Rate (%)", fontsize=12, fontweight="bold", color="#141D38")
    ax1.set_ylim(0, 105)
    ax1.grid(axis="y", alpha=0.3, linestyle="--")
    ax1.set_facecolor("#f8f9fa")

    # Chart 2: Overall Accuracy (exclude ScamAdviser)
    filtered_metrics = metrics_df[metrics_df["system"] != "ScamAdviser"]
    filtered_systems = filtered_metrics["system"].tolist()
    accuracies = filtered_metrics["accuracy"].tolist()
    filtered_colors = get_system_colors(filtered_systems)
    bars2 = ax2.bar(
        filtered_systems, accuracies, color=filtered_colors, alpha=0.8, width=0.6
    )

    # Add value labels
    for bar, accuracy in zip(bars2, accuracies):
        ax2.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 1,
            f"{accuracy:.0f}%",
            ha="center",
            va="bottom",
            fontweight="bold",
            fontsize=11,
            color="#141D38",
        )

    ax2.set_title(
        "Overall Accuracy (Excluding ScamAdviser)\n(Correct decisions on all websites)",
        fontsize=14,
        fontweight="bold",
        color="#141D38",
        pad=15,
    )
    ax2.set_ylabel("Accuracy (%)", fontsize=12, fontweight="bold", color="#141D38")
    ax2.set_ylim(0, 105)
    ax2.grid(axis="y", alpha=0.3, linestyle="--")
    ax2.set_facecolor("#f8f9fa")

    # Style both charts
    for ax in [ax1, ax2]:
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.spines["left"].set_color("#dee2e6")
        ax.spines["bottom"].set_color("#dee2e6")
        ax.tick_params(axis="x", rotation=45, labelsize=10, colors="#141D38")
        ax.tick_params(axis="y", labelsize=10, colors="#141D38")

    # Add simple explanation
    fig.text(
        0.5,
        0.02,
        "Higher percentages indicate better protection for your online safety",
        ha="center",
        fontsize=12,
        style="italic",
        color="#6c757d",
    )

    plt.tight_layout()
    plt.subplots_adjust(top=0.85, bottom=0.15)
    plt.savefig(
        "graphs/simple_threat_detection_summary.png",
        dpi=300,
        bbox_inches="tight",
        facecolor="white",
        edgecolor="none",
    )
    plt.close()
    print("✓ Created simple_threat_detection_summary.png")


def export_metrics_to_csv(metrics_df: pd.DataFrame):
    """Export detailed metrics to CSV."""
    metrics_df.to_csv("confusion_matrix_metrics.csv", index=False)
    print("✓ Exported confusion_matrix_metrics.csv")


def print_summary_statistics(metrics_df: pd.DataFrame):
    """Print comprehensive summary statistics."""
    print("\n" + "=" * 80)
    print("COMPREHENSIVE PERFORMANCE ANALYSIS SUMMARY")
    print("=" * 80)

    # Overall statistics
    best_accuracy = metrics_df.loc[metrics_df["accuracy"].idxmax()]
    best_precision = metrics_df.loc[metrics_df["precision"].idxmax()]
    best_recall = metrics_df.loc[metrics_df["recall"].idxmax()]
    best_f1 = metrics_df.loc[metrics_df["f1_score"].idxmax()]

    print(f"\n🏆 BEST PERFORMING SYSTEMS:")
    print(
        f"   Highest Accuracy: {best_accuracy['system']} ({best_accuracy['accuracy']:.1f}%)"
    )
    print(
        f"   Highest Precision: {best_precision['system']} ({best_precision['precision']:.1f}%)"
    )
    print(f"   Highest Recall: {best_recall['system']} ({best_recall['recall']:.1f}%)")
    print(f"   Highest F1 Score: {best_f1['system']} ({best_f1['f1_score']:.1f}%)")

    print(f"\n📊 DETAILED SYSTEM PERFORMANCE:")
    for _, row in metrics_df.iterrows():
        print(f"\n   {row['system']}:")
        print(f"      Accuracy: {row['accuracy']:.1f}%")
        print(f"      Precision: {row['precision']:.1f}%")
        print(f"      Recall: {row['recall']:.1f}%")
        print(f"      F1 Score: {row['f1_score']:.1f}%")
        print(f"      Specificity: {row['specificity']:.1f}%")
        print(
            f"      TP: {int(row['tp'])}, TN: {int(row['tn'])}, FP: {int(row['fp'])}, FN: {int(row['fn'])}"
        )

    print(f"\n📁 OUTPUT FILES GENERATED:")
    print(f"   • graphs/overall_comparison.png")
    print(f"   • graphs/legitimate_vs_malicious.png")
    print(f"   • graphs/tier_breakdown.png")
    print(f"   • graphs/performance_summary.png")
    print(f"   • graphs/confusion_matrix.png")
    print(f"   • graphs/metrics_comparison.png")
    print(f"   • graphs/radar_chart.png")
    print(f"   • graphs/user_friendly_malicious_protection.png")
    print(f"   • graphs/simple_threat_detection_summary.png")
    print(f"   • confusion_matrix_metrics.csv")
    print(f"   • domain_analysis_results.csv")

    print("\n" + "=" * 80)


def main():
    """Main execution function."""
    print("Enhanced Data Analyzer for Domain Security Detection Systems")
    print("=" * 60)
    print("Loading data from result_*.csv files...")

    try:
        # Load data and calculate metrics
        df, metrics_df = load_and_calculate_accuracy()

        print(f"\nGenerating visualizations...")

        # Create all visualizations
        create_overall_comparison_chart(metrics_df)
        create_legitimate_vs_malicious_chart(df)
        create_tier_breakdown_chart(df)
        create_performance_summary_dashboard(metrics_df)
        create_confusion_matrix_heatmap(metrics_df)
        create_metrics_comparison_chart(metrics_df)
        create_radar_chart(metrics_df)
        create_user_friendly_malicious_protection_chart(df, metrics_df)
        create_simple_threat_detection_summary(metrics_df)

        # Export metrics
        export_metrics_to_csv(metrics_df)

        # Print summary
        print_summary_statistics(metrics_df)

        print(f"\n✅ Analysis complete! Check the 'graphs' folder for visualizations.")

    except Exception as e:
        print(f"❌ Error during analysis: {e}")
        raise


if __name__ == "__main__":
    main()
