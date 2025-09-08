#!/usr/bin/env python3
"""
Unified Domain Tester

Comprehensive testing script that evaluates domains against multiple security detection systems
(Scamy, Google Safe Browsing, VirusTotal) and saves results in a unified CSV format.

FEATURES:
=========
🔍 MULTI-SYSTEM TESTING:
   • Scamy API integration with full metrics
   • Google Safe Browsing API testing
   • VirusTotal API with rate limiting
   • Unified result collection and analysis

📊 INTELLIGENT FILE MANAGEMENT:
   • Automatic result file naming based on input files
   • CSV format compatible with existing analysis tools
   • Incremental updates (adds columns if file exists)
   • Standardized output format

🎯 FLEXIBLE TESTING:
   • Tier-based testing (tier_A, tier_B, tier_C, tier_D)
   • Custom domain file support
   • Malicious domain testing
   • Configurable API endpoints and timing

OUTPUT FORMAT:
=============
CSV columns: Domain, Real_Classification, Scamy_Classification, Google_Classification, VirusTotal_Classification

USAGE:
======
# Test specific tier
python3 unified_domain_tester.py --tier A

# Test multiple tiers
python3 unified_domain_tester.py --tiers A B C

# Test custom domain file
python3 unified_domain_tester.py --file custom_domains.txt --label legitimate

# Custom configuration
python3 unified_domain_tester.py --tier A --delay 2.0 --vt-delay 15.0
"""

import csv
import json
import time
import random
import argparse
import requests
from pathlib import Path
from typing import List, Dict, Optional
from datetime import datetime

# Import existing testers
try:
    from google_safe_browsing_tester import GoogleSafeBrowsingTester
    from virustotal_tester import VirusTotalTester
except ImportError:
    print("Warning: Google Safe Browsing or VirusTotal tester modules not found")
    GoogleSafeBrowsingTester = None
    VirusTotalTester = None


class UnifiedDomainTester:
    """Unified tester for multiple security detection systems."""

    def __init__(
        self,
        scamy_host: str = "replace_with_actual_host",
        scamy_port: int = "replace_with_actual_port",
        scamy_delay: float = 1.0,
        vt_delay: float = 15.0,
    ):
        """Initialize the unified tester."""
        # Scamy configuration
        self.scamy_host = scamy_host
        self.scamy_port = scamy_port
        self.scamy_delay = scamy_delay
        self.scamy_base_url = f"http://{scamy_host}:{scamy_port}"

        # VirusTotal configuration
        self.vt_delay = vt_delay

        # API keys (replace with your actual keys)
        google_api_key = ""
        vt_api_key = ""

        # Initialize testers
        self.google_tester = (
            GoogleSafeBrowsingTester(google_api_key)
            if GoogleSafeBrowsingTester
            else None
        )
        self.vt_tester = VirusTotalTester(vt_api_key) if VirusTotalTester else None

        self.results = []

    def load_domains_from_file(self, file_path: str) -> List[str]:
        """Load domains from a text file."""
        try:
            with open(file_path, "r") as f:
                domains = [line.strip() for line in f if line.strip()]
            print(f"✓ Loaded {len(domains)} domains from {file_path}")
            return domains
        except FileNotFoundError:
            print(f"❌ File not found: {file_path}")
            return []
        except Exception as e:
            print(f"❌ Error loading {file_path}: {e}")
            return []

    def test_scamy(self, domain: str) -> str:
        """Test domain with Scamy API."""
        url = f"{self.scamy_base_url}/calculate_score"
        payload = {"domain": domain}

        try:
            response = requests.post(url, json=payload, timeout=30)
            if response.status_code == 200:
                data = response.json()
                score = data.get("score", 0)
                status = data.get("legitimacy_status", "")

                # Classify based on score
                if score <= 1:
                    return "legitimate"
                elif score >= 3:
                    return "malicious"
                else:
                    return "suspicious"
            else:
                return "error"
        except Exception as e:
            print(f"   Scamy error for {domain}: {e}")
            return "error"

    def test_google(self, domain: str) -> str:
        """Test domain with Google Safe Browsing."""
        if not self.google_tester:
            return "unavailable"

        try:
            result = self.google_tester.check_domain(domain)
            # Google returns True if domain is safe, False if malicious
            return "legitimate" if result else "malicious"
        except Exception as e:
            print(f"   Google error for {domain}: {e}")
            return "error"

    def test_virustotal(self, domain: str) -> str:
        """Test domain with VirusTotal."""
        if not self.vt_tester:
            return "unavailable"

        try:
            result = self.vt_tester.check_domain(domain)
            return "malicious" if result else "legitimate"
        except Exception as e:
            print(f"   VirusTotal error for {domain}: {e}")
            return "error"

    def test_domain_all_systems(self, domain: str, expected_label: str) -> Dict:
        """Test a domain against all systems."""
        print(f"Testing: {domain}")

        # Test Scamy
        scamy_result = self.test_scamy(domain)
        print(f"   Scamy: {scamy_result}")
        time.sleep(self.scamy_delay)

        # Test Google Safe Browsing
        google_result = self.test_google(domain)
        print(f"   Google: {google_result}")

        # Test VirusTotal (with longer delay)
        print(f"   Waiting {self.vt_delay}s for VirusTotal...")
        time.sleep(self.vt_delay)
        vt_result = self.test_virustotal(domain)
        print(f"   VirusTotal: {vt_result}")

        return {
            "domain": domain,
            "real_classification": expected_label,
            "scamy_classification": scamy_result,
            "google_classification": google_result,
            "virustotal_classification": vt_result,
        }

    def test_domains_from_file(
        self, file_path: str, expected_label: str = "legitimate"
    ):
        """Test all domains from a file."""
        domains = self.load_domains_from_file(file_path)
        if not domains:
            return

        print(f"\n🚀 Testing {len(domains)} domains from {file_path}")
        print(f"Expected classification: {expected_label}")
        print(f"Scamy API: {self.scamy_base_url}")
        print(f"Delays: Scamy={self.scamy_delay}s, VirusTotal={self.vt_delay}s")
        print("-" * 60)

        for i, domain in enumerate(domains, 1):
            print(f"\n[{i}/{len(domains)}] ", end="")
            result = self.test_domain_all_systems(domain, expected_label)
            self.results.append(result)

    def test_tier(self, tier: str):
        """Test a specific tier."""
        tier_file = f"tier_{tier}"
        if Path(tier_file).exists():
            self.test_domains_from_file(tier_file, "legitimate")
        else:
            print(f"❌ Tier file not found: {tier_file}")

    def test_multiple_tiers(self, tiers: List[str]):
        """Test multiple tiers."""
        for tier in tiers:
            print(f"\n{'='*60}")
            print(f"TESTING TIER {tier}")
            print(f"{'='*60}")
            self.test_tier(tier)

    def find_available_files(self) -> Dict[str, List[str]]:
        """Find all available domain files for testing."""
        files = {"legitimate_tiers": [], "malicious_files": []}

        # Look for tier files
        for tier in ["A", "B", "C", "D"]:
            tier_file = f"tier_{tier}"
            if Path(tier_file).exists():
                files["legitimate_tiers"].append(tier)

        # Look for malicious domain files
        malicious_patterns = [
            "well_known_malicious.txt",
            "niche_malicious.txt",
            "malicious_websites",
            "malicious_domains.txt",
        ]

        for pattern in malicious_patterns:
            if Path(pattern).exists():
                files["malicious_files"].append(pattern)

        return files

    def test_all_available(self):
        """Test all available domain files (tiers + malicious)."""
        files = self.find_available_files()

        print(f"\n🔍 DISCOVERING AVAILABLE FILES...")
        print(f"Legitimate tiers found: {files['legitimate_tiers']}")
        print(f"Malicious files found: {files['malicious_files']}")

        if not files["legitimate_tiers"] and not files["malicious_files"]:
            print("❌ No domain files found for testing")
            return

        total_files = len(files["legitimate_tiers"]) + len(files["malicious_files"])
        print(f"\n🚀 COMPREHENSIVE TESTING - {total_files} file(s) detected")
        print("=" * 80)

        # Test legitimate tiers
        for tier in files["legitimate_tiers"]:
            print(f"\n{'='*60}")
            print(f"TESTING TIER {tier} (LEGITIMATE DOMAINS)")
            print(f"{'='*60}")
            self.test_tier(tier)

        # Test malicious files
        for mal_file in files["malicious_files"]:
            print(f"\n{'='*60}")
            print(f"TESTING {mal_file.upper()} (MALICIOUS DOMAINS)")
            print(f"{'='*60}")
            self.test_domains_from_file(mal_file, "malicious")

    def generate_comprehensive_output(self, base_filename: str = None):
        """Generate comprehensive output with all results."""
        if not self.results:
            print("❌ No results to save")
            return

        # Create Results directory if it doesn't exist
        results_dir = Path("Results")
        results_dir.mkdir(exist_ok=True)

        if not base_filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            base_filename = f"comprehensive_test_results_{timestamp}"

        # Save main CSV
        csv_file = results_dir / f"{base_filename}.csv"
        self.save_results(str(csv_file))

        # Generate summary report
        report_file = results_dir / f"{base_filename}_summary.txt"
        self.generate_summary_report(str(report_file))

        print(f"\n📁 COMPREHENSIVE OUTPUT GENERATED:")
        print(f"   📊 Detailed results: {csv_file}")
        print(f"   📄 Summary report: {report_file}")

    def generate_summary_report(self, report_file: str):
        """Generate a detailed summary report."""
        if not self.results:
            return

        # Separate results by domain type
        legitimate_results = [
            r for r in self.results if r["real_classification"] == "legitimate"
        ]
        malicious_results = [
            r for r in self.results if r["real_classification"] == "malicious"
        ]

        # Calculate metrics
        def calculate_metrics(results, expected_label):
            if not results:
                return {"total": 0, "scamy": 0, "google": 0, "virustotal": 0}

            total = len(results)
            scamy_correct = sum(
                1 for r in results if r["scamy_classification"] == expected_label
            )
            google_correct = sum(
                1 for r in results if r["google_classification"] == expected_label
            )
            vt_correct = sum(
                1 for r in results if r["virustotal_classification"] == expected_label
            )

            return {
                "total": total,
                "scamy": scamy_correct,
                "google": google_correct,
                "virustotal": vt_correct,
                "scamy_acc": scamy_correct / total * 100 if total > 0 else 0,
                "google_acc": google_correct / total * 100 if total > 0 else 0,
                "vt_acc": vt_correct / total * 100 if total > 0 else 0,
            }

        legit_metrics = calculate_metrics(legitimate_results, "legitimate")
        mal_metrics = calculate_metrics(malicious_results, "malicious")

        # Generate report
        report_lines = []
        report_lines.append("=" * 80)
        report_lines.append("COMPREHENSIVE DOMAIN SECURITY TESTING REPORT")
        report_lines.append("=" * 80)
        report_lines.append(
            f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        )
        report_lines.append(f"Total domains tested: {len(self.results)}")
        report_lines.append("")

        # Overall statistics
        total = len(self.results)
        if total > 0:
            overall_scamy = sum(
                1
                for r in self.results
                if r["scamy_classification"] == r["real_classification"]
            )
            overall_google = sum(
                1
                for r in self.results
                if r["google_classification"] == r["real_classification"]
            )
            overall_vt = sum(
                1
                for r in self.results
                if r["virustotal_classification"] == r["real_classification"]
            )

            report_lines.append("📊 OVERALL ACCURACY:")
            report_lines.append(
                f"   Scamy:        {overall_scamy}/{total} ({overall_scamy/total*100:.1f}%)"
            )
            report_lines.append(
                f"   Google:       {overall_google}/{total} ({overall_google/total*100:.1f}%)"
            )
            report_lines.append(
                f"   VirusTotal:   {overall_vt}/{total} ({overall_vt/total*100:.1f}%)"
            )
            report_lines.append("")

        # Legitimate domains breakdown
        if legit_metrics["total"] > 0:
            report_lines.append("🟢 LEGITIMATE DOMAINS:")
            report_lines.append(f"   Total tested: {legit_metrics['total']}")
            report_lines.append(
                f"   Scamy:        {legit_metrics['scamy']}/{legit_metrics['total']} ({legit_metrics['scamy_acc']:.1f}%)"
            )
            report_lines.append(
                f"   Google:       {legit_metrics['google']}/{legit_metrics['total']} ({legit_metrics['google_acc']:.1f}%)"
            )
            report_lines.append(
                f"   VirusTotal:   {legit_metrics['virustotal']}/{legit_metrics['total']} ({legit_metrics['vt_acc']:.1f}%)"
            )
            report_lines.append("")

        # Malicious domains breakdown
        if mal_metrics["total"] > 0:
            report_lines.append("🔴 MALICIOUS DOMAINS:")
            report_lines.append(f"   Total tested: {mal_metrics['total']}")
            report_lines.append(
                f"   Scamy:        {mal_metrics['scamy']}/{mal_metrics['total']} ({mal_metrics['scamy_acc']:.1f}%)"
            )
            report_lines.append(
                f"   Google:       {mal_metrics['google']}/{mal_metrics['total']} ({mal_metrics['google_acc']:.1f}%)"
            )
            report_lines.append(
                f"   VirusTotal:   {mal_metrics['virustotal']}/{mal_metrics['total']} ({mal_metrics['vt_acc']:.1f}%)"
            )
            report_lines.append("")

        # Performance insights
        report_lines.append("🎯 PERFORMANCE INSIGHTS:")
        if total > 0:
            systems = ["Scamy", "Google", "VirusTotal"]
            accuracies = [
                overall_scamy / total * 100,
                overall_google / total * 100,
                overall_vt / total * 100,
            ]
            best_system = systems[accuracies.index(max(accuracies))]
            report_lines.append(
                f"   Best overall performer: {best_system} ({max(accuracies):.1f}%)"
            )

            if legit_metrics["total"] > 0:
                legit_accs = [
                    legit_metrics["scamy_acc"],
                    legit_metrics["google_acc"],
                    legit_metrics["vt_acc"],
                ]
                best_legit = systems[legit_accs.index(max(legit_accs))]
                report_lines.append(
                    f"   Best at legitimate detection: {best_legit} ({max(legit_accs):.1f}%)"
                )

            if mal_metrics["total"] > 0:
                mal_accs = [
                    mal_metrics["scamy_acc"],
                    mal_metrics["google_acc"],
                    mal_metrics["vt_acc"],
                ]
                best_mal = systems[mal_accs.index(max(mal_accs))]
                report_lines.append(
                    f"   Best at malicious detection: {best_mal} ({max(mal_accs):.1f}%)"
                )

        report_lines.append("")
        report_lines.append("=" * 80)

        # Save report
        with open(report_file, "w", encoding="utf-8") as f:
            for line in report_lines:
                f.write(line + "\n")

        # Also print to console
        for line in report_lines:
            print(line)

    def save_results(self, output_file: str = None):
        """Save results to CSV file."""
        if not self.results:
            print("❌ No results to save")
            return

        if not output_file:
            # Generate filename based on first domain's source
            results_dir = Path("Results")
            results_dir.mkdir(exist_ok=True)
            output_file = str(results_dir / "unified_test_results.csv")
        else:
            # Ensure output file is in Results directory
            output_path = Path(output_file)
            if output_path.parent.name != "Results":
                results_dir = Path("Results")
                results_dir.mkdir(exist_ok=True)
                output_file = str(results_dir / output_path.name)

        # Check if file exists to determine if we need headers
        file_exists = Path(output_file).exists()

        with open(output_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)

            # Write header
            writer.writerow(
                [
                    "Domain",
                    "Real_Classification",
                    "Scamy_Classification",
                    "Google_Classification",
                    "VirusTotal_Classification",
                ]
            )

            # Write results
            for result in self.results:
                writer.writerow(
                    [
                        result["domain"],
                        result["real_classification"],
                        result["scamy_classification"],
                        result["google_classification"],
                        result["virustotal_classification"],
                    ]
                )

        print(f"\n✅ Results saved to: {output_file}")
        self.print_summary()

    def print_summary(self):
        """Print test summary statistics."""
        if not self.results:
            return

        total = len(self.results)
        scamy_correct = sum(
            1
            for r in self.results
            if r["scamy_classification"] == r["real_classification"]
        )
        google_correct = sum(
            1
            for r in self.results
            if r["google_classification"] == r["real_classification"]
        )
        vt_correct = sum(
            1
            for r in self.results
            if r["virustotal_classification"] == r["real_classification"]
        )

        print(f"\n📊 SUMMARY STATISTICS:")
        print(f"   Total domains tested: {total}")
        print(f"   Scamy accuracy: {scamy_correct}/{total} ({scamy_correct/total:.1%})")
        print(
            f"   Google accuracy: {google_correct}/{total} ({google_correct/total:.1%})"
        )
        print(f"   VirusTotal accuracy: {vt_correct}/{total} ({vt_correct/total:.1%})")


def main():
    """Main function."""
    parser = argparse.ArgumentParser(
        description="Unified domain testing across multiple security systems"
    )

    # Input options
    parser.add_argument(
        "--tier", choices=["A", "B", "C", "D"], help="Test specific tier"
    )
    parser.add_argument(
        "--tiers", nargs="+", choices=["A", "B", "C", "D"], help="Test multiple tiers"
    )
    parser.add_argument("--file", help="Custom domain file to test")
    parser.add_argument(
        "--label",
        default="legitimate",
        choices=["legitimate", "malicious"],
        help="Expected label for custom file domains",
    )
    parser.add_argument(
        "--test-all",
        action="store_true",
        help="Test all available files (auto-detect tiers + malicious files)",
    )

    # Configuration options
    parser.add_argument("--host", default="localhost", help="Scamy API host")
    parser.add_argument("--port", type=int, default=6001, help="Scamy API port")
    parser.add_argument(
        "--delay", type=float, default=1.0, help="Delay between Scamy requests"
    )
    parser.add_argument(
        "--vt-delay", type=float, default=15.0, help="Delay for VirusTotal requests"
    )
    parser.add_argument("--output", help="Output CSV file name")

    args = parser.parse_args()

    # Validate input
    if not any([args.tier, args.tiers, args.file, args.test_all]):
        print("❌ Please specify --tier, --tiers, --file, or --test-all")
        return

    print("Unified Domain Security Tester")
    print("=" * 40)
    print("Testing against: Scamy, Google Safe Browsing, VirusTotal")
    print()

    # Initialize tester
    tester = UnifiedDomainTester(
        scamy_host=args.host,
        scamy_port=args.port,
        scamy_delay=args.delay,
        vt_delay=args.vt_delay,
    )

    # Create Results directory
    results_dir = Path("Results")
    results_dir.mkdir(exist_ok=True)

    # Run tests
    if args.test_all:
        # Comprehensive testing mode
        tester.test_all_available()
        base_filename = args.output or None
        tester.generate_comprehensive_output(base_filename)
    elif args.file:
        tester.test_domains_from_file(args.file, args.label)
        output_file = args.output or f"result_{Path(args.file).stem}.csv"
        tester.save_results(output_file)
    elif args.tier:
        tester.test_tier(args.tier)
        output_file = args.output or f"result_tier_{args.tier}.csv"
        tester.save_results(output_file)
    elif args.tiers:
        tester.test_multiple_tiers(args.tiers)
        tiers_str = "_".join(args.tiers)
        output_file = args.output or f"result_tiers_{tiers_str}.csv"
        tester.save_results(output_file)

    print(f"\n🏁 Testing completed!")


if __name__ == "__main__":
    main()
