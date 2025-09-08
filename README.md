# Domain Security Benchmark Toolkit

A comprehensive toolkit for evaluating and benchmarking domain security detection systems. This project provides tools for domain validation, security testing across multiple detection systems, and performance analysis with professional visualizations.

![Domain Security Benchmark](Images/vs.png)

## 🎯 Project Overview

The Domain Security Benchmark Toolkit is designed to assess the effectiveness of various domain security detection systems. This comprehensive evaluation framework tests multiple approaches to online threat detection, each representing different philosophies and methodologies:

- **Scamy.io** - AI-driven proprietary detection system specifically developed to spot scams and fraud-related domains, even without malware distribution
- **Google Safe Browsing** - Blocklist-based service integrated into Chrome, Firefox, and other browsers that quietly blocks known malicious sites
- **VirusTotal** - Consensus-driven platform that checks domains against 90+ antivirus engines and reputation services
- **ScamAdviser** - Trust-scoring system using technical checks (WHOIS, server location, domain age) plus user reviews

> **Research Foundation**: This toolkit implements methodologies validated in independent research, including comparative analysis published on the [Scamy.io blog](https://blog.scamy.io/virustotal-vs-google-safe-browsing-vs-scamadviser-vs-scamy-io-which-tool-is-best-for-detecting-online-scams/), demonstrating significant performance differences across detection systems.

## 📁 Project Structure

```
Domain-Security-Benchmark-Toolkit/
├── Dataset/                    # Domain datasets organized by tiers
│   ├── tier_A                 # Top-tier domains (1-10K rankings)
│   ├── tier_B                 # Mid-tier domains (10K-500K rankings)
│   ├── tier_C                 # Lower-tier domains (500K-1M rankings)
│   ├── tier_D                 # Custom tier domains
│   ├── well_known_malicious.txt    # Known malicious domains
│   └── niche_malicious.txt         # Niche malicious domains
├── Results/                    # Test results in CSV format
│   ├── result_tier_A.csv
│   ├── result_tier_B.csv
│   ├── result_tier_C.csv
│   ├── result_tier_D.csv
│   └── result_well_known_malicious.csv
├── Graphs/                     # Generated analysis visualizations
├── Images/                     # Project images and assets
├── Raw Dataset/               # Original raw datasets
│   └── top-1m.csv            # Tranco top 1M domains
├── domain_validator.py        # Domain validation and dataset creation
├── unified_domain_tester.py   # Multi-system security testing
└── performance_visualization_suite_updated.py  # Analysis & visualization
```

## 🛠️ Core Components

### 1. Domain Validator (`domain_validator.py`)
Universal domain validation tool with advanced capabilities:

**Features:**
- 🔍 **Multi-level Validation**: DNS, HTTP, and Full content validation
- 🏆 **Tranco Ranking Support**: Automatic tier classification (A, B, C, D)
- 📊 **Concurrent Processing**: High-performance async validation
- 🎯 **Flexible Input**: Plain text, CSV, and Tranco format support
- 🛡️ **Content Filtering**: Inappropriate content detection
- 📈 **Progress Tracking**: Real-time statistics and reporting

**Usage Examples:**
```bash
# DNS validation of domain list
python3 domain_validator.py --input domains.txt --validation-mode dns

# HTTP validation with content analysis
python3 domain_validator.py --input domains.csv --validation-mode http --max-domains 100

# Full validation with content filtering
python3 domain_validator.py --input domains.txt --validation-mode full --concurrent 30

# Tranco ranking mode (creates tier files)
python3 domain_validator.py --input tranco.csv --tranco-mode --domains-per-tier 50
```

### 2. Unified Domain Tester (`unified_domain_tester.py`)
Comprehensive testing across multiple security detection systems:

**Features:**
- 🔍 **Multi-System Testing**: Scamy, Google Safe Browsing, VirusTotal integration
- 📊 **Intelligent File Management**: Automatic result naming and CSV formatting
- 🎯 **Flexible Testing**: Tier-based and custom domain file support
- 📄 **Unified Results**: Standardized CSV output for analysis
- ⚡ **Rate Limiting**: Configurable delays for API compliance

**Usage Examples:**
```bash
# Test specific tier
python3 unified_domain_tester.py --tier A

# Test multiple tiers
python3 unified_domain_tester.py --tiers A B C

# Test custom domain file
python3 unified_domain_tester.py --file custom_domains.txt --label legitimate

# Comprehensive testing of all available files
python3 unified_domain_tester.py --test-all
```

### 3. Performance Visualization Suite (`performance_visualization_suite_updated.py`)
Advanced analysis and visualization tool:

**Features:**
- 📊 **Comprehensive Metrics**: Accuracy, Precision, Recall, F1-Score, Specificity
- 📈 **Professional Charts**: 9 different visualization types
- 🎯 **User-Friendly Reports**: Non-technical summaries
- 📄 **CSV Exports**: Detailed metrics for further analysis
- 🔍 **Confusion Matrix Analysis**: TP, TN, FP, FN calculations

## 📊 Analysis Results Summary

Based on comprehensive testing across multiple domain security detection systems, this toolkit reveals significant performance differences and trade-offs between various approaches to online threat detection.

### Dataset Composition & Methodology

Following the **Tranco ranking system** methodology to ensure balanced and representative testing:

- **Legitimate Domains**: 400 domains across 4 tiers (A, B, C, D)
  - **Tier A**: 100 top-ranking domains (1-10K rankings) - Major websites like Google, Facebook
  - **Tier B**: 100 mid-tier domains (10K-500K rankings) - Popular but less trafficked sites  
  - **Tier C**: 100 lower-tier domains (500K-1M rankings) - Smaller legitimate businesses
  - **Tier D**: 100 custom tier domains - Hand-selected legitimate smaller-scale services
- **Malicious Domains**: 139 known malicious domains
  - **Well-known malicious**: 39 established phishing sites confirmed by major security vendors
  - **Niche malicious**: 100 lesser-known websites targeting smaller markets

> **Distribution**: 84.8% legitimate, 15.2% malicious - designed to provide sufficient malicious examples while reflecting typical user exposure patterns.

### Detailed Performance Metrics

Based on rigorous testing using True Positives (TP), True Negatives (TN), False Positives (FP), and False Negatives (FN):

| System | Accuracy | Precision | Recall | Specificity | F1-Score | Key Characteristics |
|--------|----------|-----------|--------|-------------|----------|-------------------|
| **Scamy.io** | **94.8%** | 75.0% | **98.3%** | 94.1% | **85.1%** | Aggressive detection, minimal missed threats |
| **VirusTotal** | **94.8%** | **95.2%** | 69.0% | **99.4%** | 80.0% | Balanced approach, high precision |
| **Google Safe Browsing** | 85.3% | **100.0%** | 3.4% | **100.0%** | 6.7% | Ultra-conservative, minimal false positives |
| **ScamAdviser** | N/A* | N/A* | 78.1% | N/A* | N/A* | Good malicious detection, limited testing |

*\*ScamAdviser testing limited to malicious domains due to API restrictions*

### Critical Performance Insights

#### **Detection Philosophy Trade-offs**

Each system represents a different approach to the fundamental security trade-off:

**🛡️ Scamy.io - Maximum Protection Approach**
- **Strength**: Catches 98.3% of malicious domains (only missed 1 out of 58)
- **Trade-off**: 5.9% false positive rate (flagged 18 legitimate sites)
- **Philosophy**: "Better safe than sorry" - prioritizes catching threats over user convenience

**⚖️ VirusTotal - Balanced Consensus**
- **Strength**: High precision (95.2%) with broad engine coverage
- **Trade-off**: Missed 31% of malicious domains (18 out of 58)
- **Philosophy**: Consensus-driven detection across 90+ engines

**🚫 Google Safe Browsing - Ultra-Conservative**
- **Strength**: Zero false positives, seamless user experience
- **Trade-off**: Catastrophic recall (3.4%) - missed 56 out of 58 malicious domains
- **Philosophy**: Only block when absolutely certain

#### **Real-World Impact Analysis**

**Malicious Domain Detection Performance:**
- **Scamy.io**: 57/58 detected (98.3% success rate)
- **VirusTotal**: 40/58 detected (69.0% success rate) 
- **Google Safe Browsing**: 2/58 detected (3.4% success rate)
- **ScamAdviser**: 45/58 detected (78.1% success rate)

**Legitimate Domain Handling:**
- **Google Safe Browsing**: 280/280 correct (100% - zero false positives)
- **VirusTotal**: 277/280 correct (98.9% - 3 false positives)
- **Scamy.io**: 262/280 correct (93.4% - 18 false positives)

### Tier-Based Performance Patterns

Analysis reveals that **domain popularity significantly impacts detection accuracy**:

- **Tier A (Top 10K)**: All systems perform excellently on major websites
- **Tier B-C (Mid/Lower)**: Performance divergence becomes apparent
- **Niche Malicious**: Major gap where traditional systems struggle but AI-driven detection excels


## 📈 Generated Visualizations

The toolkit generates comprehensive visualizations in the `Graphs/` folder:

![Performance Analysis](Graphs/overall_comparison.png)

### Available Charts:
1. **overall_comparison.png** - System accuracy comparison
2. **legitimate_vs_malicious.png** - Detection type breakdown  
3. **tier_breakdown.png** - Performance across domain tiers
4. **performance_summary.png** - Comprehensive dashboard
5. **confusion_matrix.png** - TP/TN/FP/FN heatmaps
6. **metrics_comparison.png** - Precision/Recall/F1 analysis
7. **radar_chart.png** - Multi-dimensional performance radar
8. **user_friendly_malicious_protection.png** - Simple protection effectiveness
9. **simple_threat_detection_summary.png** - Easy-to-understand overview

## 🚀 Getting Started

### Prerequisites
```bash
pip install pandas matplotlib numpy requests aiohttp dnspython
```

### Quick Start
1. **Validate domains and create tiers:**
   ```bash
   python3 domain_validator.py --input Raw\ Dataset/top-1m.csv --tranco-mode --domains-per-tier 100
   ```

2. **Test security systems:**
   ```bash
   python3 unified_domain_tester.py --test-all
   ```

3. **Generate analysis:**
   ```bash
   python3 performance_visualization_suite_updated.py
   ```

## 📋 Configuration

### API Keys Setup
Update the following in `unified_domain_tester.py`:
```python
# API keys (replace with your actual keys)
google_api_key = "YOUR_GOOGLE_SAFE_BROWSING_API_KEY"
vt_api_key = "YOUR_VIRUSTOTAL_API_KEY"
```

### Scamy Configuration
```python
scamy_host = "your_scamy_host"
scamy_port = your_scamy_port
```

## 📊 Output Formats

### CSV Results
```csv
Domain,Real_Classification,Scamy_Classification,VirusTotal_Classification,GoogleSafeBrowsing_Classification
spotify.com,legitimate,legitimate,legitimate,legitimate
malicious-site.com,malicious,malicious,malicious,legitimate
```

### JSON Reports
```json
{
  "generation_time": "2024-01-15T10:30:00",
  "validation_mode": "full",
  "statistics": {
    "total_processed": 539,
    "dns_valid": 539,
    "http_valid": 485,
    "accuracy_rates": {...}
  }
}
```

## 🤝 Contributing

Contributions are welcome! Please feel free to submit pull requests, report issues, or suggest improvements.

## 📄 License

This project is available for research and educational purposes. Please ensure compliance with API terms of service for external services.

## 📚 Research & References

This toolkit implements and validates methodologies from published security research:

- **Scamy.io Research**: [Comparative Analysis of Domain Security Detection Systems](https://blog.scamy.io/virustotal-vs-google-safe-browsing-vs-scamadviser-vs-scamy-io-which-tool-is-best-for-detecting-online-scams/) - Independent evaluation demonstrating significant performance differences across detection platforms
- **Methodology Validation**: Tranco ranking system for representative domain sampling
- **Industry Impact**: Analysis addressing the $1.03 trillion global scam problem

---

**Note**: This toolkit is designed for research and educational purposes. Always ensure compliance with applicable laws and API terms of service when conducting security research.
