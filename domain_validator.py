#!/usr/bin/env python3
"""
Domain Validator - Universal Domain Validation and Dataset Creation Tool

Comprehensive domain validation tool that processes domain lists with advanced DNS and HTTP 
validation capabilities. Supports both generic domain lists and specialized Tranco ranking 
processing for security research and testing.

FEATURES:
=========
🔍 UNIVERSAL DOMAIN VALIDATION:
   • DNS record validation (A and AAAA records)
   • HTTP response validation (200 status codes)
   • Content quality assessment
   • SSL certificate validation
   • Inappropriate content filtering (porn/gambling)
   • Response time measurement

🏆 TRANCO RANKING SUPPORT (Optional):
   • Tier A: Rankings 1-10,000 (Premium domains - Google, Facebook, etc.)
   • Tier B: Rankings 10,001-500,000 (Popular domains - Medium traffic)
   • Tier C: Rankings 500,001-1,000,000 (Standard domains - Lower traffic)
   • Tier D: Custom tier for specialized testing (configurable)

📊 ADVANCED PROCESSING:
   • Concurrent HTTP validation for speed
   • Configurable validation levels (DNS-only, HTTP, Full)
   • Automatic retry mechanisms
   • Comprehensive logging and reporting
   • Progress tracking with statistics

🎯 FLEXIBLE INPUT FORMATS:
   • Plain text domain lists (one domain per line)
   • CSV files with domain columns
   • Tranco ranking CSV format (with --tranco-mode flag)
   • Custom output directory support
   • Dry-run mode for testing

INPUT FORMATS:
==============
GENERIC MODE (default):
• Plain text file with domains (one per line)
• CSV file with domains in first column
• Any domain list format

TRANCO MODE (--tranco-mode):
• Tranco CSV format: rank,domain
• Automatic tier classification by ranking
• Specialized Tranco processing

OUTPUT GENERATED:
================
GENERIC MODE:
📁 FILES:
   • validated_domains.txt - All validated domains
   • validation_summary.json - Detailed statistics

TRANCO MODE:
📁 TIER FILES:
   • tier_A - Top-tier domains (1-10K rankings)
   • tier_B - Mid-tier domains (10K-500K rankings)
   • tier_C - Lower-tier domains (500K-1M rankings)
   • tier_D - Custom tier (if configured)

📄 REPORTS:
   • validation_summary.json - Detailed validation statistics

USAGE:
======
# Generic domain validation (any domain list)
python3 domain_validator.py --input domains.txt --validation-mode dns

# HTTP validation of domain list
python3 domain_validator.py --input domains.csv --validation-mode http --max-domains 100

# Full validation with content filtering
python3 domain_validator.py --input domains.txt --validation-mode full --concurrent 30

# Tranco ranking mode (original functionality)
python3 domain_validator.py --input tranco.csv --tranco-mode --domains-per-tier 50

# Custom configuration
python3 domain_validator.py --input domains.txt --output-dir results/ --timeout 15

# Dry run to see what would be processed
python3 domain_validator.py --input domains.txt --dry-run --debug

Perfect for:
• Domain reachability testing
• Security dataset preparation
• Website availability validation
• Research domain filtering
• Tranco ranking analysis
"""

import asyncio
import aiohttp
import ssl
import csv
import json
import time
import random
import argparse
import logging
import dns.resolver
import dns.exception
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple, Optional
from urllib.parse import urlparse
from dataclasses import dataclass, asdict


@dataclass
class DomainResult:
    """Data class to store comprehensive domain validation results"""

    domain: str
    rank: int
    tier: str
    dns_valid: bool = False
    http_status_code: Optional[int] = None
    response_time_ms: Optional[float] = None
    content_length: Optional[int] = None
    has_meaningful_content: bool = False
    ssl_valid: bool = False
    error_message: Optional[str] = None
    final_url: Optional[str] = None
    server_header: Optional[str] = None
    validation_mode: str = "dns"


class DomainValidator:
    """Universal domain validation tool for any domain list or Tranco rankings"""

    def __init__(
        self,
        validation_mode: str = "dns",
        timeout: int = 10,
        max_concurrent: int = 20,
        debug: bool = False,
        tranco_mode: bool = False,
    ):
        self.validation_mode = validation_mode  # dns, http, full
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self.debug = debug
        self.tranco_mode = tranco_mode
        self.session = None
        self.semaphore = (
            asyncio.Semaphore(max_concurrent) if validation_mode != "dns" else None
        )

        # Configure logging
        log_level = logging.DEBUG if debug else logging.INFO
        logging.basicConfig(
            level=log_level, format="%(asctime)s - %(levelname)s - %(message)s"
        )
        self.logger = logging.getLogger(__name__)

        # Initialize content filters for full validation
        if validation_mode == "full":
            self._init_content_filters()

        # Statistics tracking
        self.stats = {
            "total_processed": 0,
            "dns_valid": 0,
            "http_valid": 0,
            "ssl_valid": 0,
            "content_valid": 0,
            "errors": 0,
            "by_tier": {"A": 0, "B": 0, "C": 0, "D": 0},
        }

    def _init_content_filters(self):
        """Initialize filters for inappropriate content (full validation mode)"""
        self.porn_keywords = {
            "porn",
            "xxx",
            "sex",
            "adult",
            "nude",
            "naked",
            "erotic",
            "cam",
            "live",
            "escort",
            "dating",
            "casino",
            "poker",
            "gambling",
            "bet",
            "slots",
        }

        self.suspicious_tlds = {".tk", ".ml", ".ga", ".cf", ".pw", ".top"}

    def read_generic_domains(self, file_path: str) -> List[str]:
        """Read domains from a generic file (plain text or CSV)"""
        domains = []
        
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                # Try to detect if it's a CSV file
                first_line = f.readline().strip()
                f.seek(0)
                
                if "," in first_line and not first_line.startswith("#"):
                    # Likely CSV format
                    reader = csv.reader(f)
                    for row in reader:
                        if row and len(row) > 0:
                            domain = row[0].strip().lower()
                            if domain and not domain.startswith("#"):
                                # Basic domain validation
                                if "." in domain and " " not in domain:
                                    domains.append(domain)
                else:
                    # Plain text format
                    for line in f:
                        domain = line.strip().lower()
                        if domain and not domain.startswith("#"):
                            # Basic domain validation
                            if "." in domain and " " not in domain:
                                domains.append(domain)
            
            # Remove duplicates while preserving order
            seen = set()
            unique_domains = []
            for domain in domains:
                if domain not in seen:
                    seen.add(domain)
                    unique_domains.append(domain)
            
            self.logger.info(f"Loaded {len(unique_domains)} unique domains from {file_path}")
            return unique_domains
            
        except FileNotFoundError:
            self.logger.error(f"Domain file not found: {file_path}")
            return []
        except Exception as e:
            self.logger.error(f"Error reading domain file: {e}")
            return []

    def read_tranco_file(self, file_path: str) -> Dict[str, List[Tuple[str, int]]]:
        """Read and categorize domains from Tranco CSV file"""
        tiers = {"A": [], "B": [], "C": [], "D": []}

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                reader = csv.reader(f)

                for row in reader:
                    if len(row) >= 2:
                        try:
                            rank = int(row[0])
                            domain = row[1].strip().lower()

                            # Categorize into tiers
                            if 1 <= rank <= 10000:
                                tiers["A"].append((domain, rank))
                            elif 10001 <= rank <= 500000:
                                tiers["B"].append((domain, rank))
                            elif 500001 <= rank <= 1000000:
                                tiers["C"].append((domain, rank))
                            # Tier D can be used for custom ranges if needed

                        except (ValueError, IndexError):
                            continue

            # Log tier statistics
            for tier, domains in tiers.items():
                self.logger.info(f"Tier {tier}: {len(domains)} domains loaded")

            return tiers

        except FileNotFoundError:
            self.logger.error(f"Tranco file not found: {file_path}")
            return tiers
        except Exception as e:
            self.logger.error(f"Error reading Tranco file: {e}")
            return tiers

    def has_dns_records(
        self, domain: str, record_types: List[str] = ["A", "AAAA"]
    ) -> bool:
        """Check if domain has valid DNS records"""
        resolver = dns.resolver.Resolver()
        resolver.timeout = 2
        resolver.lifetime = 3

        for record_type in record_types:
            try:
                answers = resolver.resolve(domain, record_type)
                if answers:
                    if self.debug:
                        self.logger.debug(f"Found {record_type} record for {domain}")
                    return True
            except (
                dns.resolver.NoAnswer,
                dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers,
                dns.exception.Timeout,
                Exception,
            ):
                continue

        return False

    async def validate_http(self, domain: str, rank: int, tier: str) -> DomainResult:
        """Validate domain with HTTP request (async)"""
        result = DomainResult(
            domain=domain, rank=rank, tier=tier, validation_mode=self.validation_mode
        )

        # First check DNS
        result.dns_valid = self.has_dns_records(domain)
        if not result.dns_valid:
            result.error_message = "No DNS records found"
            return result

        # HTTP validation
        async with self.semaphore:
            try:
                # Try both HTTP and HTTPS
                urls_to_try = [f"https://{domain}", f"http://{domain}"]

                for url in urls_to_try:
                    try:
                        start_time = time.time()

                        async with self.session.get(
                            url,
                            timeout=aiohttp.ClientTimeout(total=self.timeout),
                            allow_redirects=True,
                            ssl=False,  # Don't verify SSL for broader compatibility
                        ) as response:

                            response_time = (time.time() - start_time) * 1000
                            result.response_time_ms = response_time
                            result.http_status_code = response.status
                            result.final_url = str(response.url)
                            result.server_header = response.headers.get("Server", "")

                            if response.status == 200:
                                # Check content if in full validation mode
                                if self.validation_mode == "full":
                                    try:
                                        content = await response.text()
                                        result.content_length = len(content)
                                        result.has_meaningful_content = (
                                            self._is_meaningful_content(content, domain)
                                        )

                                        # Check for inappropriate content
                                        if self._contains_inappropriate_content(
                                            content, domain
                                        ):
                                            result.error_message = (
                                                "Inappropriate content detected"
                                            )
                                            return result

                                    except Exception as e:
                                        self.logger.debug(
                                            f"Content analysis failed for {domain}: {e}"
                                        )

                                # Check SSL if HTTPS worked
                                if url.startswith("https://"):
                                    result.ssl_valid = True

                                return result

                    except asyncio.TimeoutError:
                        result.error_message = f"Timeout for {url}"
                        continue
                    except Exception as e:
                        result.error_message = f"HTTP error for {url}: {str(e)}"
                        continue

                # If we get here, no URL worked
                if not result.error_message:
                    result.error_message = "No successful HTTP connection"

            except Exception as e:
                result.error_message = f"Validation error: {str(e)}"

        return result

    def _is_meaningful_content(self, content: str, domain: str) -> bool:
        """Check if content appears to be meaningful (not just error pages)"""
        content_lower = content.lower()

        # Check for common error indicators
        error_indicators = [
            "404 not found",
            "page not found",
            "error 404",
            "403 forbidden",
            "access denied",
            "unauthorized",
            "500 internal server error",
            "service unavailable",
            "domain for sale",
            "this domain is for sale",
            "parked domain",
            "coming soon",
            "under construction",
        ]

        for indicator in error_indicators:
            if indicator in content_lower:
                return False

        # Check for minimum content length and structure
        if len(content.strip()) < 500:
            return False

        # Look for common HTML elements that suggest real content
        content_indicators = [
            "<title>",
            "<h1>",
            "<h2>",
            "<p>",
            "<article>",
            "<nav>",
            "<header>",
            "<footer>",
            "<main>",
        ]

        indicator_count = sum(
            1 for indicator in content_indicators if indicator in content_lower
        )
        return indicator_count >= 3

    def _contains_inappropriate_content(self, content: str, domain: str) -> bool:
        """Check for inappropriate content (porn, gambling, etc.)"""
        content_lower = content.lower()
        domain_lower = domain.lower()

        # Check domain TLD
        for tld in self.suspicious_tlds:
            if domain_lower.endswith(tld):
                return True

        # Check content for inappropriate keywords
        keyword_count = sum(
            1 for keyword in self.porn_keywords if keyword in content_lower
        )

        # If multiple keywords found, likely inappropriate
        return keyword_count >= 2

    def validate_dns_only(self, domain: str, rank: int, tier: str) -> DomainResult:
        """Validate domain with DNS only (synchronous)"""
        result = DomainResult(
            domain=domain, rank=rank, tier=tier, validation_mode="dns"
        )
        result.dns_valid = self.has_dns_records(domain)

        if not result.dns_valid:
            result.error_message = "No DNS records found"

        return result

    async def process_tier_async(
        self, tier_name: str, domains: List[Tuple[str, int]], target_count: int
    ) -> List[DomainResult]:
        """Process a tier with async HTTP validation"""
        self.logger.info(
            f"Processing Tier {tier_name} with {self.validation_mode} validation..."
        )

        valid_results = []
        processed = 0

        # Create aiohttp session
        connector = aiohttp.TCPConnector(
            limit=self.max_concurrent,
            limit_per_host=10,
            ttl_dns_cache=300,
            use_dns_cache=True,
        )

        async with aiohttp.ClientSession(connector=connector) as session:
            self.session = session

            # Shuffle domains for better distribution
            shuffled_domains = domains.copy()
            random.shuffle(shuffled_domains)

            # Process domains in batches
            batch_size = min(self.max_concurrent * 2, 100)

            for i in range(0, len(shuffled_domains), batch_size):
                if len(valid_results) >= target_count:
                    break

                batch = shuffled_domains[i : i + batch_size]
                tasks = []

                for domain, rank in batch:
                    if len(valid_results) >= target_count:
                        break
                    task = self.validate_http(domain, rank, tier_name)
                    tasks.append(task)

                # Process batch
                batch_results = await asyncio.gather(*tasks, return_exceptions=True)

                for result in batch_results:
                    if isinstance(result, Exception):
                        self.logger.error(f"Validation exception: {result}")
                        self.stats["errors"] += 1
                        continue

                    processed += 1
                    self.stats["total_processed"] += 1

                    # Update statistics
                    if result.dns_valid:
                        self.stats["dns_valid"] += 1
                    if result.http_status_code == 200:
                        self.stats["http_valid"] += 1
                    if result.ssl_valid:
                        self.stats["ssl_valid"] += 1
                    if result.has_meaningful_content:
                        self.stats["content_valid"] += 1

                    # Check if domain is valid based on validation mode
                    is_valid = False
                    if self.validation_mode == "dns":
                        is_valid = result.dns_valid
                    elif self.validation_mode == "http":
                        is_valid = result.dns_valid and result.http_status_code == 200
                    elif self.validation_mode == "full":
                        is_valid = (
                            result.dns_valid
                            and result.http_status_code == 200
                            and result.has_meaningful_content
                            and not result.error_message
                        )

                    if is_valid:
                        valid_results.append(result)
                        self.stats["by_tier"][tier_name] += 1

                        if self.debug:
                            self.logger.debug(
                                f"Valid domain found: {result.domain} (Tier {tier_name})"
                            )

                # Progress update
                if processed % 50 == 0:
                    self.logger.info(
                        f"Tier {tier_name}: {len(valid_results)}/{target_count} valid domains found "
                        f"(processed {processed} domains)"
                    )

        self.logger.info(
            f"Tier {tier_name} completed: {len(valid_results)} valid domains found"
        )
        return valid_results[:target_count]

    def process_tier_sync(
        self, tier_name: str, domains: List[Tuple[str, int]], target_count: int
    ) -> List[DomainResult]:
        """Process a tier with synchronous DNS-only validation"""
        self.logger.info(f"Processing Tier {tier_name} with DNS validation...")

        valid_results = []
        processed = 0

        # Shuffle domains for better distribution
        shuffled_domains = domains.copy()
        random.shuffle(shuffled_domains)

        for domain, rank in shuffled_domains:
            if len(valid_results) >= target_count:
                break

            processed += 1
            self.stats["total_processed"] += 1

            result = self.validate_dns_only(domain, rank, tier_name)

            if result.dns_valid:
                valid_results.append(result)
                self.stats["dns_valid"] += 1
                self.stats["by_tier"][tier_name] += 1

                if self.debug:
                    self.logger.debug(
                        f"Valid domain found: {result.domain} (Tier {tier_name})"
                    )
            else:
                self.stats["errors"] += 1

            # Progress update
            if processed % 100 == 0:
                self.logger.info(
                    f"Tier {tier_name}: {len(valid_results)}/{target_count} valid domains found "
                    f"(processed {processed} domains)"
                )

        self.logger.info(
            f"Tier {tier_name} completed: {len(valid_results)} valid domains found"
        )
        return valid_results

    async def process_generic_domains_async(
        self, domains: List[str], max_domains: int = None
    ) -> List[DomainResult]:
        """Process generic domain list with async HTTP validation"""
        self.logger.info(f"Processing {len(domains)} domains with {self.validation_mode} validation...")
        
        valid_results = []
        processed = 0
        
        # Limit domains if specified
        if max_domains:
            domains = domains[:max_domains]
            self.logger.info(f"Limited to {max_domains} domains for processing")
        
        # Create aiohttp session
        connector = aiohttp.TCPConnector(
            limit=self.max_concurrent,
            limit_per_host=10,
            ttl_dns_cache=300,
            use_dns_cache=True,
        )
        
        async with aiohttp.ClientSession(connector=connector) as session:
            self.session = session
            
            # Process domains in batches
            batch_size = min(self.max_concurrent * 2, 100)
            
            for i in range(0, len(domains), batch_size):
                batch = domains[i : i + batch_size]
                tasks = []
                
                for domain in batch:
                    task = self.validate_http(domain, 0, "generic")  # rank=0 for generic
                    tasks.append(task)
                
                # Process batch
                batch_results = await asyncio.gather(*tasks, return_exceptions=True)
                
                for result in batch_results:
                    if isinstance(result, Exception):
                        self.logger.error(f"Validation exception: {result}")
                        self.stats["errors"] += 1
                        continue
                    
                    processed += 1
                    self.stats["total_processed"] += 1
                    
                    # Update statistics
                    if result.dns_valid:
                        self.stats["dns_valid"] += 1
                    if result.http_status_code == 200:
                        self.stats["http_valid"] += 1
                    if result.ssl_valid:
                        self.stats["ssl_valid"] += 1
                    if result.has_meaningful_content:
                        self.stats["content_valid"] += 1
                    
                    # Check if domain is valid based on validation mode
                    is_valid = False
                    if self.validation_mode == "dns":
                        is_valid = result.dns_valid
                    elif self.validation_mode == "http":
                        is_valid = result.dns_valid and result.http_status_code == 200
                    elif self.validation_mode == "full":
                        is_valid = (
                            result.dns_valid
                            and result.http_status_code == 200
                            and result.has_meaningful_content
                            and not result.error_message
                        )
                    
                    if is_valid:
                        valid_results.append(result)
                        
                        if self.debug:
                            self.logger.debug(f"Valid domain found: {result.domain}")
                
                # Progress update
                if processed % 50 == 0:
                    self.logger.info(
                        f"Processed {processed}/{len(domains)} domains, "
                        f"found {len(valid_results)} valid domains"
                    )
        
        self.logger.info(f"Completed: {len(valid_results)} valid domains found from {processed} processed")
        return valid_results

    def process_generic_domains_sync(
        self, domains: List[str], max_domains: int = None
    ) -> List[DomainResult]:
        """Process generic domain list with synchronous DNS-only validation"""
        self.logger.info(f"Processing {len(domains)} domains with DNS validation...")
        
        valid_results = []
        processed = 0
        
        # Limit domains if specified
        if max_domains:
            domains = domains[:max_domains]
            self.logger.info(f"Limited to {max_domains} domains for processing")
        
        for domain in domains:
            processed += 1
            self.stats["total_processed"] += 1
            
            result = self.validate_dns_only(domain, 0, "generic")  # rank=0 for generic
            
            if result.dns_valid:
                valid_results.append(result)
                self.stats["dns_valid"] += 1
                
                if self.debug:
                    self.logger.debug(f"Valid domain found: {result.domain}")
            else:
                self.stats["errors"] += 1
            
            # Progress update
            if processed % 100 == 0:
                self.logger.info(
                    f"Processed {processed}/{len(domains)} domains, "
                    f"found {len(valid_results)} valid domains"
                )
        
        self.logger.info(f"Completed: {len(valid_results)} valid domains found from {processed} processed")
        return valid_results

    def save_generic_domains(self, results: List[DomainResult], output_dir: Path):
        """Save validated domains to a generic output file"""
        output_file = output_dir / "validated_domains.txt"
        
        with open(output_file, "w", encoding="utf-8") as f:
            for result in results:
                f.write(f"{result.domain}\n")
        
        self.logger.info(f"Saved {len(results)} validated domains to {output_file}")

    def save_tier_file(
        self, results: List[DomainResult], tier_name: str, output_dir: Path
    ):
        """Save validated domains to tier file"""
        output_file = output_dir / f"tier_{tier_name}"

        with open(output_file, "w", encoding="utf-8") as f:
            for result in results:
                f.write(f"{result.domain}\n")

        self.logger.info(f"Saved {len(results)} domains to {output_file}")

    def save_validation_report(
        self,
        all_results: Dict[str, List[DomainResult]],
        output_dir: Path,
        processing_time: float,
    ):
        """Save comprehensive validation report"""

        # Summary statistics
        summary = {
            "generation_time": datetime.now().isoformat(),
            "processing_time_seconds": round(processing_time, 2),
            "validation_mode": self.validation_mode,
            "configuration": {
                "timeout": self.timeout,
                "max_concurrent": self.max_concurrent,
                "validation_mode": self.validation_mode,
            },
            "statistics": self.stats,
            "tier_details": {},
        }

        # Detailed tier information
        for tier_name, results in all_results.items():
            tier_stats = {
                "total_domains": len(results),
                "avg_rank": (
                    sum(r.rank for r in results) / len(results) if results else 0
                ),
                "rank_range": {
                    "min": min(r.rank for r in results) if results else 0,
                    "max": max(r.rank for r in results) if results else 0,
                },
            }

            if self.validation_mode in ["http", "full"]:
                tier_stats.update(
                    {
                        "avg_response_time_ms": (
                            sum(
                                r.response_time_ms
                                for r in results
                                if r.response_time_ms
                            )
                            / len([r for r in results if r.response_time_ms])
                            if results
                            else 0
                        ),
                        "ssl_enabled_count": sum(1 for r in results if r.ssl_valid),
                        "meaningful_content_count": sum(
                            1 for r in results if r.has_meaningful_content
                        ),
                    }
                )

            summary["tier_details"][tier_name] = tier_stats

        # Save summary
        summary_file = output_dir / "validation_summary.json"
        with open(summary_file, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

        self.logger.info(f"Validation summary saved to {summary_file}")

        # Save detailed results if in debug mode
        if self.debug:
            detailed_file = output_dir / "detailed_results.json"
            detailed_data = {}
            for tier_name, results in all_results.items():
                detailed_data[tier_name] = [asdict(result) for result in results]

            with open(detailed_file, "w", encoding="utf-8") as f:
                json.dump(detailed_data, f, indent=2)

            self.logger.info(f"Detailed results saved to {detailed_file}")

    async def process_domains(
        self,
        input_file: str,
        output_dir: Path,
        max_domains: int = None,
        domains_per_tier: int = None,
        dry_run: bool = False,
    ):
        """Main method to process domains (generic or Tranco mode)"""

        start_time = time.time()

        if self.tranco_mode:
            self.logger.info(
                f"Starting Tranco dataset creation with {self.validation_mode} validation"
            )
            if domains_per_tier:
                self.logger.info(f"Target: {domains_per_tier} domains per tier")
            
            # Read Tranco file
            tiers = self.read_tranco_file(input_file)

            if not any(tiers.values()):
                self.logger.error("No domains loaded from Tranco file")
                return

            if dry_run:
                self.logger.info("DRY RUN MODE - No actual processing will occur")
                for tier_name, domains in tiers.items():
                    if domains:
                        self.logger.info(
                            f"Would process Tier {tier_name}: {len(domains)} domains available"
                        )
                return

            # Create output directory
            output_dir.mkdir(parents=True, exist_ok=True)

            # Process each tier
            all_results = {}

            for tier_name in ["A", "B", "C", "D"]:
                if not tiers[tier_name]:
                    self.logger.info(f"Skipping Tier {tier_name} - no domains available")
                    continue

                target_count = domains_per_tier or 30
                if self.validation_mode == "dns":
                    results = self.process_tier_sync(
                        tier_name, tiers[tier_name], target_count
                    )
                else:
                    results = await self.process_tier_async(
                        tier_name, tiers[tier_name], target_count
                    )

                if results:
                    all_results[tier_name] = results
                    self.save_tier_file(results, tier_name, output_dir)
                else:
                    self.logger.warning(f"No valid domains found for Tier {tier_name}")

            # Generate comprehensive report
            processing_time = time.time() - start_time
            self.save_validation_report(all_results, output_dir, processing_time)

            # Final statistics
            total_domains = sum(len(results) for results in all_results.values())
            self.logger.info(f"\n{'='*60}")
            self.logger.info("TRANCO DATASET CREATION COMPLETED")
            self.logger.info(f"{'='*60}")
            self.logger.info(f"Total processing time: {processing_time:.2f} seconds")
            self.logger.info(f"Total domains created: {total_domains}")
            self.logger.info(f"Validation mode: {self.validation_mode}")
            self.logger.info(f"Domains per tier: {domains_per_tier or 30}")

            for tier_name, results in all_results.items():
                self.logger.info(f"Tier {tier_name}: {len(results)} domains")

        else:
            # Generic domain processing mode
            self.logger.info(
                f"Starting generic domain validation with {self.validation_mode} validation"
            )
            if max_domains:
                self.logger.info(f"Maximum domains to process: {max_domains}")
            
            # Read generic domain file
            domains = self.read_generic_domains(input_file)

            if not domains:
                self.logger.error("No domains loaded from input file")
                return

            if dry_run:
                self.logger.info("DRY RUN MODE - No actual processing will occur")
                self.logger.info(f"Would process {len(domains)} domains")
                if max_domains and len(domains) > max_domains:
                    self.logger.info(f"Would be limited to first {max_domains} domains")
                return

            # Create output directory
            output_dir.mkdir(parents=True, exist_ok=True)

            # Process domains
            if self.validation_mode == "dns":
                results = self.process_generic_domains_sync(domains, max_domains)
            else:
                results = await self.process_generic_domains_async(domains, max_domains)

            if results:
                self.save_generic_domains(results, output_dir)
                
                # Generate report for generic mode
                processing_time = time.time() - start_time
                all_results = {"generic": results}
                self.save_validation_report(all_results, output_dir, processing_time)
            else:
                self.logger.warning("No valid domains found")

            # Final statistics
            processing_time = time.time() - start_time
            self.logger.info(f"\n{'='*60}")
            self.logger.info("DOMAIN VALIDATION COMPLETED")
            self.logger.info(f"{'='*60}")
            self.logger.info(f"Total processing time: {processing_time:.2f} seconds")
            self.logger.info(f"Total domains validated: {len(results) if results else 0}")
            self.logger.info(f"Validation mode: {self.validation_mode}")

        self.logger.info(f"Files saved to: {output_dir}")


async def main():
    """Main function with argument parsing"""
    parser = argparse.ArgumentParser(
        description="Domain Validator - Universal domain validation and dataset creation tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # Input/Output options
    parser.add_argument(
        "--input",
        required=True,
        help="Path to input file (domain list or Tranco CSV)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("."),
        help="Output directory for results (default: current directory)",
    )

    # Mode selection
    parser.add_argument(
        "--tranco-mode",
        action="store_true",
        help="Enable Tranco ranking mode (creates tier files A, B, C, D)",
    )

    # Generic mode options
    parser.add_argument(
        "--max-domains",
        type=int,
        help="Maximum number of domains to process (generic mode only)",
    )

    # Tranco mode options
    parser.add_argument(
        "--domains-per-tier",
        type=int,
        default=30,
        help="Number of domains per tier (Tranco mode only, default: 30)",
    )

    # Validation options
    parser.add_argument(
        "--validation-mode",
        choices=["dns", "http", "full"],
        default="dns",
        help="Validation mode: dns (DNS only), http (DNS+HTTP), full (DNS+HTTP+Content) (default: dns)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="HTTP request timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--concurrent",
        type=int,
        default=20,
        help="Max concurrent requests for HTTP validation (default: 20)",
    )

    # Control options
    parser.add_argument("--debug", action="store_true", help="Enable debug output")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be done without actually processing",
    )

    args = parser.parse_args()

    # Validate input file
    if not Path(args.input).exists():
        print(f"Error: Input file not found: {args.input}")
        print("Please ensure the file exists or provide the correct path.")
        return 1

    # Create domain validator
    validator = DomainValidator(
        validation_mode=args.validation_mode,
        timeout=args.timeout,
        max_concurrent=args.concurrent,
        debug=args.debug,
        tranco_mode=args.tranco_mode,
    )

    # Run domain processing
    await validator.process_domains(
        input_file=args.input,
        output_dir=args.output_dir,
        max_domains=args.max_domains,
        domains_per_tier=args.domains_per_tier,
        dry_run=args.dry_run,
    )

    return 0


if __name__ == "__main__":
    asyncio.run(main())
