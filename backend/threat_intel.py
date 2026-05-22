#!/usr/bin/env python3
"""
Threat Intelligence module for NetWatcher
Handles VirusTotal API queries, DNS reconnaissance, and reputation analysis.
"""

import requests
import dns.resolver
import dns.reversename
import time
import hashlib
import json
import logging
import re
import difflib
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse
import base64

class ThreatIntelligence:
    def __init__(self, config: Dict):
        self.config = config
        self.logger = logging.getLogger(__name__)
        
        # API configurations
        self.virustotal_api_key = config.get('virustotal_api_key', '')
        self.dnsdumpster_api_key = config.get('dnsdumpster_api_key', '')
        
        # Rate limiting
        self.vt_rate_limit = 4  # requests per minute for free tier
        self.last_vt_request = 0
        self.vt_request_times = []
        
        # Caching
        self.dns_cache = {}
        self.reputation_cache = {}
        self.cache_ttl = 3600  # 1 hour
        
        # Phishing detection configuration
        self.suspicious_keywords = config.get('suspicious_keywords', [
            'secure', 'verify', 'urgent', 'suspended', 'click', 'update',
            'confirm', 'account', 'login', 'bank', 'paypal', 'amazon'
        ])
        self.typosquatting_threshold = config.get('typosquatting_threshold', 0.8)
        
        # Legitimate domains for typosquatting detection
        self.legitimate_domains = [
            'google.com', 'facebook.com', 'amazon.com', 'microsoft.com',
            'apple.com', 'netflix.com', 'paypal.com', 'ebay.com',
            'instagram.com', 'twitter.com', 'linkedin.com', 'github.com',
            'stackoverflow.com', 'wikipedia.org', 'reddit.com'
        ]
    
    def analyze_domain(self, domain: str) -> Dict:
        """Comprehensive domain analysis"""
        try:
            self.logger.info(f"Analyzing domain: {domain}")
            
            analysis_result = {
                'domain': domain,
                'timestamp': time.time(),
                'risk_score': 0,
                'confidence': 0.0,
                'threat_types': [],
                'details': {}
            }
            
            # DNS reconnaissance
            dns_info = self.dns_reconnaissance(domain)
            analysis_result['details']['dns'] = dns_info
            
            # VirusTotal lookup
            if self.virustotal_api_key:
                vt_info = self.virustotal_domain_lookup(domain)
                analysis_result['details']['virustotal'] = vt_info
                
                # Update risk score based on VT results
                if vt_info.get('malicious_count', 0) > 0:
                    analysis_result['risk_score'] += 50
                    analysis_result['threat_types'].append('malware')
                    analysis_result['confidence'] += 0.3
            
            # DNSDumpster reconnaissance
            if self.dnsdumpster_api_key:
                dnsdumpster_info = self.dnsdumpster_lookup(domain)
                analysis_result['details']['dnsdumpster'] = dnsdumpster_info
                
                # Analyze DNSDumpster results for threats
                if dnsdumpster_info.get('scanned') and dnsdumpster_info.get('subdomains'):
                    subdomain_count = len(dnsdumpster_info['subdomains'])
                    if subdomain_count > 20:  # Many subdomains could indicate suspicious activity
                        analysis_result['risk_score'] += 10
                        analysis_result['threat_types'].append('excessive_subdomains')
                        analysis_result['confidence'] += 0.1
            
            # Phishing heuristics
            phishing_analysis = self.phishing_heuristics(domain)
            analysis_result['details']['phishing'] = phishing_analysis
            
            if phishing_analysis['is_suspicious']:
                analysis_result['risk_score'] += phishing_analysis['score']
                analysis_result['threat_types'].extend(phishing_analysis['indicators'])
                analysis_result['confidence'] += 0.2
            
            # Domain reputation
            reputation = self.check_domain_reputation(domain, dns_info)
            analysis_result['details']['reputation'] = reputation
            
            if reputation['is_suspicious']:
                analysis_result['risk_score'] += reputation['score']
                analysis_result['threat_types'].extend(reputation['indicators'])
                analysis_result['confidence'] += 0.1
            
            # Normalize confidence (0-1)
            analysis_result['confidence'] = min(analysis_result['confidence'], 1.0)
            
            # Determine overall threat level
            if analysis_result['risk_score'] >= 70:
                analysis_result['threat_level'] = 'HIGH'
            elif analysis_result['risk_score'] >= 40:
                analysis_result['threat_level'] = 'MEDIUM'
            elif analysis_result['risk_score'] >= 20:
                analysis_result['threat_level'] = 'LOW'
            else:
                analysis_result['threat_level'] = 'BENIGN'
            
            return analysis_result
            
        except Exception as e:
            self.logger.error(f"Error analyzing domain {domain}: {e}")
            return {
                'domain': domain,
                'error': str(e),
                'risk_score': 0,
                'confidence': 0.0,
                'threat_level': 'UNKNOWN'
            }
    
    def dns_reconnaissance(self, domain: str) -> Dict:
        """Perform DNS reconnaissance on domain"""
        dns_info = {
            'a_records': [],
            'aaaa_records': [],
            'mx_records': [],
            'txt_records': [],
            'ns_records': [],
            'ptr_records': [],
            'cname_records': [],
            'soa_record': None,
            'creation_date': None,
            'expiration_date': None
        }
        
        try:
            # Check cache first
            cache_key = f"dns_{domain}"
            if cache_key in self.dns_cache:
                cached_result, cache_time = self.dns_cache[cache_key]
                if time.time() - cache_time < self.cache_ttl:
                    return cached_result
            
            # A records
            try:
                answers = dns.resolver.resolve(domain, 'A')
                dns_info['a_records'] = [str(rdata) for rdata in answers]
            except:
                pass
            
            # AAAA records
            try:
                answers = dns.resolver.resolve(domain, 'AAAA')
                dns_info['aaaa_records'] = [str(rdata) for rdata in answers]
            except:
                pass
            
            # MX records
            try:
                answers = dns.resolver.resolve(domain, 'MX')
                mx_records = []
                for rdata in answers:
                    try:
                        # Use getattr with fallback
                        preference = getattr(rdata, 'preference', 0)
                        exchange = getattr(rdata, 'exchange', str(rdata))
                        mx_records.append(f"{preference} {exchange}")
                    except:
                        mx_records.append(str(rdata))
                dns_info['mx_records'] = mx_records
            except:
                pass
            
            # TXT records
            try:
                answers = dns.resolver.resolve(domain, 'TXT')
                dns_info['txt_records'] = [str(rdata) for rdata in answers]
            except:
                pass
            
            # NS records
            try:
                answers = dns.resolver.resolve(domain, 'NS')
                dns_info['ns_records'] = [str(rdata) for rdata in answers]
            except:
                pass
            
            # SOA record
            try:
                answers = dns.resolver.resolve(domain, 'SOA')
                if answers:
                    soa = answers[0]
                    try:
                        dns_info['soa_record'] = {
                            'mname': str(getattr(soa, 'mname', '')),
                            'rname': str(getattr(soa, 'rname', '')),
                            'serial': getattr(soa, 'serial', 0),
                            'refresh': getattr(soa, 'refresh', 0),
                            'retry': getattr(soa, 'retry', 0),
                            'expire': getattr(soa, 'expire', 0),
                            'minimum': getattr(soa, 'minimum', 0)
                        }
                    except:
                        # Fallback if SOA attributes are not accessible
                        dns_info['soa_record'] = str(soa)
            except:
                pass
            
            # PTR records (reverse DNS for A records)
            for ip in dns_info['a_records'][:3]:  # Limit to first 3 IPs
                try:
                    rev_name = dns.reversename.from_address(ip)
                    answers = dns.resolver.resolve(rev_name, 'PTR')
                    dns_info['ptr_records'].extend([str(rdata) for rdata in answers])
                except:
                    pass
            
            # Cache result
            self.dns_cache[cache_key] = (dns_info, time.time())
            
        except Exception as e:
            self.logger.error(f"DNS reconnaissance error for {domain}: {e}")
        
        return dns_info
    
    def _make_vt_request(self, url: str, headers: Dict, max_retries: int = 2) -> Optional[requests.Response]:
        """Make VirusTotal API request with timeout and retry logic"""
        for attempt in range(max_retries + 1):
            try:
                # Progressive timeout: start with 5s, then 10s, then 15s
                timeout = 5 + (attempt * 5)
                response = requests.get(url, headers=headers, timeout=timeout)
                self._record_vt_request()
                return response
                
            except requests.exceptions.Timeout:
                if attempt < max_retries:
                    self.logger.warning(f"VirusTotal timeout (attempt {attempt + 1}), retrying...")
                    time.sleep(1)  # Brief delay between retries
                    continue
                else:
                    self.logger.error("VirusTotal request failed after all retry attempts")
                    return None
                    
            except requests.exceptions.RequestException as e:
                self.logger.error(f"VirusTotal request error: {e}")
                return None
        
        return None
    
    def _make_vt_request_with_params(self, url: str, params: Dict, max_retries: int = 2) -> Optional[requests.Response]:
        """Make VirusTotal API request with parameters, timeout and retry logic"""
        for attempt in range(max_retries + 1):
            try:
                # Progressive timeout: start with 5s, then 10s, then 15s
                timeout = 5 + (attempt * 5)
                response = requests.get(url, params=params, timeout=timeout)
                self._record_vt_request()
                return response
                
            except requests.exceptions.Timeout:
                if attempt < max_retries:
                    self.logger.warning(f"VirusTotal timeout (attempt {attempt + 1}), retrying...")
                    time.sleep(1)  # Brief delay between retries
                    continue
                else:
                    self.logger.error("VirusTotal request failed after all retry attempts")
                    return None
                    
            except requests.exceptions.RequestException as e:
                self.logger.error(f"VirusTotal request error: {e}")
                return None
        
        return None
    
    def virustotal_domain_lookup(self, domain: str) -> Dict:
        """Query VirusTotal for domain reputation"""
        vt_info = {
            'scanned': False,
            'malicious_count': 0,
            'suspicious_count': 0,
            'clean_count': 0,
            'total_engines': 0,
            'scan_date': None,
            'engines': {},
            'categories': [],
            'reputation': 0
        }
        
        if not self.virustotal_api_key:
            return vt_info
        
        try:
            # Check rate limit
            if not self._check_vt_rate_limit():
                self.logger.warning("VirusTotal rate limit exceeded")
                return vt_info
            
            # Check cache
            cache_key = f"vt_{domain}"
            if cache_key in self.reputation_cache:
                cached_result, cache_time = self.reputation_cache[cache_key]
                if time.time() - cache_time < self.cache_ttl:
                    return cached_result
            
            # Query VirusTotal API v3
            url = f"https://www.virustotal.com/api/v3/domains/{domain}"
            headers = {
                'x-apikey': self.virustotal_api_key,
                'accept': 'application/json'
            }
            
            response = self._make_vt_request(url, headers)
            
            if response and response.status_code == 200:
                data = response.json()
                
                if 'data' in data:
                    attributes = data['data']['attributes']
                    vt_info['scanned'] = True
                    vt_info['scan_date'] = data['data'].get('last_modification_date')
                    
                    # Parse scan results from last_analysis_stats
                    if 'last_analysis_stats' in attributes:
                        stats = attributes['last_analysis_stats']
                        vt_info['malicious_count'] = stats.get('malicious', 0)
                        vt_info['suspicious_count'] = stats.get('suspicious', 0)
                        vt_info['clean_count'] = stats.get('harmless', 0) + stats.get('undetected', 0)
                        vt_info['total_engines'] = sum(stats.values())
                    
                    # Parse individual engine results
                    if 'last_analysis_results' in attributes:
                        for engine, result in attributes['last_analysis_results'].items():
                            vt_info['engines'][engine] = {
                                'category': result.get('category', 'undetected'),
                                'result': result.get('result', 'clean')
                            }
                    
                    # Additional metadata
                    vt_info['categories'] = attributes.get('categories', {})
                    vt_info['reputation'] = attributes.get('reputation', 0)
                    
                # Cache result
                self.reputation_cache[cache_key] = (vt_info, time.time())
                
        except Exception as e:
            self.logger.error(f"VirusTotal lookup error for {domain}: {e}")
        
        return vt_info
    
    def virustotal_ip_lookup(self, ip: str) -> Dict:
        """Query VirusTotal for IP reputation"""
        vt_info = {
            'scanned': False,
            'malicious_count': 0,
            'suspicious_count': 0,
            'clean_count': 0,
            'total_engines': 0,
            'country': None,
            'asn': None,
            'as_owner': None
        }
        
        if not self.virustotal_api_key:
            return vt_info
        
        try:
            if not self._check_vt_rate_limit():
                return vt_info
            
            cache_key = f"vt_ip_{ip}"
            if cache_key in self.reputation_cache:
                cached_result, cache_time = self.reputation_cache[cache_key]
                if time.time() - cache_time < self.cache_ttl:
                    return cached_result
            
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
            headers = {
                'x-apikey': self.virustotal_api_key,
                'accept': 'application/json'
            }
            
            response = self._make_vt_request(url, headers)
            
            if response and response.status_code == 200:
                data = response.json()
                if 'data' in data:
                    attributes = data['data'].get('attributes', {})
                    vt_info['scanned'] = True
                    vt_info['country'] = attributes.get('country')
                    vt_info['asn'] = attributes.get('asn')
                    vt_info['as_owner'] = attributes.get('as_owner')
                    
                    # Parse scan results from last_analysis_stats
                    if 'last_analysis_stats' in attributes:
                        stats = attributes['last_analysis_stats']
                        vt_info['malicious_count'] = stats.get('malicious', 0)
                        vt_info['suspicious_count'] = stats.get('suspicious', 0)
                        vt_info['clean_count'] = stats.get('harmless', 0) + stats.get('undetected', 0)
                        vt_info['total_engines'] = sum(stats.values())
                
                self.reputation_cache[cache_key] = (vt_info, time.time())
                
        except Exception as e:
            self.logger.error(f"VirusTotal IP lookup error for {ip}: {e}")
        
        return vt_info
    
    def dnsdumpster_lookup(self, domain: str) -> Dict:
        """Query DNSDumpster for domain reconnaissance with timeout and fallback"""
        dns_info = {
            'subdomains': [],
            'mx_records': [],
            'host_records': [],
            'txt_records': [],
            'scanned': False,
            'error': None,
            'fallback_used': False
        }
        
        if not self.dnsdumpster_api_key:
            # Use fallback DNS resolution
            return self._dnsdumpster_fallback(domain)
        
        try:
            # Check cache first
            cache_key = f"dnsdumpster_{domain}"
            if cache_key in self.reputation_cache:
                cached_result, cache_time = self.reputation_cache[cache_key]
                if time.time() - cache_time < self.cache_ttl:
                    self.logger.debug(f"Using cached DNSDumpster result for {domain}")
                    return cached_result
            
            # Primary API attempt with multiple timeout strategies
            success = False
            
            # Strategy 1: Quick timeout (5 seconds)
            try:
                dns_info = self._dnsdumpster_api_call(domain, timeout=5)
                if not dns_info.get('error'):
                    success = True
            except (requests.exceptions.Timeout, requests.exceptions.ConnectTimeout):
                self.logger.warning(f"DNSDumpster quick timeout for {domain}, trying longer timeout")
            
            # Strategy 2: Medium timeout (10 seconds) if quick failed
            if not success:
                try:
                    dns_info = self._dnsdumpster_api_call(domain, timeout=10)
                    if not dns_info.get('error'):
                        success = True
                except (requests.exceptions.Timeout, requests.exceptions.ConnectTimeout):
                    self.logger.warning(f"DNSDumpster medium timeout for {domain}, using fallback")
            
            # Strategy 3: Fallback to basic DNS resolution
            if not success:
                self.logger.info(f"Using DNS fallback for {domain}")
                dns_info = self._dnsdumpster_fallback(domain)
                dns_info['fallback_used'] = True
            
            # Cache successful results
            if not dns_info.get('error') or dns_info.get('fallback_used'):
                self.reputation_cache[cache_key] = (dns_info, time.time())
                
        except Exception as e:
            self.logger.error(f"DNSDumpster lookup failed for {domain}: {e}")
            # Use fallback on any unexpected error
            dns_info = self._dnsdumpster_fallback(domain)
            dns_info['fallback_used'] = True
            dns_info['error'] = f"API failed, used fallback: {str(e)}"
        
        return dns_info
    
    def _dnsdumpster_api_call(self, domain: str, timeout: int = 10) -> Dict:
        """Make actual DNSDumpster API call with specified timeout"""
        dns_info = {
            'subdomains': [],
            'mx_records': [],
            'host_records': [],
            'txt_records': [],
            'scanned': False,
            'error': None
        }
        
        url = f"https://api.dnsdumpster.com/domain/{domain}"
        headers = {
            'X-API-Key': self.dnsdumpster_api_key,
            'User-Agent': 'NetWatcher/1.0',
            'Accept': 'application/json'
        }
        
        # Make request with specified timeout
        response = requests.get(url, headers=headers, timeout=timeout)
        
        if response.status_code == 200:
            data = response.json()
            dns_info['scanned'] = True
            
            # Parse A records as subdomains
            if 'a' in data:
                for record in data['a']:
                    host = record.get('host', '')
                    ips = [ip_info.get('ip', '') for ip_info in record.get('ips', [])]
                    if host and ips:
                        dns_info['host_records'].append({
                            'host': host,
                            'ips': ips
                        })
                        if host != domain:  # Only add if it's a subdomain
                            dns_info['subdomains'].append(host)
            
            # Parse MX records
            if 'mx' in data:
                for record in data['mx']:
                    host = record.get('host', '')
                    if host:
                        dns_info['mx_records'].append(host)
            
            # Parse TXT records
            if 'txt' in data:
                dns_info['txt_records'] = data['txt']
            
        elif response.status_code == 401:
            dns_info['error'] = "Invalid DNSDumpster API key"
        elif response.status_code == 429:
            dns_info['error'] = "DNSDumpster rate limit exceeded"
        elif response.status_code == 404:
            dns_info['error'] = f"Domain {domain} not found in DNSDumpster"
        else:
            dns_info['error'] = f"DNSDumpster API error: {response.status_code}"
        
        return dns_info
    
    def _dnsdumpster_fallback(self, domain: str) -> Dict:
        """Fallback DNS resolution when DNSDumpster API is unavailable"""
        dns_info = {
            'subdomains': [],
            'mx_records': [],
            'host_records': [],
            'txt_records': [],
            'scanned': True,
            'error': None,
            'fallback_used': True
        }
        
        try:
            # Basic A record lookup
            try:
                answers = dns.resolver.resolve(domain, 'A')
                ips = [str(answer) for answer in answers]
                if ips:
                    dns_info['host_records'].append({
                        'host': domain,
                        'ips': ips
                    })
            except Exception:
                pass
            
            # MX record lookup
            try:
                mx_answers = dns.resolver.resolve(domain, 'MX')
                for mx in mx_answers:
                    dns_info['mx_records'].append(str(mx).split()[-1])  # Extract hostname from MX record
            except Exception:
                pass
            
            # TXT record lookup (limited)
            try:
                txt_answers = dns.resolver.resolve(domain, 'TXT')
                for txt in txt_answers:
                    dns_info['txt_records'].append(str(txt))
            except Exception:
                pass
            
            # Try common subdomains (basic subdomain enumeration)
            common_subdomains = ['www', 'mail', 'ftp', 'admin', 'test', 'dev', 'staging']
            for sub in common_subdomains:
                try:
                    subdomain = f"{sub}.{domain}"
                    answers = dns.resolver.resolve(subdomain, 'A')
                    ips = [str(answer) for answer in answers]
                    if ips:
                        dns_info['subdomains'].append(subdomain)
                        dns_info['host_records'].append({
                            'host': subdomain,
                            'ips': ips
                        })
                except Exception:
                    continue
                    
        except Exception as e:
            dns_info['error'] = f"Fallback DNS resolution failed: {str(e)}"
        
        return dns_info
    
    def phishing_heuristics(self, domain: str) -> Dict:
        """Apply phishing detection heuristics"""
        analysis = {
            'is_suspicious': False,
            'score': 0,
            'indicators': [],
            'details': {}
        }
        
        try:
            domain_lower = domain.lower()
            
            # Check for suspicious keywords
            keyword_score = 0
            found_keywords = []
            for keyword in self.suspicious_keywords:
                if keyword in domain_lower:
                    keyword_score += 5
                    found_keywords.append(keyword)
            
            if found_keywords:
                analysis['score'] += keyword_score
                analysis['indicators'].append('suspicious_keywords')
                analysis['details']['keywords'] = found_keywords
            
            # Check for typosquatting
            typosquatting_results = self._check_typosquatting(domain)
            if typosquatting_results['is_typosquatting']:
                analysis['score'] += 20
                analysis['indicators'].append('typosquatting')
                analysis['details']['typosquatting'] = typosquatting_results
            
            # Check for IP as domain
            if self._is_ip_address(domain):
                analysis['score'] += 15
                analysis['indicators'].append('ip_as_domain')
            
            # Check for suspicious TLD
            suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.click', '.download', '.zip']
            for tld in suspicious_tlds:
                if domain.endswith(tld):
                    analysis['score'] += 10
                    analysis['indicators'].append('suspicious_tld')
                    break
            
            # Check for URL shorteners
            shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly']
            if any(shortener in domain for shortener in shorteners):
                analysis['score'] += 5
                analysis['indicators'].append('url_shortener')
            
            # Check for suspicious patterns
            if self._has_suspicious_patterns(domain):
                analysis['score'] += 10
                analysis['indicators'].append('suspicious_pattern')
            
            # Check domain length (very long domains can be suspicious)
            if len(domain) > 50:
                analysis['score'] += 5
                analysis['indicators'].append('long_domain')
            
            # Check for homograph attacks (IDN spoofing)
            if self._check_homograph_attack(domain):
                analysis['score'] += 25
                analysis['indicators'].append('homograph_attack')
            
            analysis['is_suspicious'] = analysis['score'] > 0
            
        except Exception as e:
            self.logger.error(f"Phishing heuristics error for {domain}: {e}")
        
        return analysis
    
    def check_domain_reputation(self, domain: str, dns_info: Dict) -> Dict:
        """Check domain reputation using various indicators"""
        reputation = {
            'is_suspicious': False,
            'score': 0,
            'indicators': [],
            'details': {}
        }
        
        try:
            # Check for newly registered domains (if we have creation date)
            # This would require additional WHOIS lookup implementation
            
            # Check for fast-flux hosting patterns
            if len(dns_info.get('a_records', [])) > 5:
                reputation['score'] += 10
                reputation['indicators'].append('multiple_a_records')
            
            # Check for suspicious hosting patterns
            ip_addresses = dns_info.get('a_records', [])
            for ip in ip_addresses:
                # Check if IP is in suspicious ranges
                if self._is_suspicious_ip_range(ip):
                    reputation['score'] += 15
                    reputation['indicators'].append('suspicious_ip_range')
                
                # Check VirusTotal for IP reputation
                vt_ip_info = self.virustotal_ip_lookup(ip)
                if vt_ip_info.get('malicious_count', 0) > 0:
                    reputation['score'] += 20
                    reputation['indicators'].append('malicious_ip')
            
            # Check MX records for suspicious patterns
            mx_records = dns_info.get('mx_records', [])
            if not mx_records:
                reputation['score'] += 5
                reputation['indicators'].append('no_mx_records')
            
            # Check for suspicious TXT records
            txt_records = dns_info.get('txt_records', [])
            for txt in txt_records:
                if any(sus in txt.lower() for sus in ['bitcoin', 'cryptocurrency', 'urgent']):
                    reputation['score'] += 10
                    reputation['indicators'].append('suspicious_txt_record')
            
            reputation['is_suspicious'] = reputation['score'] > 0
            
        except Exception as e:
            self.logger.error(f"Domain reputation check error for {domain}: {e}")
        
        return reputation
    
    def _check_typosquatting(self, domain: str) -> Dict:
        """Check if domain is typosquatting a legitimate domain"""
        result = {
            'is_typosquatting': False,
            'target_domain': None,
            'similarity_score': 0.0,
            'technique': None
        }
        
        try:
            domain_lower = domain.lower()
            
            for legit_domain in self.legitimate_domains:
                # Calculate similarity using different techniques
                
                # 1. Edit distance (Levenshtein)
                similarity = difflib.SequenceMatcher(None, domain_lower, legit_domain).ratio()
                
                if similarity > self.typosquatting_threshold and similarity < 1.0:
                    result['is_typosquatting'] = True
                    result['target_domain'] = legit_domain
                    result['similarity_score'] = similarity
                    result['technique'] = 'edit_distance'
                    break
                
                # 2. Character substitution
                if self._check_character_substitution(domain_lower, legit_domain):
                    result['is_typosquatting'] = True
                    result['target_domain'] = legit_domain
                    result['technique'] = 'character_substitution'
                    break
                
                # 3. Subdomain spoofing
                if legit_domain in domain_lower and domain_lower != legit_domain:
                    result['is_typosquatting'] = True
                    result['target_domain'] = legit_domain
                    result['technique'] = 'subdomain_spoofing'
                    break
                
                # 4. TLD substitution
                legit_base = legit_domain.split('.')[0]
                domain_base = domain_lower.split('.')[0]
                if legit_base == domain_base and legit_domain != domain_lower:
                    result['is_typosquatting'] = True
                    result['target_domain'] = legit_domain
                    result['technique'] = 'tld_substitution'
                    break
                    
        except Exception as e:
            self.logger.error(f"Typosquatting check error: {e}")
        
        return result
    
    def _check_character_substitution(self, domain: str, legit_domain: str) -> bool:
        """Check for common character substitutions"""
        substitutions = {
            'a': ['@', '4'],
            'e': ['3'],
            'i': ['1', '!'],
            'o': ['0'],
            's': ['$', '5'],
            'g': ['9'],
            'l': ['1'],
            't': ['7']
        }
        
        for char, subs in substitutions.items():
            for sub in subs:
                if domain.replace(sub, char) == legit_domain:
                    return True
        
        return False
    
    def _is_ip_address(self, domain: str) -> bool:
        """Check if domain is actually an IP address"""
        import ipaddress
        try:
            ipaddress.ip_address(domain)
            return True
        except ValueError:
            return False
    
    def _has_suspicious_patterns(self, domain: str) -> bool:
        """Check for suspicious patterns in domain"""
        patterns = [
            r'\d{4,}',  # Long sequences of digits
            r'[a-z]-[a-z]-[a-z]',  # Multiple hyphens
            r'[0-9]+[a-z]+[0-9]+',  # Mixed numbers and letters
            r'(verify|secure|update|confirm).*(account|login|bank)',  # Phishing patterns
        ]
        
        for pattern in patterns:
            if re.search(pattern, domain.lower()):
                return True
        
        return False
    
    def _check_homograph_attack(self, domain: str) -> bool:
        """Check for IDN homograph attacks"""
        # This is a simplified check - in reality, you'd want more sophisticated detection
        try:
            # Check if domain contains mixed scripts or suspicious Unicode characters
            ascii_chars = set('abcdefghijklmnopqrstuvwxyz0123456789-.')
            domain_chars = set(domain.lower())
            
            # If domain contains non-ASCII characters, it might be suspicious
            non_ascii = domain_chars - ascii_chars
            if non_ascii:
                # Check for commonly spoofed characters
                suspicious_chars = {
                    'а': 'a',  # Cyrillic 'a'
                    'е': 'e',  # Cyrillic 'e'
                    'о': 'o',  # Cyrillic 'o'
                    'р': 'p',  # Cyrillic 'p'
                    'с': 'c',  # Cyrillic 'c'
                    'х': 'x',  # Cyrillic 'x'
                }
                
                for char in non_ascii:
                    if char in suspicious_chars:
                        return True
                        
        except Exception:
            pass
        
        return False
    
    def _is_suspicious_ip_range(self, ip: str) -> bool:
        """Check if IP is in a suspicious range"""
        import ipaddress
        try:
            ip_obj = ipaddress.ip_address(ip)
            
            # Check for suspicious ranges (this is a simplified list)
            suspicious_ranges = [
                '185.220.100.0/24',  # Known Tor exit nodes
                '185.220.101.0/24',
                # Add more suspicious ranges as needed
            ]
            
            for range_str in suspicious_ranges:
                network = ipaddress.ip_network(range_str)
                if ip_obj in network:
                    return True
                    
        except ValueError:
            pass
        
        return False
    
    def _check_vt_rate_limit(self) -> bool:
        """Check if we can make a VirusTotal request"""
        current_time = time.time()
        
        # Remove requests older than 1 minute
        self.vt_request_times = [t for t in self.vt_request_times if current_time - t < 60]
        
        # Check if we're under the rate limit
        return len(self.vt_request_times) < self.vt_rate_limit
    
    def _record_vt_request(self):
        """Record a VirusTotal API request"""
        self.vt_request_times.append(time.time())
    
    def analyze_url(self, url: str) -> Dict:
        """Analyze a full URL for threats"""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc
            
            # Analyze the domain
            domain_analysis = self.analyze_domain(domain)
            
            # Additional URL-specific checks
            url_analysis = {
                'url': url,
                'domain_analysis': domain_analysis,
                'url_specific': {
                    'has_suspicious_path': self._check_suspicious_path(parsed.path),
                    'has_suspicious_params': self._check_suspicious_params(parsed.query),
                    'uses_url_shortener': any(short in domain for short in ['bit.ly', 'tinyurl.com', 't.co']),
                    'path_length': len(parsed.path),
                    'param_count': len(parsed.query.split('&')) if parsed.query else 0
                }
            }
            
            return url_analysis
            
        except Exception as e:
            self.logger.error(f"URL analysis error for {url}: {e}")
            return {'error': str(e)}
    
    def _check_suspicious_path(self, path: str) -> bool:
        """Check if URL path contains suspicious patterns"""
        suspicious_patterns = [
            'login', 'signin', 'verify', 'confirm', 'update', 'secure',
            'account', 'billing', 'payment', 'suspended'
        ]
        
        path_lower = path.lower()
        return any(pattern in path_lower for pattern in suspicious_patterns)
    
    def _check_suspicious_params(self, query: str) -> bool:
        """Check if URL parameters are suspicious"""
        if not query:
            return False
        
        suspicious_params = ['redirect', 'url', 'goto', 'next', 'continue']
        query_lower = query.lower()
        
        return any(param in query_lower for param in suspicious_params)
    
    def analyze_ip(self, ip: str) -> Dict:
        """Analyze an IP address for threats"""
        try:
            analysis = {
                'ip': ip,
                'timestamp': time.time(),
                'virustotal': None,
                'reputation': 'unknown',
                'geolocation': None,
                'reverse_dns': None,
                'asn_info': None,
                'threat_categories': [],
                'confidence_score': 0.0
            }
            
            # Get reverse DNS
            try:
                reverse_name = dns.reversename.from_address(ip)
                reverse_dns = str(dns.resolver.resolve(reverse_name, 'PTR')[0])
                analysis['reverse_dns'] = reverse_dns
            except Exception:
                analysis['reverse_dns'] = None
            
            # VirusTotal IP analysis
            if self.virustotal_api_key:
                vt_result = self._query_virustotal_ip(ip)
                if vt_result and 'data' in vt_result:
                    analysis['virustotal'] = vt_result['data']
                    
                    # Extract threat information
                    attributes = vt_result['data'].get('attributes', {})
                    last_analysis_stats = attributes.get('last_analysis_stats', {})
                    
                    malicious_count = last_analysis_stats.get('malicious', 0)
                    total_count = sum(last_analysis_stats.values())
                    
                    if total_count > 0:
                        analysis['confidence_score'] = malicious_count / total_count
                        
                    if malicious_count > 0:
                        analysis['reputation'] = 'malicious'
                        analysis['threat_categories'] = ['malware', 'botnet']
                    elif last_analysis_stats.get('suspicious', 0) > 0:
                        analysis['reputation'] = 'suspicious'
                        analysis['threat_categories'] = ['suspicious']
                    else:
                        analysis['reputation'] = 'clean'
            
            return analysis
            
        except Exception as e:
            self.logger.error(f"IP analysis error for {ip}: {e}")
            return {'error': str(e)}
    
    def analyze_file_hash(self, file_hash: str) -> Dict:
        """Analyze a file hash for threats"""
        try:
            analysis = {
                'hash': file_hash,
                'timestamp': time.time(),
                'virustotal': None,
                'reputation': 'unknown',
                'threat_categories': [],
                'confidence_score': 0.0,
                'file_info': None
            }
            
            # VirusTotal file hash analysis
            if self.virustotal_api_key:
                vt_result = self._query_virustotal_file(file_hash)
                if vt_result and 'data' in vt_result:
                    analysis['virustotal'] = vt_result['data']
                    
                    # Extract threat information
                    attributes = vt_result['data'].get('attributes', {})
                    last_analysis_stats = attributes.get('last_analysis_stats', {})
                    
                    malicious_count = last_analysis_stats.get('malicious', 0)
                    total_count = sum(last_analysis_stats.values())
                    
                    if total_count > 0:
                        analysis['confidence_score'] = malicious_count / total_count
                        
                    if malicious_count > 0:
                        analysis['reputation'] = 'malicious'
                        analysis['threat_categories'] = ['malware']
                    elif last_analysis_stats.get('suspicious', 0) > 0:
                        analysis['reputation'] = 'suspicious'
                        analysis['threat_categories'] = ['suspicious']
                    else:
                        analysis['reputation'] = 'clean'
                    
                    # Extract file information
                    analysis['file_info'] = {
                        'name': attributes.get('meaningful_name', 'Unknown'),
                        'size': attributes.get('size', 0),
                        'type': attributes.get('type_description', 'Unknown'),
                        'first_seen': attributes.get('first_submission_date'),
                        'last_seen': attributes.get('last_modification_date')
                    }
            
            return analysis
            
        except Exception as e:
            self.logger.error(f"File hash analysis error for {file_hash}: {e}")
            return {'error': str(e)}
    
    def _query_virustotal_ip(self, ip: str) -> Optional[Dict]:
        """Query VirusTotal for IP address information"""
        if not self.virustotal_api_key:
            return None
            
        try:
            # Check rate limit
            if not self._check_vt_rate_limit():
                self.logger.warning("VirusTotal rate limit exceeded")
                return None
            
            headers = {
                'x-apikey': self.virustotal_api_key
            }
            
            url = f'https://www.virustotal.com/api/v3/ip_addresses/{ip}'
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                self._record_vt_request()
                return response.json()
            else:
                self.logger.warning(f"VirusTotal IP query failed: {response.status_code}")
                return None
                
        except Exception as e:
            self.logger.error(f"VirusTotal IP query error: {e}")
            return None
    
    def _query_virustotal_file(self, file_hash: str) -> Optional[Dict]:
        """Query VirusTotal for file hash information"""
        if not self.virustotal_api_key:
            return None
            
        try:
            # Check rate limit
            if not self._check_vt_rate_limit():
                self.logger.warning("VirusTotal rate limit exceeded")
                return None
            
            headers = {
                'x-apikey': self.virustotal_api_key
            }
            
            url = f'https://www.virustotal.com/api/v3/files/{file_hash}'
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                self._record_vt_request()
                return response.json()
            else:
                self.logger.warning(f"VirusTotal file query failed: {response.status_code}")
                return None
                
        except Exception as e:
            self.logger.error(f"VirusTotal file query error: {e}")
            return None
    
    def get_comprehensive_dns_analysis(self, domain: str) -> Dict:
        """Get comprehensive DNS analysis with all record types"""
        try:
            self.logger.info(f"Performing comprehensive DNS analysis for: {domain}")
            
            # Initialize result structure
            result = {
                'dnsdumpster': {},
                'phishing': {}
            }
            
            # Get DNSDumpster data (enhanced)
            dnsdumpster_data = self.enhanced_dnsdumpster_lookup(domain)
            result['dnsdumpster'] = dnsdumpster_data
            
            # Get phishing analysis
            phishing_data = self.phishing_heuristics(domain)
            result['phishing'] = phishing_data
            
            return result
            
        except Exception as e:
            self.logger.error(f"Comprehensive DNS analysis error: {e}")
            return {
                'dnsdumpster': {'error': str(e), 'scanned': False},
                'phishing': {'is_suspicious': False, 'score': 0, 'indicators': []}
            }
    
    def enhanced_dnsdumpster_lookup(self, domain: str) -> Dict:
        """Enhanced DNSDumpster lookup with comprehensive record types"""
        try:
            # If we have API access, use DNSDumpster API
            if self.dnsdumpster_api_key:
                return self.dnsdumpster_lookup(domain)
            
            # Fallback to manual DNS resolution with enhanced features
            self.logger.info(f"Performing enhanced DNS resolution for: {domain}")
            
            result = {
                'scanned': True,
                'fallback_used': True,
                'subdomains': [],
                'a_records': [],
                'ns_records': [],
                'mx_records': [],
                'txt_records': [],
                'host_records': [],
                'locations': [],
                'hosting_info': [],
                'services': []
            }
            
            # Get A records
            try:
                a_records = dns.resolver.resolve(domain, 'A')
                for record in a_records:
                    ip = str(record)
                    
                    # Get location and ASN info
                    location_info = self.get_ip_location(ip)
                    asn_info = self.get_asn_info(ip)
                    
                    result['a_records'].append({
                        'subdomain': domain,
                        'ip': ip,
                        'asn': asn_info.get('asn', 'N/A'),
                        'asn_name': asn_info.get('name', 'Unknown'),
                        'country': location_info.get('country', 'Unknown'),
                        'status': 'Active'
                    })
                    
                    result['host_records'].append({
                        'host': domain,
                        'ip': ip,
                        'ips': [ip],
                        'asn': asn_info.get('asn', 'N/A'),
                        'asn_name': asn_info.get('name', 'Unknown'),
                        'open_services': self.scan_open_services(ip),
                        'reverse_ip': self.reverse_dns_lookup(ip),
                        'location': f"{location_info.get('city', 'Unknown')}, {location_info.get('country', 'Unknown')}"
                    })
                    
                    result['locations'].append({
                        'ip': ip,
                        'country': location_info.get('country', 'Unknown'),
                        'region': location_info.get('region', 'Unknown'),
                        'city': location_info.get('city', 'Unknown'),
                        'isp': location_info.get('isp', 'Unknown'),
                        'organization': location_info.get('org', 'Unknown')
                    })
                    
            except Exception as e:
                self.logger.debug(f"A record lookup failed for {domain}: {e}")
            
            # Get NS records
            try:
                ns_records = dns.resolver.resolve(domain, 'NS')
                for record in ns_records:
                    ns_domain = str(record).rstrip('.')
                    ns_ip = self.resolve_domain_to_ip(ns_domain)
                    location_info = self.get_ip_location(ns_ip) if ns_ip else {}
                    
                    result['ns_records'].append({
                        'nameserver': ns_domain,
                        'ip': ns_ip or 'Resolving...',
                        'location': f"{location_info.get('city', 'Unknown')}, {location_info.get('country', 'Unknown')}",
                        'provider': location_info.get('org', 'Unknown')
                    })
            except Exception as e:
                self.logger.debug(f"NS record lookup failed for {domain}: {e}")
            
            # Get MX records
            try:
                mx_records = dns.resolver.resolve(domain, 'MX')
                for record in mx_records:
                    result['mx_records'].append(str(record.exchange).rstrip('.'))
            except Exception as e:
                self.logger.debug(f"MX record lookup failed for {domain}: {e}")
            
            # Get TXT records
            try:
                txt_records = dns.resolver.resolve(domain, 'TXT')
                for record in txt_records:
                    txt_value = str(record).strip('"')
                    result['txt_records'].append({
                        'record': txt_value,
                        'type': self.identify_txt_record_type(txt_value),
                        'description': self.get_txt_record_description(txt_value)
                    })
            except Exception as e:
                self.logger.debug(f"TXT record lookup failed for {domain}: {e}")
            
            # Generate hosting info
            for host_record in result['host_records']:
                if host_record.get('asn') and host_record['asn'] != 'N/A':
                    result['hosting_info'].append({
                        'ip_range': f"{host_record['ip']}/32",
                        'asn': host_record['asn'],
                        'network_name': host_record['asn_name'],
                        'provider': host_record['asn_name'],
                        'datacenter': 'Unknown',
                        'network_type': 'Commercial'
                    })
            
            # Generate services info
            for host_record in result['host_records']:
                if host_record.get('open_services'):
                    for service in host_record['open_services']:
                        result['services'].append({
                            'ip': host_record['ip'],
                            'port': service.get('port', 'Unknown'),
                            'service_name': service.get('service', 'Unknown'),
                            'version': service.get('version', 'Unknown'),
                            'banner': service.get('banner', 'No banner'),
                            'status': 'Open'
                        })
            
            # Get subdomains (basic enumeration)
            common_subdomains = ['www', 'mail', 'ftp', 'cpanel', 'webmail', 'admin', 'blog', 'shop', 'api', 'cdn']
            for subdomain in common_subdomains:
                full_subdomain = f"{subdomain}.{domain}"
                try:
                    dns.resolver.resolve(full_subdomain, 'A')
                    result['subdomains'].append(full_subdomain)
                except:
                    pass
            
            return result
            
        except Exception as e:
            self.logger.error(f"Enhanced DNSDumpster lookup error: {e}")
            return {
                'scanned': False,
                'error': str(e),
                'fallback_used': True
            }
    
    def get_ip_location(self, ip: str) -> Dict:
        """Get IP geolocation information"""
        try:
            # Using a free IP geolocation service
            response = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org", timeout=5)
            if response.status_code == 200:
                data = response.json()
                if data.get('status') == 'success':
                    return {
                        'country': data.get('country', 'Unknown'),
                        'region': data.get('regionName', 'Unknown'),
                        'city': data.get('city', 'Unknown'),
                        'isp': data.get('isp', 'Unknown'),
                        'org': data.get('org', 'Unknown')
                    }
        except Exception as e:
            self.logger.debug(f"IP location lookup failed for {ip}: {e}")
        
        return {
            'country': 'Unknown',
            'region': 'Unknown', 
            'city': 'Unknown',
            'isp': 'Unknown',
            'org': 'Unknown'
        }
    
    def get_asn_info(self, ip: str) -> Dict:
        """Get ASN information for an IP"""
        try:
            # Simple ASN lookup - in production, use a proper ASN database
            response = requests.get(f"https://ipinfo.io/{ip}/json", timeout=5)
            if response.status_code == 200:
                data = response.json()
                org = data.get('org', '')
                if org.startswith('AS'):
                    parts = org.split(' ', 1)
                    return {
                        'asn': parts[0],
                        'name': parts[1] if len(parts) > 1 else 'Unknown'
                    }
        except Exception as e:
            self.logger.debug(f"ASN lookup failed for {ip}: {e}")
        
        return {'asn': 'N/A', 'name': 'Unknown'}
    
    def scan_open_services(self, ip: str) -> List[Dict]:
        """Basic port scan for common services"""
        # Simple check for common ports - in production, use proper port scanning
        common_ports = {
            80: 'HTTP',
            443: 'HTTPS', 
            22: 'SSH',
            21: 'FTP',
            25: 'SMTP',
            53: 'DNS',
            110: 'POP3',
            143: 'IMAP',
            993: 'IMAPS',
            995: 'POP3S'
        }
        
        open_services = []
        # Note: Actual port scanning would be done here
        # For demo purposes, we'll return empty or mock data
        return open_services
    
    def reverse_dns_lookup(self, ip: str) -> str:
        """Perform reverse DNS lookup"""
        try:
            return str(dns.resolver.resolve(dns.reversename.from_address(ip), "PTR")[0]).rstrip('.')
        except:
            return 'N/A'
    
    def resolve_domain_to_ip(self, domain: str) -> str:
        """Resolve domain to IP address"""
        try:
            return str(dns.resolver.resolve(domain, 'A')[0])
        except:
            return None
    
    def identify_txt_record_type(self, txt_record: str) -> str:
        """Identify the type of TXT record"""
        txt_lower = txt_record.lower()
        
        if txt_lower.startswith('v=spf1'):
            return 'SPF'
        elif 'dkim' in txt_lower:
            return 'DKIM'
        elif txt_lower.startswith('v=dmarc1'):
            return 'DMARC'
        elif 'google-site-verification' in txt_lower:
            return 'Google Site Verification'
        elif 'facebook-domain-verification' in txt_lower:
            return 'Facebook Domain Verification'
        elif txt_lower.startswith('_'):
            return 'Service Record'
        else:
            return 'General'
    
    def get_txt_record_description(self, txt_record: str) -> str:
        """Get description for TXT record"""
        record_type = self.identify_txt_record_type(txt_record)
        
        descriptions = {
            'SPF': 'Sender Policy Framework - Email authentication',
            'DKIM': 'DomainKeys Identified Mail - Email authentication',
            'DMARC': 'Domain-based Message Authentication - Email policy',
            'Google Site Verification': 'Google Search Console verification',
            'Facebook Domain Verification': 'Facebook domain ownership verification',
            'Service Record': 'Service-specific configuration',
            'General': 'General purpose text record'
        }
        
        return descriptions.get(record_type, 'Text record')
