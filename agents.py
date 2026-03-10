from groq import Groq
import os
import base64
import re

from dotenv import load_dotenv
load_dotenv()
client = Groq(api_key=os.getenv("GROQ_API_KEY"))
# ============================================
# KNOWN SAFE DOMAINS - these are always safe
# ============================================
KNOWN_SAFE_DOMAINS = [
    'google.com', 'youtube.com', 'facebook.com', 'instagram.com',
    'twitter.com', 'x.com', 'linkedin.com', 'microsoft.com',
    'apple.com', 'amazon.com', 'wikipedia.org', 'github.com',
    'stackoverflow.com', 'reddit.com', 'netflix.com', 'spotify.com',
    'whatsapp.com', 'telegram.org', 'zoom.us', 'dropbox.com',
    'sbi.co.in', 'hdfcbank.com', 'icicibank.com', 'axisbank.com',
    'paytm.com', 'phonepe.com', 'gpay.com', 'irctc.co.in',
    'gov.in', 'nic.in', 'edu.in', 'ac.in',
]

# ============================================
# SUSPICIOUS WORDS IN URL
# ============================================
SUSPICIOUS_WORDS = [
    'login', 'verify', 'secure', 'update', 'account', 'banking',
    'password', 'credential', 'signin', 'authenticate', 'validation',
    'confirm', 'suspended', 'urgent', 'alert', 'warning', 'blocked',
    'free', 'win', 'winner', 'prize', 'lottery', 'claim', 'reward',
    'paypal', 'bitcoin', 'crypto', 'wallet', 'transfer', 'payment',
    'invoice', 'refund', 'cashback', 'offer', 'limited',
]

# ============================================
# SUSPICIOUS TLDs
# ============================================
SUSPICIOUS_TLDS = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.top',
                   '.click', '.link', '.online', '.site', '.web', '.info']

# ============================================
# AGENT 1: SIGNAL - Collect URL data
# ============================================
def agent_signal(url):
    print("\n🔵 Agent 1 SIGNAL: Collecting data...")

    # Clean URL
    url = url.strip().lower()
    if not url.startswith('http'):
        url = 'http://' + url

    # Extract domain
    try:
        domain_part = url.split('/')[2] if '/' in url else url
        domain = domain_part.replace('www.', '')
    except:
        domain = url

    # Check if known safe domain
    is_known_safe = any(safe in domain for safe in KNOWN_SAFE_DOMAINS)

    # Check SSL
    has_ssl = url.startswith('https://')

    # Check suspicious words
    url_lower = url.lower()
    suspicious_found = [w for w in SUSPICIOUS_WORDS if w in url_lower]
    has_suspicious_words = len(suspicious_found) > 0

    # Check URL length
    is_long_url = len(url) > 75

    # Check numbers in domain
    has_numbers = bool(re.search(r'\d', domain.split('/')[0]))

    # Check suspicious TLD
    has_suspicious_tld = any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)

    # Check for IP address instead of domain
    has_ip = bool(re.match(r'https?://\d+\.\d+\.\d+\.\d+', url))

    # Check multiple subdomains (e.g. sbi.bank.login.xyz.com)
    subdomain_count = len(domain.split('.')) - 2
    has_many_subdomains = subdomain_count > 2

    # Check for brand name impersonation
    brands = ['sbi', 'hdfc', 'icici', 'axis', 'paytm', 'amazon', 'google',
              'facebook', 'microsoft', 'apple', 'netflix', 'paypal']
    impersonating_brand = any(b in domain for b in brands) and not is_known_safe

    data = {
        "url": url,
        "domain": domain,
        "has_ssl": has_ssl,
        "has_suspicious_words": has_suspicious_words,
        "suspicious_words_found": suspicious_found,
        "is_long_url": is_long_url,
        "has_numbers_in_domain": has_numbers,
        "has_suspicious_tld": has_suspicious_tld,
        "has_ip_address": has_ip,
        "has_many_subdomains": has_many_subdomains,
        "impersonating_brand": impersonating_brand,
        "is_known_safe": is_known_safe,
    }

    print(f"   ✅ SSL: {has_ssl}")
    print(f"   ✅ Known safe domain: {is_known_safe}")
    print(f"   ✅ Suspicious words: {suspicious_found}")
    print(f"   ✅ Suspicious TLD: {has_suspicious_tld}")
    print(f"   ✅ Brand impersonation: {impersonating_brand}")

    return data


# ============================================
# AGENT 2: REASONING - Calculate risk score
# ============================================
def agent_reasoning(signal_data):
    print("\n🟡 Agent 2 REASONING: Calculating risk...")

    score = 0

    # If known safe domain — start with very low base
    if signal_data["is_known_safe"]:
        print("   ✅ Known safe domain — base score 0")
        # Only add points for clear issues
        if signal_data["has_ip_address"]:
            score += 40
        # Known safe domains are safe even without https (minor warning)
        if not signal_data["has_ssl"]:
            score += 10
        score = min(score, 30)  # Cap at 30 for known safe domains
        verdict = "Safe" if score < 40 else "Suspicious"
        print(f"   ✅ Final Score: {score}/100 → {verdict}")
        return {"score": score, "verdict": verdict, "signal_data": signal_data}

    # Unknown domain — full scoring
    if not signal_data["has_ssl"]:
        score += 35
        print("   ⚠️  No SSL → +35 points")

    if signal_data["has_suspicious_words"]:
        score += 25
        print(f"   ⚠️  Suspicious keywords {signal_data['suspicious_words_found']} → +25 points")

    if signal_data["has_suspicious_tld"]:
        score += 20
        print("   ⚠️  Suspicious domain extension → +20 points")

    if signal_data["impersonating_brand"]:
        score += 25
        print("   🚨 Brand impersonation detected → +25 points")

    if signal_data["has_ip_address"]:
        score += 30
        print("   🚨 IP address instead of domain → +30 points")

    if signal_data["is_long_url"]:
        score += 10
        print("   ⚠️  Very long URL → +10 points")

    if signal_data["has_numbers_in_domain"]:
        score += 10
        print("   ⚠️  Numbers in domain → +10 points")

    if signal_data["has_many_subdomains"]:
        score += 15
        print("   ⚠️  Too many subdomains → +15 points")

    score = min(score, 100)

    if score >= 70:
        verdict = "Dangerous"
    elif score >= 35:
        verdict = "Suspicious"
    else:
        verdict = "Safe"

    print(f"   ✅ Final Score: {score}/100 → {verdict}")
    return {"score": score, "verdict": verdict, "signal_data": signal_data}


# ============================================
# AGENT 3: NARRATIVE - AI explanation
# ============================================
def agent_narrative(reasoning_data):
    print("\n🟠 Agent 3 NARRATIVE: AI writing explanation...")

    signals = reasoning_data['signal_data']
    issues = []
    if not signals['has_ssl']: issues.append("no HTTPS security")
    if signals['has_suspicious_words']: issues.append(f"suspicious words: {signals['suspicious_words_found']}")
    if signals['has_suspicious_tld']: issues.append("suspicious domain extension")
    if signals['impersonating_brand']: issues.append("looks like it's pretending to be a real bank or company")
    if signals['has_ip_address']: issues.append("uses IP address instead of proper domain name")
    if signals['is_known_safe']: issues.append("this is a well-known trusted website")

    prompt = f"""
    You are a cybersecurity expert explaining to a normal person.
    
    URL analyzed: {reasoning_data['signal_data']['url']}
    Risk Score: {reasoning_data['score']}/100
    Verdict: {reasoning_data['verdict']}
    Issues found: {', '.join(issues) if issues else 'none'}
    Known safe domain: {signals['is_known_safe']}
    
    Write 2-3 simple sentences explaining WHY this URL got this verdict.
    Be specific about what was found.
    Use simple everyday language - no technical jargon.
    If it's safe, explain why it's safe.
    If it's dangerous, explain the specific danger clearly.
    Return ONLY the explanation, nothing else.
    """

    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}],
        max_tokens=150
    )
    explanation = response.choices[0].message.content.strip()
    print(f"   ✅ Explanation ready")
    return explanation


# ============================================
# AGENT 4: ACTION - What to do
# ============================================
def agent_action(reasoning_data):
    print("\n🔴 Agent 4 ACTION: Generating recommendations...")

    prompt = f"""
    URL verdict: {reasoning_data['verdict']}, Score: {reasoning_data['score']}/100
    Known safe: {reasoning_data['signal_data']['is_known_safe']}
    
    Give 2-3 specific actions the user should take RIGHT NOW.
    If SAFE: tell them it's okay to proceed but stay alert.
    If SUSPICIOUS: tell them to be careful.
    If DANGEROUS: tell them to close immediately.
    Start each action with a verb.
    Simple English only. Return only the actions, one per line.
    """

    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}],
        max_tokens=120
    )
    action = response.choices[0].message.content.strip()
    print(f"   ✅ Actions ready")
    return action


# ============================================
# AGENT 5: LEARNING - Future tip
# ============================================
def agent_learning(reasoning_data):
    print("\n🟢 Agent 5 LEARNING: Creating learning tip...")

    prompt = f"""
    Someone just scanned a URL that was: {reasoning_data['verdict']}
    Score: {reasoning_data['score']}/100
    
    Give 1 practical tip to help them identify similar {'threats' if reasoning_data['verdict'] != 'Safe' else 'safe websites'} in future.
    One sentence only. Simple English. Return only the tip.
    """

    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}],
        max_tokens=80
    )
    tip = response.choices[0].message.content.strip()
    print(f"   ✅ Learning tip ready")
    return tip


# ============================================
# RUN ALL 5 AGENTS
# ============================================
def run_all_agents(url):
    print(f"\n{'='*50}")
    print(f"🚀 Starting 5-Agent Analysis for: {url}")
    print(f"{'='*50}")

    signal_data    = agent_signal(url)
    reasoning_data = agent_reasoning(signal_data)
    narrative      = agent_narrative(reasoning_data)
    action         = agent_action(reasoning_data)
    tip            = agent_learning(reasoning_data)

    result = {
        "url": url,
        "risk_score": reasoning_data["score"],
        "verdict": reasoning_data["verdict"],
        "explanation": {
            "why":    narrative,
            "action": action,
            "tip":    tip
        },
        "raw_signals": {
            "ssl":              signal_data["has_ssl"],
            "suspicious_words": signal_data["has_suspicious_words"],
            "long_url":         signal_data["is_long_url"],
            "suspicious_tld":   signal_data["has_suspicious_tld"],
            "brand_impersonation": signal_data["impersonating_brand"],
            "known_safe":       signal_data["is_known_safe"],
        }
    }

    print(f"\n{'='*50}")
    print(f"✅ ALL 5 AGENTS COMPLETE — {result['verdict']} ({result['risk_score']}/100)")
    print(f"{'='*50}\n")
    return result


# ============================================
# SECURITY CHATBOT
# ============================================
def security_chatbot(user_question, scan_result):
    print("\nCHATBOT: Thinking...")

    # Handle general questions without scan context
    if scan_result.get('url') in ['general', 'tool', None]:
        prompt = f"""
        You are a friendly cybersecurity assistant for Testify by Trustify.
        Answer this cybersecurity question in 2-3 simple sentences:
        {user_question}
        Be friendly and use simple language.
        """
    else:
        prompt = f"""
        You are a friendly cybersecurity assistant for Testify by Trustify.
        URL scanned: {scan_result.get('url', 'unknown')}
        Risk Score: {scan_result.get('risk_score', 0)}/100
        Verdict: {scan_result.get('verdict', 'Unknown')}
        Why: {scan_result.get('explanation', {}).get('why', '')}
        
        User asking: {user_question}
        Answer in 2-3 simple sentences. Be friendly. No jargon.
        """

    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}],
        max_tokens=200
    )
    return response.choices[0].message.content.strip()


# ============================================
# FIX IT RECOMMENDATIONS
# ============================================
def fix_it_recommendations(scan_result):
    print("\nFIX-IT: Generating recommendations...")

    prompt = f"""
    URL: {scan_result['url']}
    Verdict: {scan_result['verdict']}
    Risk Score: {scan_result['risk_score']}/100
    Issues: SSL={not scan_result['raw_signals']['ssl']}, 
            Suspicious words={scan_result['raw_signals']['suspicious_words']}
    
    Give exactly 3 specific fix recommendations for this URL.
    Format exactly as:
    FIX 1: [recommendation]
    FIX 2: [recommendation]  
    FIX 3: [recommendation]
    Simple English only.
    """

    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}],
        max_tokens=200
    )
    return response.choices[0].message.content.strip()


# ============================================
# EXPLAIN BY MODE
# ============================================
def explain_by_mode(scan_result, mode="beginner"):
    print(f"\nMODE EXPLAIN: Generating {mode} explanation...")

    if mode == "beginner":
        prompt = f"""
        Explain this URL scan result to someone with zero tech knowledge.
        URL: {scan_result['url']}
        Risk Score: {scan_result['risk_score']}/100
        Verdict: {scan_result['verdict']}
        
        Use very simple words like explaining to a grandparent.
        Use emojis to make it friendly.
        Max 3 sentences.
        """
    else:
        prompt = f"""
        Provide a detailed technical cybersecurity analysis:
        URL: {scan_result['url']}
        Risk Score: {scan_result['risk_score']}/100
        Verdict: {scan_result['verdict']}
        SSL: {scan_result['raw_signals']['ssl']}
        Suspicious indicators: {scan_result['raw_signals']['suspicious_words']}
        
        Include: threat classification, OWASP category, attack vector analysis,
        CVE relevance, and technical remediation steps.
        Be detailed and use proper security terminology.
        """

    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}],
        max_tokens=250
    )
    return response.choices[0].message.content.strip()


# ============================================
# WHATSAPP AGENT
# ============================================
def whatsapp_agent(whatsapp_message):
    print("\n📱 WHATSAPP AGENT: Reading message...")

    prompt = f"""
    Read this message carefully:
    "{whatsapp_message}"
    
    Find any URL, web link, or web address in this message.
    Look for: http://, https://, www., or any domain like something.com
    Return ONLY the URL, nothing else.
    If multiple URLs found, return the most suspicious looking one.
    If no URL found, return exactly: NO_URL_FOUND
    """

    response = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[{"role": "user", "content": prompt}],
        max_tokens=100
    )

    extracted_url = response.choices[0].message.content.strip()
    # Clean up the URL
    extracted_url = extracted_url.replace('"', '').replace("'", '').strip()
    print(f"   ✅ WhatsApp Agent found URL: {extracted_url}")
    return extracted_url


# ============================================
# WEBSITE AGENT
# ============================================
def website_agent(url):
    print("\n🌐 WEBSITE AGENT: Starting analysis...")
    return run_all_agents(url)


# ============================================
# TWO AGENT SCAN
# ============================================
def two_agent_scan(whatsapp_message):
    print(f"\n{'='*50}")
    print("🤝 TWO-AGENT COMMUNICATION STARTED")
    print(f"{'='*50}")

    print("\n📱 Step 1: WhatsApp Agent reading message...")
    url = whatsapp_agent(whatsapp_message)

    if url == "NO_URL_FOUND" or "NO_URL" in url:
        return {
            "error": "No URL found",
            "message": "No suspicious link found in this message"
        }

    print(f"\n🤝 WhatsApp Agent → Website Agent")
    print(f"   Passing URL: {url}")

    print("\n🌐 Step 2: Website Agent analyzing URL...")
    result = website_agent(url)
    result["source"] = "whatsapp"
    result["original_message"] = whatsapp_message
    result["extracted_url"] = url

    print(f"\n{'='*50}")
    print("✅ TWO-AGENT TASK COMPLETE")
    print(f"{'='*50}")
    return result


# ============================================
# IMAGE AGENT - Extract URL from screenshot
# ============================================
def extract_url_from_image(image_path):
    print("\n🖼️ IMAGE AGENT: Reading screenshot...")

    with open(image_path, "rb") as f:
        image_data = base64.b64encode(f.read()).decode("utf-8")

    if image_path.lower().endswith('.png'):
        media_type = "image/png"
    elif image_path.lower().endswith(('.jpg', '.jpeg')):
        media_type = "image/jpeg"
    else:
        media_type = "image/png"

    response = client.chat.completions.create(
        model="meta-llama/llama-4-scout-17b-16e-instruct",
        messages=[
            {
                "role": "user",
                "content": [
                    {
                        "type": "image_url",
                        "image_url": {
                            "url": f"data:{media_type};base64,{image_data}"
                        }
                    },
                    {
                        "type": "text",
                        "text": """Look at this screenshot very carefully.
                        Find any URL, web link, or web address visible anywhere in the image.
                        Look for: http://, https://, www., or domain names like something.com
                        Return ONLY the URL you found, nothing else.
                        If you see multiple URLs, return the most suspicious looking one.
                        If no URL is visible, return exactly: NO_URL_FOUND"""
                    }
                ]
            }
        ],
        max_tokens=150
    )

    # raw output from the model may include extra text, newlines, punctuation, etc.
    extracted = response.choices[0].message.content.strip()
    # remove surrounding quotes and common trailing punctuation
    extracted = extracted.replace('"', '').replace("'", '').strip()

    # helper to clean and pick actual url portion
    def _sanitize(text):
        text = text.strip()
        # drop trailing punctuation
        text = text.rstrip('.,;:')
        # if we already have a clear http/https prefix, just return
        if text.lower().startswith(('http://', 'https://')):
            return text
        # try to extract an http(s) link via regex
        m = re.search(r"(https?://[^\s]+)", text)
        if m:
            return m.group(1)
        # fallback: look for www.domain style and add protocol
        m = re.search(r"(www\.[^\s]+)", text)
        if m:
            return 'http://' + m.group(1)
        return text

    # after initial sanitize, remove any stray whitespace characters
    # URLs should not contain spaces, so collapse them all
    extracted = _sanitize(extracted)
    extracted = re.sub(r"\s+", "", extracted)

    print(f"   ✅ Image Agent found URL: {extracted}")
    return extracted


# ============================================
# SCAN FROM IMAGE
# ============================================
def scan_from_image(image_path):
    print(f"\n{'='*50}")
    print(f"🖼️ IMAGE SCAN STARTED: {image_path}")
    print(f"{'='*50}")

    url = extract_url_from_image(image_path)

    if url == "NO_URL_FOUND" or "NO_URL" in url:
        return {
            "error": "No URL found in image",
            "message": "No URL or web link found in this screenshot. Please upload a screenshot that contains a URL or link."
        }

    print(f"\n🤝 Image Agent → Website Agent")
    print(f"   Passing URL: {url}")

    result = run_all_agents(url)
    result["scanned_from"] = "image"
    result["image_path"] = image_path
    result["extracted_url"] = url

    return result