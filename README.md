# 🛡️ Testify by Trustify
### Test Before You Trust

> *"It takes ONE second to lose your password. Just 3 seconds to save it."*

An AI-powered cybersecurity platform that scans URLs for threats using 8 autonomous AI agents — and explains results in simple everyday language that anyone can understand.

---

## 🚀 What Makes Us Different

| Other Tools | Testify by Trustify |
|-------------|-------------------|
| Says UNSAFE | Says WHY it's unsafe |
| Technical jargon | Plain simple English |
| URL only | URL + WhatsApp + Screenshot |
| 1 AI model | 8 specialized AI agents |
| Just warns you | Warns + Explains + Teaches |

---

## ✨ Features

- 🔗 **URL Scanner** — Paste any link and get instant analysis
- 💬 **WhatsApp Scanner** — Paste entire message, AI finds hidden URL automatically
- 📸 **Image Scanner** — Upload screenshot, AI reads URL from image
- 🤖 **8 AI Agents** — Each agent has one specialized job
- 🔧 **6 Security Tools** — DNS, WHOIS, SSL, Port Scanner, Hash, IP Geolocation
- 🌑 **Dark Web Monitor** — Check if your email has been compromised
- ⚔️ **Attack Surface Map** — Identify vulnerabilities in any domain
- 💬 **Security Chatbot** — Ask anything about your scan result
- 👶 **Beginner/Pro Mode** — Simple or technical explanations

---

## 🤖 8-Agent Architecture

```
📱 WhatsApp Agent  → Extracts URL from WhatsApp messages
🖼️ Image Agent     → Reads URL from screenshots (Llama 4 Vision)
🌐 Website Agent   → Coordinates the full scan workflow
📡 Signal Agent    → Collects URL characteristics and signals
🧠 Reasoning Agent → Calculates risk score (0-100)
✍️ Narrative Agent → AI explains WHY in plain English (Groq)
🛡️ Action Agent    → AI recommends what to do RIGHT NOW (Groq)
📚 Learning Agent  → AI teaches how to stay safe in future (Groq)
```

---

## 🧠 AI Models Used

- **Llama 3.3 70B** via Groq API — Explanation, Action, Learning agents
- **Llama 4 Scout** via Groq API — Image scanning (vision model)
- **Groq LPU** — 10x faster than ChatGPT, responds in under 3 seconds

---

## 📊 Risk Scoring

```
0-34   → ✅ SAFE
35-69  → ⚠️ SUSPICIOUS  
70-100 → 🚨 DANGEROUS
```

Signals checked:
- SSL/HTTPS presence
- Suspicious keywords in URL
- Suspicious domain extensions (.xyz, .tk, .ml)
- Brand impersonation detection
- IP address instead of domain
- URL length analysis
- Known safe domain whitelist

---

## 🛠️ How to Run

### 1. Clone the repository
```bash
git clone https://github.com/yourusername/testify-by-trustify
cd testify-by-trustify
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Add your API key
Create a `.env` file:
```
GROQ_API_KEY=your_groq_api_key_here
```
Get free API key at: https://console.groq.com

### 4. Start the backend
```bash
python -m uvicorn main:app --reload --port 8000
```

### 5. Open the frontend
Open `testify_final.html` in Chrome

---

## 📁 Project Structure

```
testify-by-trustify/
├── agents.py           # 8 AI agents
├── main.py             # FastAPI backend
├── testify_final.html  # Complete frontend
├── requirements.txt    # Python dependencies
└── README.md           # This file
```

---

## 💰 Business Model

| Plan | Price | Features |
|------|-------|---------|
| Free | ₹0 | 10 scans/day |
| Pro | ₹99/month | Unlimited scans + WhatsApp + Image |
| Business | ₹999/month | Team dashboard + API access |
| Enterprise | Custom | Banks, Government, White-label |

---

## 🔮 Future Roadmap

- **Phase 2** — WhatsApp Bot (forward link → instant reply)
- **Phase 3** — Browser Extension (auto-warning on hover)
- **Phase 4** — Mobile App (photo → instant scan)
- **Phase 5** — Enterprise SaaS for banks and government

---

## 👥 Team CyberShield

Built with ❤️ at Hackathon 2026

*"The best protection is not a warning. The best protection is understanding."*

---

## 📄 License
MIT License — Free to use and modify
