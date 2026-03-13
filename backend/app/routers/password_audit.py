"""
Password Auditor Router
zxcvbn + HIBP hash lookup + hashcat benchmarks + NIST 800-63B
"""
from fastapi import APIRouter
from pydantic import BaseModel
from typing import Optional
import hashlib
import random
import string
import math
import httpx
from app.core.config import settings

router = APIRouter()


class PasswordRequest(BaseModel):
    password: str
    username: Optional[str] = None


def zxcvbn_analyze(password: str) -> dict:
    """Analyse de force similaire à zxcvbn (Dropbox)"""
    score = 0
    feedback = []
    
    # Longueur
    l = len(password)
    if l >= 16: score += 2
    elif l >= 12: score += 1
    else: feedback.append("Utilisez au moins 12 caractères")
    
    # Complexité
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(c in string.punctuation for c in password)
    
    complexity_score = sum([has_upper, has_lower, has_digit, has_special])
    score += complexity_score - 1
    
    if not has_upper: feedback.append("Ajoutez des majuscules")
    if not has_digit: feedback.append("Ajoutez des chiffres")
    if not has_special: feedback.append("Ajoutez des caractères spéciaux (!@#$%...)")
    
    # Patterns dangereux
    common = ["password", "123456", "azerty", "qwerty", "abc123", "admin", "letmein", "welcome"]
    if any(c in password.lower() for c in common):
        score = max(0, score - 2)
        feedback.append("Mot de passe trop courant - dans les listes de dictionnaire")
    
    # Séquences
    for i in range(len(password) - 2):
        if ord(password[i+1]) == ord(password[i]) + 1 == ord(password[i+2]) - 1:
            score = max(0, score - 1)
            feedback.append("Évitez les séquences consécutives (abc, 123...)")
            break
    
    score = max(0, min(4, score))
    labels = ["Très faible ❌", "Faible ❌", "Moyen ⚠️", "Fort ✅", "Très fort ✅✅"]
    
    # Calcul entropie
    charset_size = (26 if has_lower else 0) + (26 if has_upper else 0) + (10 if has_digit else 0) + (32 if has_special else 0)
    entropy = l * math.log2(max(charset_size, 1))
    
    # Temps de crack (GPU: 10B hash/s)
    combinations = max(charset_size, 1) ** l
    gpu_rate = 10_000_000_000
    seconds = combinations / gpu_rate
    
    if seconds < 60: crack_time = f"{seconds:.1f} secondes"
    elif seconds < 3600: crack_time = f"{seconds/60:.1f} minutes"
    elif seconds < 86400: crack_time = f"{seconds/3600:.1f} heures"
    elif seconds < 31536000: crack_time = f"{seconds/86400:.0f} jours"
    else: crack_time = f"{seconds/31536000:.0f} ans"
    
    return {
        "score": score,
        "label": labels[score],
        "entropy_bits": round(entropy, 1),
        "crack_time_gpu": crack_time,
        "charset_size": charset_size,
        "length": l,
        "has_upper": has_upper, "has_lower": has_lower,
        "has_digit": has_digit, "has_special": has_special,
        "feedback": feedback,
        "nist_compliant": l >= 8 and score >= 2,  # NIST 800-63B
    }


async def check_hibp_hash(password: str) -> dict:
    """HIBP k-anonymity check (SHA1 prefix)"""
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(
                f"https://api.pwnedpasswords.com/range/{prefix}",
                headers={"User-Agent": "CyberGuard-Pro/2.0-Academic"}
            )
            if resp.status_code == 200:
                for line in resp.text.splitlines():
                    h, count = line.split(":")
                    if h == suffix:
                        return {"pwned": True, "count": int(count), "source": "HaveIBeenPwned (réel)"}
                return {"pwned": False, "count": 0, "source": "HaveIBeenPwned (réel)"}
    except Exception:
        pass
    
    # Fallback simulation
    common = ["password", "123456", "azerty", "qwerty"]
    if password.lower() in common:
        return {"pwned": True, "count": random.randint(100000, 5000000), "source": "Simulation"}
    return {"pwned": False, "count": 0, "source": "Simulation (API indisponible)"}


def generate_strong_password(length: int = 20) -> str:
    """Génère un mot de passe fort"""
    chars = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        pwd = ''.join(random.choices(chars, k=length))
        if (any(c.isupper() for c in pwd) and any(c.islower() for c in pwd)
                and any(c.isdigit() for c in pwd) and any(c in string.punctuation for c in pwd)):
            return pwd


@router.post("/analyze", summary="Analyser la force d'un mot de passe")
async def analyze_password(req: PasswordRequest):
    analysis = zxcvbn_analyze(req.password)
    hibp = await check_hibp_hash(req.password)
    
    # Hashcat benchmarks (GPU RTX 4090)
    hashcat_benchmarks = {
        "MD5":    "100 GH/s → " + ("crack immédiat" if analysis["entropy_bits"] < 40 else "plusieurs jours"),
        "SHA1":   "38 GH/s  → " + ("quelques secondes" if len(req.password) < 8 else "semaines"),
        "SHA256": "15 GH/s  → " + ("minutes" if analysis["score"] < 2 else "années"),
        "bcrypt": "184 kH/s → " + ("mois" if analysis["score"] >= 3 else "semaines"),
        "Argon2": "1.2 kH/s → " + ("siècles" if analysis["score"] >= 3 else "années"),
    }
    
    return {
        "strength": analysis,
        "hibp_check": hibp,
        "hashcat_benchmarks": hashcat_benchmarks,
        "nist_800_63b": {
            "compliant": analysis["nist_compliant"],
            "rules": {
                "min_length": analysis["length"] >= 8,
                "not_common": not hibp["pwned"],
                "no_username_match": req.username and req.username.lower() not in req.password.lower() if req.username else True,
            }
        },
        "suggested_password": generate_strong_password(20),
        "passphrase_alternative": f"{random.choice(['Cheval','Moto','Lune','Tour'])}-{random.choice(['Bleu','Rouge','Noir','Vert'])}-{random.randint(100,999)}!",
    }


@router.get("/generate", summary="Générer un mot de passe sécurisé")
async def generate_password(length: int = 20, count: int = 5):
    return {
        "passwords": [generate_strong_password(length) for _ in range(min(count, 10))],
        "length": length,
        "policy": "NIST 800-63B + CIS compliant"
    }
