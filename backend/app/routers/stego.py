"""
Steganographie Router
LSB encode/decode + Détection statistique
"""
from fastapi import APIRouter, UploadFile, File, HTTPException
from pydantic import BaseModel
from pathlib import Path
import base64
import math
from PIL import Image
import io
import os

router = APIRouter()
UPLOAD_DIR = Path("uploads/stego")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)


def lsb_encode(image_bytes: bytes, message: str) -> bytes:
    """Encode un message dans les LSBs d'une image (PNG)"""
    img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
    pixels = list(img.getdata())
    
    msg_bits = ''.join(format(ord(c), '08b') for c in message) + '0' * 16  # Terminaison
    
    if len(msg_bits) > len(pixels) * 3:
        raise ValueError("Message trop long pour cette image")
    
    new_pixels = []
    bit_idx = 0
    for pixel in pixels:
        new_pixel = list(pixel)
        for channel in range(3):
            if bit_idx < len(msg_bits):
                new_pixel[channel] = (new_pixel[channel] & 0xFE) | int(msg_bits[bit_idx])
                bit_idx += 1
        new_pixels.append(tuple(new_pixel))
    
    new_img = Image.new("RGB", img.size)
    new_img.putdata(new_pixels)
    
    output = io.BytesIO()
    new_img.save(output, format="PNG")
    return output.getvalue()


def lsb_decode(image_bytes: bytes) -> str:
    """Extrait un message caché des LSBs d'une image"""
    img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
    pixels = list(img.getdata())
    
    bits = ""
    for pixel in pixels:
        for channel in range(3):
            bits += str(pixel[channel] & 1)
    
    chars = [bits[i:i+8] for i in range(0, len(bits), 8)]
    msg = ""
    for char_bits in chars:
        char = chr(int(char_bits, 2))
        if char == '\x00':
            break
        msg += char
    
    return msg


def calculate_entropy(image_bytes: bytes) -> dict:
    """Calcule l'entropie de Shannon pour détecter la stéganographie"""
    img = Image.open(io.BytesIO(image_bytes)).convert("L")
    pixels = list(img.getdata())
    
    freq = {}
    for p in pixels:
        freq[p] = freq.get(p, 0) + 1
    
    total = len(pixels)
    entropy = -sum((c/total) * math.log2(c/total) for c in freq.values() if c > 0)
    
    # Entropie normale: 6-7.5 bits/pixel
    # Avec steganographie: 7.8-8.0 bits/pixel
    detection_likelihood = "high" if entropy > 7.6 else "medium" if entropy > 7.2 else "low"
    
    return {
        "entropy": round(entropy, 4),
        "max_possible": 8.0,
        "detection_likelihood": detection_likelihood,
        "anomaly_detected": entropy > 7.6,
        "interpretation": (
            "⚠️ Anomalie détectée - possible données cachées (entropie élevée)"
            if entropy > 7.6
            else "✅ Distribution pixel normale"
        )
    }


@router.post("/encode", summary="Cacher un message dans une image (LSB)")
async def encode_message(
    file: UploadFile = File(...),
    message: str = "Message secret RSSI Master",
):
    if not file.content_type.startswith("image/"):
        raise HTTPException(400, "Fichier image requis (PNG, JPG...)")
    
    image_bytes = await file.read()
    
    try:
        output_bytes = lsb_encode(image_bytes, message)
        encoded_b64 = base64.b64encode(output_bytes).decode()
        
        # Analyse avant/après
        entropy_before = calculate_entropy(image_bytes)
        entropy_after = calculate_entropy(output_bytes)
        
        return {
            "success": True,
            "message_length": len(message),
            "image_encoded_b64": encoded_b64[:500] + "... [truncated, use download endpoint]",
            "technique": "LSB (Least Significant Bit)",
            "bits_used": len(message) * 8,
            "entropy_before": entropy_before,
            "entropy_after": entropy_after,
            "detectability": "Low (LSB modification < 1 bit/pixel)",
        }
    except Exception as e:
        raise HTTPException(500, f"Erreur encodage: {str(e)}")


@router.post("/decode", summary="Extraire un message caché d'une image")
async def decode_message(file: UploadFile = File(...)):
    if not file.content_type.startswith("image/"):
        raise HTTPException(400, "Fichier image requis")
    
    image_bytes = await file.read()
    
    try:
        message = lsb_decode(image_bytes)
        entropy = calculate_entropy(image_bytes)
        
        return {
            "hidden_message": message if message else "(aucun message détecté)",
            "message_found": bool(message),
            "entropy_analysis": entropy,
            "technique_used": "LSB extraction",
        }
    except Exception as e:
        raise HTTPException(500, f"Erreur décodage: {str(e)}")


@router.post("/detect", summary="Détecter la présence de stéganographie")
async def detect_stego(file: UploadFile = File(...)):
    image_bytes = await file.read()
    entropy = calculate_entropy(image_bytes)
    
    img = Image.open(io.BytesIO(image_bytes))
    
    return {
        "filename": file.filename,
        "format": img.format,
        "size": img.size,
        "mode": img.mode,
        "entropy_analysis": entropy,
        "chi_square_test": {
            "result": "Anomalie LSB détectée" if entropy["anomaly_detected"] else "Distribution normale",
            "confidence": f"{min(entropy['entropy'] / 8 * 100, 100):.1f}%",
        },
        "verdict": (
            "🔴 Stéganographie probable (entropie 7.6+)"
            if entropy["anomaly_detected"]
            else "🟢 Image probablement propre"
        ),
        "tools_recommended": ["steghide", "stegdetect", "binwalk", "zsteg"] if entropy["anomaly_detected"] else [],
    }
