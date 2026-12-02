"""
generate_demo_qrs.py
--------------------
Run once to create sample QR code images in demo_samples/.

Usage
-----
    python generate_demo_qrs.py

Outputs
-------
    demo_samples/safe_google.png          -> https://www.google.com
    demo_samples/homograph_apple.png      -> http://xn--pple-43d.com/login
    demo_samples/phishing_kyc.png         -> http://sbi-kyc-verify-update.xyz/auth
"""

import os
import sys
from pathlib import Path

try:
    import qrcode
    from PIL import Image
except ImportError:
    print("[ERROR] Required packages missing. Run: pip install qrcode Pillow")
    sys.exit(1)

# ── Samples definition ────────────────────────────────────────────────────────
SAMPLES: list[tuple[str, str]] = [
    ("safe_google.png",       "https://www.google.com"),
    ("homograph_apple.png",   "http://xn--pple-43d.com/login"),
    ("phishing_kyc.png",      "http://sbi-kyc-verify-update.xyz/auth"),
]

# ── Output directory ──────────────────────────────────────────────────────────
OUTPUT_DIR: Path = Path(__file__).resolve().parent / "demo_samples"


def _make_qr(data: str, output_path: Path) -> None:
    """Generate a high-contrast QR code image at *output_path*."""
    qr = qrcode.QRCode(
        version=None,          # auto-select smallest version that fits
        error_correction=qrcode.constants.ERROR_CORRECT_H,
        box_size=10,
        border=4,
    )
    qr.add_data(data)
    qr.make(fit=True)

    img: Image.Image = qr.make_image(fill_color="black", back_color="white")
    img = img.convert("RGB")
    img.save(str(output_path), format="PNG")


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Writing demo QR images to: {OUTPUT_DIR}\n")

    for filename, payload in SAMPLES:
        out_path = OUTPUT_DIR / filename
        _make_qr(payload, out_path)
        print(f"  [+] {filename:40s}  payload={payload}")

    print("\nDone. Upload these images in the Quishing Inspector tab to test decoding.")


if __name__ == "__main__":
    main()
