#!/usr/bin/env python3
"""
Zero-token local OCR helper for PentAGI agents.
Extracts text from images (PNG/JPG/WEBP/BMP/TIFF) and PDFs (via pdftoppm)
using local Tesseract OCR so no LLM image tokens or extra RPM calls are spent.
"""
import argparse
import os
import subprocess
import sys
import tempfile


def ocr_image(path: str, lang: str, psm: int) -> str:
    try:
        from PIL import Image, ImageOps
        import pytesseract
    except ImportError:
        out = subprocess.check_output(
            ["tesseract", path, "stdout", "-l", lang, "--psm", str(psm)],
            stderr=subprocess.DEVNULL,
            timeout=30,
        )
        return out.decode("utf-8", errors="replace").strip()

    img = Image.open(path)
    img = ImageOps.grayscale(img)
    return pytesseract.image_to_string(img, lang=lang, config=f"--psm {psm}").strip()


def ocr_pdf(path: str, lang: str, psm: int, max_pages: int) -> str:
    chunks = []
    with tempfile.TemporaryDirectory(prefix="ocr-pdf-") as tmp:
        subprocess.run(
            ["pdftoppm", "-png", "-r", "150", "-f", "1", "-l", str(max_pages), path, os.path.join(tmp, "page")],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=60,
        )
        pages = sorted(f for f in os.listdir(tmp) if f.endswith(".png"))
        for idx, name in enumerate(pages, 1):
            text = ocr_image(os.path.join(tmp, name), lang, psm)
            if text:
                chunks.append(f"--- Page {idx} ---\n{text}")
    return "\n\n".join(chunks)


def main() -> int:
    parser = argparse.ArgumentParser(description="Local zero-token OCR reader (Tesseract)")
    parser.add_argument("path", help="Image or PDF file path")
    parser.add_argument("--lang", default="eng", help="Tesseract language code (default: eng)")
    parser.add_argument("--psm", type=int, default=6, help="Tesseract page segmentation mode (default: 6)")
    parser.add_argument("--max-pages", type=int, default=5, help="Max PDF pages to OCR (default: 5)")
    parser.add_argument("--max-chars", type=int, default=6000, help="Truncate output to keep tokens tight")
    args = parser.parse_args()

    if not os.path.isfile(args.path):
        print(f"File not found: {args.path}", file=sys.stderr)
        return 1

    ext = os.path.splitext(args.path)[1].lower()
    if ext == ".pdf":
        text = ocr_pdf(args.path, args.lang, args.psm, args.max_pages)
    else:
        text = ocr_image(args.path, args.lang, args.psm)

    if len(text) > args.max_chars:
        text = text[: args.max_chars] + f"\n... [truncated at {args.max_chars} chars]"
    print(text if text else "[OCR] No readable text detected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
