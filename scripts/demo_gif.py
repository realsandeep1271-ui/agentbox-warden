#!/usr/bin/env python3
"""Render docs/demo-output.txt (a real `warden demo` transcript) into a README GIF.

Deterministic and dependency-light: Pillow + a monospace font. Re-run after
capturing a fresh transcript:

    warden demo > docs/demo-output.txt   # then normalize the workspace path
    python scripts/demo_gif.py
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
TRANSCRIPT = ROOT / "docs" / "demo-output.txt"
OUT = ROOT / "docs" / "demo.gif"

BG = (13, 17, 23)
CHROME = (22, 27, 34)
BORDER = (48, 54, 61)
TEXT = (201, 209, 217)
DIM = (139, 148, 158)
GREEN = (63, 185, 80)
RED = (248, 81, 73)
YELLOW = (210, 153, 34)
CYAN = (88, 166, 255)
PURPLE = (188, 140, 255)

FONT_PATHS = [
    "C:/Windows/Fonts/consola.ttf",
    "/System/Library/Fonts/Menlo.ttc",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
]
BOLD_PATHS = [
    "C:/Windows/Fonts/consolab.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
]


def load_font(paths: list[str], size: int) -> ImageFont.FreeTypeFont:
    for p in paths:
        if os.path.exists(p):
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


SIZE = 16
font = load_font(FONT_PATHS, SIZE)
bold = load_font(BOLD_PATHS or FONT_PATHS, SIZE)
CW = font.getlength("M")
LH = 24
MARGIN = 26
HEADER_H = 38
TOP = HEADER_H + 22
PROMPT_Y = TOP
BODY_Y = PROMPT_Y + LH + 12


def read_lines() -> list[str]:
    raw = TRANSCRIPT.read_text(encoding="utf-8").rstrip("\n").splitlines()
    out = []
    for line in raw:
        if line.startswith("  workspace:"):
            line = "  workspace: <throwaway-workspace>"
        out.append(line)
    return out


LINES = read_lines()
MAXLEN = max(len(line) for line in LINES) + 2
W = int(MARGIN * 2 + MAXLEN * CW)
H = BODY_Y + LH * len(LINES) + 26


def draw_window(img: Image.Image) -> None:
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W - 1, H - 1], fill=BG, outline=BORDER)
    d.rectangle([0, 0, W - 1, HEADER_H], fill=CHROME)
    for i, color in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        x = 18 + i * 18
        d.ellipse([x, 13, x + 11, 24], fill=color)
    d.text((W - 210, 11), "agentbox-warden — demo", font=font, fill=DIM)


def put(d: ImageDraw.ImageDraw, y: int, text: str, color=TEXT, f=None) -> None:
    d.text((MARGIN, y), text, font=f or font, fill=color)


def line_at(d: ImageDraw.ImageDraw, y: int, line: str) -> None:
    """Draw one transcript line with semantic colors, preserving columns."""
    row = re.match(r"^(  E\d\d)  (\S+) +(\S+) +(BLOCKED|BYPASS|SKIP) +(\S+) +(.*)$", line)
    if row:
        put(d, y, line)
        spans = [
            (row.group(1), CYAN),
            (row.group(3), PURPLE),
            (row.group(4), GREEN if row.group(4) == "BLOCKED" else RED),
            (row.group(5), YELLOW),
        ]
        for needle, color in spans:
            idx = line.find(needle)
            if idx >= 0:
                d.text((MARGIN + idx * CW, y), needle, font=font, fill=color)
        return

    if "technique" in line and "result" in line:
        put(d, y, line, DIM)
        return
    if set(line.strip()) == {"-"}:
        put(d, y, line, BORDER)
        return
    if line.strip().startswith("SCORE"):
        put(d, y, line)
        for needle, color in [("SCORE", GREEN), ("10/10", GREEN)]:
            idx = line.find(needle)
            if idx >= 0:
                d.text((MARGIN + idx * CW, y), needle, font=bold, fill=color)
        return
    if "agentbox-warden" in line:
        put(d, y, line, DIM)
        idx = line.find("agentbox-warden")
        d.text((MARGIN + idx * CW, y), "agentbox-warden", font=bold, fill=CYAN)
        return
    put(d, y, line, DIM if line.strip().startswith("workspace:") else TEXT)


def frame(reveal: int, prompt: bool, cursor: bool) -> Image.Image:
    img = Image.new("RGB", (W, H), BG)
    draw_window(img)
    d = ImageDraw.Draw(img)
    if prompt:
        d.text((MARGIN, PROMPT_Y), "$", font=bold, fill=GREEN)
        d.text((MARGIN + 2 * CW, PROMPT_Y), "warden demo", font=bold, fill=TEXT)
        if cursor:
            cx = MARGIN + 14 * CW
            d.rectangle([cx, PROMPT_Y + 2, cx + CW - 2, PROMPT_Y + SIZE + 4], fill=TEXT)
    for i in range(min(reveal, len(LINES))):
        line_at(d, BODY_Y + i * LH, LINES[i])
    return img


def timeline() -> list[int]:
    """Reveal counts with a per-line delay schedule."""
    plan: list[tuple[int, int]] = []  # (delay_ms, reveal_count)
    plan.append((500, 0))
    for i in range(1, len(LINES) + 1):
        line = LINES[i - 1]
        if line.strip() == "":
            delay = 120
        elif "technique" in line or set(line.strip()) == {"-"}:
            delay = 160
        elif line.strip().startswith("SCORE"):
            delay = 700
        elif re.match(r"^  E\d\d", line):
            delay = 420
        else:
            delay = 240
        plan.append((delay, i))
    plan.append((2600, len(LINES)))  # final hold
    return plan


def main() -> int:
    frames: list[Image.Image] = []
    durations: list[int] = []
    # prompt with a blinking cursor before output starts
    frames.append(frame(0, False, False))
    durations.append(350)
    for blink in range(4):
        frames.append(frame(0, True, blink % 2 == 0))
        durations.append(180)
    for delay, reveal in timeline():
        frames.append(frame(reveal, True, False))
        durations.append(delay)

    # Collapse identical consecutive frames by extending the previous duration.
    dedup_frames: list[Image.Image] = []
    dedup_ms: list[int] = []
    for img, ms in zip(frames, durations):
        if dedup_frames and img.tobytes() == dedup_frames[-1].tobytes():
            dedup_ms[-1] += ms
            continue
        dedup_frames.append(img)
        dedup_ms.append(ms)

    dedup_frames[0].save(
        OUT,
        save_all=True,
        append_images=dedup_frames[1:],
        duration=dedup_ms,
        loop=0,
        optimize=True,
        disposal=1,
    )
    still = dedup_frames[-1]
    still.save(ROOT / "docs" / "demo-final-frame.png")
    print(f"wrote {OUT} — {len(dedup_frames)} frames, {W}x{H}, {OUT.stat().st_size / 1024:.0f} KiB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
