#!/usr/bin/env python3
"""
Free, local reCAPTCHA v2 audio-challenge solver.

Strategy (the classic audio route):
  1. the widget must show the "I'm not a robot" checkbox (or the challenge frame);
     click it so the challenge frame opens,
  2. click the audio (headphones) button,
  3. download the mp3 the frame exposes in <audio src>,
  4. transcribe it locally with faster-whisper,
  5. type the answer into the response box and submit,
  6. read the token from the hidden g-recaptcha-response textarea.

This works for reCAPTCHA **v2 checkbox**. Invisible reCAPTCHA (size=invisible)
usually shows no audio button, so this solver only helps when the widget is visible.

Install:
    pip install faster-whisper
    # ffmpeg is only needed for the "small+" models; "tiny.en"/"base.en" work without it
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path

try:
    from playwright.sync_api import Page
except ImportError:
    Page = object  # type: ignore

MODEL_SIZE = os.environ.get("WHISPER_MODEL", "base.en")

_AUDIO_HINT = """
Return the transcription text only.
"""


class AudioSolveError(RuntimeError):
    pass


def _transcribe(mp3_path: str) -> str:
    try:
        from faster_whisper import WhisperModel
    except ImportError:
        raise AudioSolveError("faster-whisper not installed: pip install faster-whisper")
    model = WhisperModel(MODEL_SIZE, device="cpu", compute_type="int8")
    segments, _ = model.transcribe(mp3_path, language="en", beam_size=3, vad_filter=False)
    text = "".join(s.text for s in segments).strip().lower()
    text = re.sub(r"[^a-z0-9 ]", "", text)
    return text.strip()


def _find_frame(page: Page):
    for f in page.frames:
        if "recaptcha" in (f.url or "") and "bframe" in (f.url or ""):
            return f
    return None


def solve_audio(page: Page, out_dir: str = "/tmp") -> str:
    """Run the audio challenge on the currently open challenge frame; return the token."""
    frame = _find_frame(page)
    if frame is None:
        # try to reveal challenge: click the checkbox
        for sel in ["#recaptcha-anchor", "span.recaptcha-checkbox", "div.recaptcha-checkbox-border"]:
            try:
                page.frame_locator("iframe[src*='anchor']").locator(sel).first.click(timeout=3000)
                break
            except Exception:
                continue
        time.sleep(2)
        frame = _find_frame(page)
    if frame is None:
        raise AudioSolveError("no reCAPTCHA challenge frame found (invisible widget has no audio option)")

    # switch to audio challenge
    clicked = False
    for sel in ["#recaptcha-audio-button", "button#recaptcha-audio-button"]:
        try:
            frame.locator(sel).first.click(timeout=4000)
            clicked = True
            break
        except Exception:
            continue
    if not clicked:
        raise AudioSolveError("audio button not found in challenge frame")
    time.sleep(2.5)

    # download the audio
    audio_url = None
    for _ in range(10):
        try:
            audio_url = frame.locator("audio#audio-source, audio source").first.get_attribute("src", timeout=3000)
        except Exception:
            audio_url = None
        if audio_url:
            break
        time.sleep(1)
    if not audio_url:
        raise AudioSolveError("no audio source found")

    mp3 = str(Path(out_dir) / f"recaptcha_{int(time.time())}.mp3")
    resp = page.request.get(audio_url)
    Path(mp3).write_bytes(resp.body())

    answer = _transcribe(mp3)
    if not answer:
        raise AudioSolveError("transcription empty (challenge may be 'try again later')")

    # type answer + verify
    frame.locator("#audio-response").fill(answer)
    frame.locator("#recaptcha-verify-button").click()
    time.sleep(3)

    # read token from the parent page textarea
    for _ in range(10):
        token = page.evaluate(
            """() => { const t = document.querySelector('textarea[name="g-recaptcha-response"], #g-recaptcha-response'); return t ? t.value : ''; }"""
        )
        if token and len(token) > 20:
            return token
        time.sleep(1)
    raise AudioSolveError("no token after audio answer (wrong transcription?)")


if __name__ == "__main__":
    print("audio_solver.py ok; model =", MODEL_SIZE)
