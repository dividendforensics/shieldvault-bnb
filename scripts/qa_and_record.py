"""
Live Playwright Chromium QA + 4x 1440x900 Screenshots + Narrated 1920x1080 30fps MP4 Demo
for ShieldVault BNB v3.0 against the live GitHub Pages deployment.
"""

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", r"D:\Tools\playwright-browsers")
os.environ.setdefault("TEMP", r"D:\tmp")
os.environ.setdefault("TMP", r"D:\tmp")

import edge_tts
from playwright.async_api import async_playwright

LIVE_URL = sys.argv[1] if len(sys.argv) > 1 else "https://dividendforensics.github.io/shieldvault-bnb/"
OUT_ROOT = Path(r"D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01")
SHOT_DIR = OUT_ROOT / "screenshots"
VIDEO_DIR = OUT_ROOT / "video"
WORK_DIR = Path(r"D:\tmp\shieldvault-v2-video-work")
FFMPEG = r"D:\Tools\ffmpeg\ffmpeg.exe"
FFPROBE = r"D:\Tools\ffmpeg\ffprobe.exe"

for d in (SHOT_DIR, VIDEO_DIR, WORK_DIR):
    d.mkdir(parents=True, exist_ok=True)

NARRATION_CHAPTERS = [
    (
        "c1_intro",
        "Welcome to ShieldVault BNB version three, built fresh for the BNB Chain Privacy Hackathon AnomaPay track. "
        "It runs the official AnomaPay SDK two-zero-one and Rust WebAssembly bindings live in your browser.",
        "01  OVERVIEW  |  ShieldVault BNB v3.0 · Official AnomaPay Rust-WASM SDK",
    ),
    (
        "c2_shield",
        "Each recipient uses an official one-hundred-thirty-five-byte Base58 and CRC32 Anoma Pay Address, "
        "paired with real secp256k1 Pedersen commitments, a live Schnorr balance conservation proof, and "
        "an interactive SVG Merkle tree signed by the real ARM Rust-WASM TokenTransferAuthorization domain.",
        "02  ANOMA 135B & ARM WASM  |  Real Rust-WASM Signature & Pedersen NIZK",
    ),
    (
        "c3_redteam",
        "In the Nullifier Red-Team Lab, we claim Elena's shielded note, then launch a double-spend replay attack. "
        "The vault blocks it deterministically, and toggling the sanctioned exclusion list enforces Privacy Pools "
        "association-set compliance immediately.",
        "03  RED-TEAM LAB  |  Double-Spend & Sanctioned Deposit Blocked",
    ),
    (
        "c4_audit",
        "The five-check elliptic-curve auditor issues a single-recipient viewing-key receipt verifying both the "
        "Pedersen opening and the batch Schnorr conservation proof while keeping every sibling salary redacted. "
        "Injecting a one-dollar forgery triggers double forgery detection instantly.",
        "04  5-CHECK EC AUDITOR  |  Double Forgery Caught Simultaneously",
    ),
    (
        "c5_proofs",
        "Finally, six core invariants are formally proved UNSAT with Z3, cross-verified by an independent Python "
        "differential oracle matching TypeScript bit-for-bit, and anchored by clean Solidity zero-eight-twenty-four "
        "bytecode with zero warnings and one-click BSC Testnet ninety-seven deployment.",
        "05  Z3 6/6 · ORACLE · SOLC 0.8.24  |  TS === Python secp256k1",
    ),
]


async def synth_chapters():
    audio_info = []
    for key, text, caption in NARRATION_CHAPTERS:
        mp3_path = WORK_DIR / f"{key}.mp3"
        comm = edge_tts.Communicate(text=text, voice="en-US-AndrewNeural", rate="+5%")
        await comm.save(str(mp3_path))
        probe = subprocess.check_output(
            [
                FFPROBE,
                "-v",
                "error",
                "-show_entries",
                "format=duration",
                "-of",
                "default=noprint_wrappers=1:nokey=1",
                str(mp3_path),
            ],
            text=True,
        ).strip()
        dur = float(probe)
        audio_info.append({"key": key, "mp3": str(mp3_path), "duration": dur, "caption": caption})
        print(f"TTS {key}: {dur:.2f}s")
    return audio_info


async def capture_qa_and_video(audio_info):
    console_errors = []
    page_errors = []

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)

        # Pass 1: 1440x900 crisp QA & 4 screenshots
        ctx_qa = await browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
        page_qa = await ctx_qa.new_page()
        page_qa.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page_qa.on("pageerror", lambda err: page_errors.append(str(err)))

        await page_qa.goto(LIVE_URL, wait_until="load", timeout=60000)
        await page_qa.get_by_text("TokenTransferAuthorization").wait_for(timeout=30000)
        await page_qa.wait_for_timeout(500)

        overflow = await page_qa.evaluate(
            "document.documentElement.scrollWidth > window.innerWidth"
        )
        print(f"QA_OVERFLOW={overflow}")

        body_t1 = await page_qa.inner_text("body")
        assert "Anoma ARM WASM v2.0.1 READY" in body_t1, f"Expected Anoma ARM WASM READY! Got snippet: {body_t1[:400]}"
        assert "CRC32 VALID · 135 BYTES" in body_t1, "Expected 135-byte valid Anoma Pay Address!"
        assert "TokenTransferAuthorization" in body_t1, "Expected live ARM signature domain!"
        assert "HOMOMORPHIC BALANCE NIZK [VERIFIED]" in body_t1, "Expected NIZK VERIFIED banner!"
        assert "TS ≡ Python Oracle" in body_t1, "Expected Oracle pill!"

        # Verify live CRC32 tamper detection and restore
        await page_qa.get_by_role("button", name="Tamper 1 Char (CRC32)").click()
        await page_qa.wait_for_timeout(200)
        body_tamper_addr = await page_qa.inner_text("body")
        assert "CRC32 INVALID" in body_tamper_addr, "Expected CRC32 INVALID after tampering address!"
        await page_qa.get_by_role("button", name="Restore Valid").click()
        await page_qa.wait_for_timeout(200)
        body_restored_addr = await page_qa.inner_text("body")
        assert "CRC32 VALID · 135 BYTES" in body_restored_addr, "Expected CRC32 VALID after restore!"

        # Screenshot 1: Official AnomaPay 135B Decoder + ARM Rust-WASM Signature
        await page_qa.get_by_text("Official AnomaPay 135-Byte Address Decoder").scroll_into_view_if_needed()
        await page_qa.evaluate("window.scrollBy(0, -120)")
        await page_qa.wait_for_timeout(450)
        await page_qa.screenshot(path=str(SHOT_DIR / "01-shield-payroll-xray.png"))

        # Tab 2: Claim + Double-spend attack
        await page_qa.get_by_role("button", name="2. Nullifier & Red-Team Lab").click()
        await page_qa.wait_for_timeout(400)
        await page_qa.get_by_role("button", name="Generate Proof & Claim Note").click()
        await page_qa.wait_for_timeout(300)
        await page_qa.get_by_role("button", name="Simulate Double-Spend Attack").click()
        await page_qa.wait_for_timeout(400)
        body_t2 = await page_qa.inner_text("body")
        assert "DOUBLE_SPEND_REJECTED" in body_t2, "Expected DOUBLE_SPEND_REJECTED!"
        await page_qa.evaluate("window.scrollTo(0, 380)")
        await page_qa.wait_for_timeout(300)
        await page_qa.screenshot(path=str(SHOT_DIR / "02-nullifier-double-spend-defense.png"))

        await page_qa.locator('input[type="checkbox"]').first.check()
        await page_qa.wait_for_timeout(250)
        body_t2_sanc = await page_qa.inner_text("body")
        assert "SANCTIONED_DEPOSIT_REJECTED" in body_t2_sanc, "Expected SANCTIONED_DEPOSIT_REJECTED!"

        # Tab 3: 5-Check EC Selective Disclosure Auditor + Double Forgery Check
        await page_qa.get_by_role("button", name="3. 5-Check EC Auditor").click()
        await page_qa.wait_for_timeout(450)
        body_t3 = await page_qa.inner_text("body")
        assert "VERIFIED (5/5)" in body_t3 and "REDACTED" in body_t3, "Expected 5/5 VERIFIED + REDACTED!"
        await page_qa.evaluate("window.scrollTo(0, 420)")
        await page_qa.wait_for_timeout(350)
        await page_qa.screenshot(path=str(SHOT_DIR / "03-selective-disclosure-auditor.png"))

        await page_qa.get_by_role("button", name="Inject 1-Byte Tamper (+1 USDT Forgery)").click()
        await page_qa.wait_for_timeout(300)
        body_t3_tamper = await page_qa.inner_text("body")
        assert "DOUBLE FORGERY CAUGHT" in body_t3_tamper, "Expected DOUBLE FORGERY CAUGHT!"

        # Tab 4: Z3 6/6, Differential Oracle & Compiled Solidity 0.8.24
        await page_qa.get_by_role("button", name="4. Z3 6/6, Oracle & Solidity").click()
        await page_qa.wait_for_timeout(400)
        body_t4 = await page_qa.inner_text("body")
        assert "6/6 PROVED (UNSAT)" in body_t4, "Expected Z3 6/6!"
        assert "CROSS_LANGUAGE_MATCH" in body_t4, "Expected Oracle CROSS_LANGUAGE_MATCH!"
        await page_qa.evaluate("window.scrollTo(0, 430)")
        await page_qa.wait_for_timeout(350)
        await page_qa.screenshot(path=str(SHOT_DIR / "04-z3-proofs-and-solidity.png"))

        await ctx_qa.close()

        # Pass 2: Smooth 1920x1080 live browser video timed to narration
        rec_dir = WORK_DIR / "raw_video"
        rec_dir.mkdir(parents=True, exist_ok=True)
        ctx_vid = await browser.new_context(
            viewport={"width": 1920, "height": 1080},
            record_video_dir=str(rec_dir),
            record_video_size={"width": 1920, "height": 1080},
        )
        pv = await ctx_vid.new_page()
        await pv.goto(LIVE_URL, wait_until="load", timeout=60000)
        await pv.get_by_text("TokenTransferAuthorization").wait_for(timeout=30000)
        await pv.wait_for_timeout(500)

        # Chapter 1: Intro Hero
        await pv.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
        await pv.wait_for_timeout(int(audio_info[0]["duration"] * 1000))

        # Chapter 2: NIZK Banner + Interactive SVG Merkle Tree + Official 135B Decoder & ARM WASM
        await pv.evaluate("window.scrollTo({top: 900, behavior: 'smooth'})")
        await pv.wait_for_timeout(5000)
        await pv.evaluate("window.scrollTo({top: 1580, behavior: 'smooth'})")
        rem2 = max(1000, int(audio_info[1]["duration"] * 1000) - 5000)
        await pv.wait_for_timeout(rem2)

        # Chapter 3: Red-Team Lab
        await pv.evaluate("window.scrollTo({top: 280, behavior: 'smooth'})")
        await pv.get_by_role("button", name="2. Nullifier & Red-Team Lab").click()
        await pv.wait_for_timeout(1500)
        await pv.get_by_role("button", name="Generate Proof & Claim Note").click()
        await pv.wait_for_timeout(2000)
        await pv.get_by_role("button", name="Simulate Double-Spend Attack").click()
        await pv.wait_for_timeout(2500)
        await pv.locator('input[type="checkbox"]').first.check()
        rem3 = max(1000, int(audio_info[2]["duration"] * 1000) - 6000)
        await pv.wait_for_timeout(rem3)

        # Chapter 4: 5-Check EC Auditor
        await pv.get_by_role("button", name="3. 5-Check EC Auditor").click()
        await pv.wait_for_timeout(1500)
        await pv.evaluate("window.scrollTo({top: 390, behavior: 'smooth'})")
        await pv.wait_for_timeout(3000)
        await pv.get_by_role("button", name="Inject 1-Byte Tamper (+1 USDT Forgery)").click()
        rem4 = max(1000, int(audio_info[3]["duration"] * 1000) - 4500)
        await pv.wait_for_timeout(rem4)

        # Chapter 5: Z3 6/6, Oracle & Compiled Solidity
        await pv.get_by_role("button", name="4. Z3 6/6, Oracle & Solidity").click()
        await pv.wait_for_timeout(1000)
        await pv.evaluate("window.scrollTo({top: 380, behavior: 'smooth'})")
        await pv.wait_for_timeout(max(1500, int(audio_info[4]["duration"] * 1000) - 4500))
        await pv.evaluate("window.scrollTo({top: 900, behavior: 'smooth'})")
        await pv.wait_for_timeout(3500)

        video_obj = pv.video
        await ctx_vid.close()
        raw_webm = Path(await video_obj.path())
        await browser.close()

    print(f"CONSOLE_ERRORS={len(console_errors)}")
    print(f"PAGE_ERRORS={len(page_errors)}")
    if console_errors:
        print("CONSOLE_ERROR_DETAILS:", console_errors)
    if page_errors:
        print("PAGE_ERROR_DETAILS:", page_errors)
    assert len(console_errors) == 0, f"Console errors detected: {console_errors}"
    assert len(page_errors) == 0, f"Page errors detected: {page_errors}"
    assert not overflow, "Horizontal overflow detected!"
    return raw_webm


def build_final_mp4(raw_webm: Path, audio_info):
    concat_list = WORK_DIR / "audio_concat.txt"
    lines = []
    t_cursor = 0.0
    srt_lines = []
    for idx, ch in enumerate(audio_info, start=1):
        lines.append(f"file '{ch['mp3'].replace(chr(92), '/')}'")
        start_s = t_cursor
        end_s = t_cursor + ch["duration"]
        srt_lines.append(
            f"{idx}\n{fmt_srt(start_s)} --> {fmt_srt(end_s)}\n{ch['caption']}\n"
        )
        t_cursor = end_s

    concat_list.write_text("\n".join(lines), encoding="utf-8")
    merged_audio = WORK_DIR / "narration_full.mp3"
    subprocess.run(
        [
            FFMPEG,
            "-y",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(concat_list),
            "-c:a",
            "libmp3lame",
            "-b:a",
            "192k",
            str(merged_audio),
        ],
        check=True,
    )

    srt_path = WORK_DIR / "chapters.srt"
    srt_path.write_text("\n".join(srt_lines), encoding="utf-8")
    srt_escaped = str(srt_path).replace("\\", "/").replace(":", "\\:")

    out_mp4 = VIDEO_DIR / "shieldvault-bnb-demo-narrated.mp4"
    cmd = [
        FFMPEG,
        "-y",
        "-i",
        str(raw_webm),
        "-i",
        str(merged_audio),
        "-vf",
        (
            f"scale=1920:1080:flags=lanczos,fps=30,"
            f"subtitles='{srt_escaped}':force_style='FontName=Arial,FontSize=15,Bold=1,"
            f"PrimaryColour=&H000BB9F0&,BackColour=&HCC0D1117&,BorderStyle=3,Outline=1,Shadow=0,"
            f"MarginV=24,Alignment=2'"
        ),
        "-af",
        "loudnorm=I=-16:TP=-1.5:LRA=9",
        "-c:v",
        "libx264",
        "-preset",
        "medium",
        "-crf",
        "20",
        "-pix_fmt",
        "yuv420p",
        "-c:a",
        "aac",
        "-b:a",
        "192k",
        "-shortest",
        "-movflags",
        "+faststart",
        str(out_mp4),
    ]
    subprocess.run(cmd, check=True)
    print(f"FINAL_MP4={out_mp4}")

    probe_json = subprocess.check_output(
        [
            FFPROBE,
            "-v",
            "error",
            "-show_entries",
            "format=duration,size:stream=codec_name,width,height,avg_frame_rate",
            "-of",
            "json",
            str(out_mp4),
        ],
        text=True,
    )
    print("FFPROBE:", json.dumps(json.loads(probe_json), indent=2))
    vol = subprocess.run(
        [FFMPEG, "-i", str(out_mp4), "-af", "volumedetect", "-f", "null", "NUL"],
        capture_output=True,
        text=True,
    )
    for line in vol.stderr.splitlines():
        if "mean_volume" in line or "max_volume" in line:
            print("VOL:", line.strip())


def fmt_srt(sec: float) -> str:
    hrs = int(sec // 3600)
    mins = int((sec % 3600) // 60)
    s = int(sec % 60)
    ms = int(round((sec - int(sec)) * 1000))
    if ms >= 1000:
        ms = 999
    return f"{hrs:02d}:{mins:02d}:{s:02d},{ms:03d}"


async def main():
    audio_info = await synth_chapters()
    raw_webm = await capture_qa_and_video(audio_info)
    build_final_mp4(raw_webm, audio_info)


if __name__ == "__main__":
    asyncio.run(main())
