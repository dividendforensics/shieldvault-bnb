"""
Live Playwright Chromium QA + Desktop/Mobile Geometry & Overlap Checks +
4x 1440x900 Screenshots + Narrated 1920x1080 30fps MP4 Demo for ShieldVault BNB v4.0.

Usage:
  python scripts/qa_and_record.py --qa-only [URL]
  python scripts/qa_and_record.py [URL]
"""

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path

os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", r"D:\Tools\playwright-browsers")
os.environ.setdefault("TEMP", r"D:\tmp")
os.environ.setdefault("TMP", r"D:\tmp")

import edge_tts
from playwright.async_api import async_playwright

ARGS = [a for a in sys.argv[1:] if a != "--qa-only"]
QA_ONLY = "--qa-only" in sys.argv[1:]
LIVE_URL = ARGS[0] if ARGS else "https://dividendforensics.github.io/shieldvault-bnb/"
OUT_ROOT = Path(r"D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01")
SHOT_DIR = OUT_ROOT / "screenshots"
VIDEO_DIR = OUT_ROOT / "video"
WORK_DIR = Path(r"D:\tmp\shieldvault-v4-video-work")
FFMPEG = r"D:\Tools\ffmpeg\ffmpeg.exe"
FFPROBE = r"D:\Tools\ffmpeg\ffprobe.exe"

for d in (SHOT_DIR, VIDEO_DIR, WORK_DIR):
    d.mkdir(parents=True, exist_ok=True)

NARRATION_CHAPTERS = [
    (
        "c1_intro",
        "Welcome to ShieldVault BNB version four point three, built for the BNB Chain Privacy Hackathon AnomaPay track. "
        "It executes the full official AnomaPay SDK two-zero-one and Rust WebAssembly bindings live in the browser, "
        "with CSPRNG keys and zero fake transaction hashes.",
        "01  OVERVIEW  |  ShieldVault BNB v4.3 · Full ARM Rust-WASM 2.0.0",
    ),
    (
        "c2_shield",
        "Every payout creates a real ARM Resource, encrypts its memo with ARM Ciphertext, and authorizes an ActionTree "
        "verified by AuthorityVerifyingKey. Decrypting with the recipient key succeeds, while a wrong key is rejected. "
        "The one-hundred-thirty-five-byte Base58 CRC32 Pay Address detects even a single-character tamper immediately.",
        "02  ARM WASM & 135B PAY-ADDRESS  |  Ciphertext Decrypt & CRC32 Check",
    ),
    (
        "c3_redteam",
        "In the Red-Team Lab, we claim a note, trigger a double-spend replay attack, and launch a one-million-dollar "
        "negative modular wraparound inflation attack. Schnorr balance checks alone get fooled, but our sixty-four-bit "
        "Chaum-Pedersen OR range proof blocks it deterministically. Sanctioned deposits are also rejected.",
        "03  RED-TEAM LAB  |  Double-Spend, ASP & Mod-N Inflation Blocked",
    ),
    (
        "c4_audit",
        "The seven-check ARM-signed selective-disclosure auditor verifies the ARM signature, full-batch Merkle leaf binding, "
        "all sixty-four-bit range proofs, and the Pedersen opening while keeping sibling salaries redacted. "
        "Forging a salary by one dollar fails immediately.",
        "04  7-CHECK ARM AUDITOR  |  Signed Receipts & Forgery Detection",
    ),
    (
        "c5_proofs",
        "Finally, Z3 proves four UNSAT safety theorems and two SAT concrete witnesses using exact widened bitvectors. "
        "An independent Python oracle matches TypeScript across all three-hundred-twenty Sigma OR bits. "
        "Our unified eighteen-decimal end-to-end test feeds a real browser-generated batch into ShieldVaultPool on Anvil Chain-97, "
        "passes fifteen Foundry tests with ten thousand uint128 fuzz runs, and receives HTTP 200 fee and duration quotes live from AnomaPay v2.",
        "05  Z3 · 18-DEC INTEGRATED E2E · ANOMAPAY V2 200 OK  |  v4.3",
    ),
]

OVERLAP_JS = """
() => {
  const els = Array.from(document.querySelectorAll('button, input, a, span.badge, span.proof-pill'))
    .filter((el) => {
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) return false;
      const r = el.getBoundingClientRect();
      return r.width > 1 && r.height > 1;
    });
  const overlaps = [];
  for (let i = 0; i < els.length; i++) {
    const a = els[i];
    const ra = a.getBoundingClientRect();
    for (let j = i + 1; j < els.length; j++) {
      const b = els[j];
      if (a.contains(b) || b.contains(a)) continue;
      const rb = b.getBoundingClientRect();
      const ix = Math.min(ra.right, rb.right) - Math.max(ra.left, rb.left);
      const iy = Math.min(ra.bottom, rb.bottom) - Math.max(ra.top, rb.top);
      if (ix > 2 && iy > 2) {
        overlaps.push({
          a: (a.innerText || a.getAttribute('aria-label') || a.tagName).trim().slice(0, 40),
          b: (b.innerText || b.getAttribute('aria-label') || b.tagName).trim().slice(0, 40),
          ix: Math.round(ix * 10) / 10,
          iy: Math.round(iy * 10) / 10,
        });
      }
    }
  }
  return {
    overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
    overlaps,
  };
}
"""


async def synth_chapters():
    audio_info = []
    for key, text, caption in NARRATION_CHAPTERS:
        mp3_path = WORK_DIR / f"{key}.mp3"
        comm = edge_tts.Communicate(text=text, voice="en-US-AndrewNeural", rate="+6%")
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


async def check_geometry(page, label: str, results: list):
    res = await page.evaluate(OVERLAP_JS)
    print(
        f"GEOM [{label}]: overflow={res['overflow']} "
        f"({res['scrollWidth']}/{res['innerWidth']}) overlaps={len(res['overlaps'])}"
    )
    if res["overlaps"]:
        print(f"OVERLAP_DETAILS [{label}]:", json.dumps(res["overlaps"][:10], ensure_ascii=False))
    results.append((label, res))


async def capture_qa_and_video(audio_info):
    console_errors = []
    page_errors = []
    geom_desktop = []
    geom_mobile = []
    raw_webm = None

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)

        # Pass 1: 1440x900 functional QA + overlap checks + optional screenshots
        ctx_qa = await browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
        page_qa = await ctx_qa.new_page()
        page_qa.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page_qa.on("pageerror", lambda err: page_errors.append(str(err)))

        t0 = time.perf_counter()
        await page_qa.goto(LIVE_URL, wait_until="load", timeout=60000)
        await page_qa.get_by_text("ARM ACTION AUTH VERIFIED (TokenTransferAuthorization):").wait_for(timeout=30000)
        init_ms = (time.perf_counter() - t0) * 1000
        print(f"INIT_READY_MS={init_ms:.1f}")
        await page_qa.wait_for_timeout(450)

        body_t1 = await page_qa.inner_text("body")
        assert "ARM WASM v2.0.0 READY" in body_t1, f"Expected ARM WASM READY! Snippet: {body_t1[:400]}"
        assert "Z3 4 UNSAT + 2 SAT" in body_t1, "Expected Z3 4 UNSAT + 2 SAT pill!"
        assert "CRC32 VALID · 135 B" in body_t1, "Expected 135 B Pay Address badge!"
        assert "TokenTransferAuthorization" in body_t1, "Expected ARM authorization domain!"
        assert "0x5h1e1d" not in body_t1.lower(), "Fake TX hash detected!"

        # Ciphertext decrypt valid + wrong key
        await page_qa.get_by_role("button", name="Decrypt Note #1 (Valid Key)").click()
        await page_qa.wait_for_timeout(200)
        assert "ARM Ciphertext.decrypt() SUCCESS" in await page_qa.inner_text("body"), "Valid decrypt failed!"
        await page_qa.get_by_role("button", name="Decrypt Note #1 (Wrong Key)").click()
        await page_qa.wait_for_timeout(200)
        assert "ARM Ciphertext.decrypt() REJECTED wrong key" in await page_qa.inner_text("body"), "Wrong key was not rejected!"

        # CRC32 tamper & restore
        await page_qa.get_by_role("button", name="Tamper 1 Char").click()
        await page_qa.wait_for_timeout(200)
        assert "CRC32 INVALID" in await page_qa.inner_text("body"), "CRC32 tamper not detected!"
        await page_qa.get_by_role("button", name="Restore").click()
        await page_qa.wait_for_timeout(200)
        assert "CRC32 VALID · 135 B" in await page_qa.inner_text("body"), "CRC32 restore failed!"

        await check_geometry(page_qa, "desktop-tab1", geom_desktop)
        if not QA_ONLY:
            await page_qa.get_by_text("Private Vault Notes & ARM Ciphertext Decrypt").scroll_into_view_if_needed()
            await page_qa.evaluate("window.scrollBy(0, -100)")
            await page_qa.wait_for_timeout(350)
            await page_qa.screenshot(path=str(SHOT_DIR / "01-shield-payroll-xray.png"))

        # Tab 2: Claim + Double-Spend + Mod-N Inflation + Sanctioned Exclusion
        await page_qa.get_by_role("button", name="2. Nullifier & Red-Team Lab").click()
        await page_qa.wait_for_timeout(300)
        await page_qa.get_by_role("button", name="Claim Note (Local)").click()
        await page_qa.wait_for_timeout(250)
        assert "SPEND_CONFIRMED" in await page_qa.inner_text("body"), "Expected SPEND_CONFIRMED!"
        await page_qa.get_by_role("button", name="Double-Spend Attack").click()
        await page_qa.wait_for_timeout(250)
        assert "DOUBLE_SPEND_REJECTED" in await page_qa.inner_text("body"), "Expected DOUBLE_SPEND_REJECTED!"
        await page_qa.get_by_role("button", name="Mod-N Inflation Attack").click()
        await page_qa.wait_for_timeout(500)
        body_t2 = await page_qa.inner_text("body")
        assert "MOD-N WRAP ATTACK BLOCKED BY RANGE64" in body_t2, "Expected Mod-N wrap banner!"
        assert "FOOLED!" in body_t2 and "BLOCKED!" in body_t2, "Expected FOOLED! and BLOCKED! contrast!"
        await page_qa.locator('input[type="checkbox"]').first.check()
        await page_qa.wait_for_timeout(250)
        assert "SANCTIONED_DEPOSIT_REJECTED" in await page_qa.inner_text("body"), "Expected SANCTIONED_DEPOSIT_REJECTED!"

        await check_geometry(page_qa, "desktop-tab2", geom_desktop)
        if not QA_ONLY:
            await page_qa.evaluate("window.scrollTo(0, 380)")
            await page_qa.wait_for_timeout(300)
            await page_qa.screenshot(path=str(SHOT_DIR / "02-nullifier-double-spend-defense.png"))

        # Tab 3: 7-Check ARM-Signed Auditor
        await page_qa.get_by_role("button", name="3. 7-Check Signed Auditor").click()
        await page_qa.wait_for_timeout(350)
        body_t3 = await page_qa.inner_text("body")
        assert "VERIFIED (7/7)" in body_t3 and "REDACTED" in body_t3, "Expected VERIFIED (7/7) + REDACTED!"
        await page_qa.get_by_role("button", name="Forge Salary (+1 USDT Tamper)").click()
        await page_qa.wait_for_timeout(250)
        body_t3_tamper = await page_qa.inner_text("body")
        assert "FORGERY CAUGHT" in body_t3_tamper and "FAIL" in body_t3_tamper, "Expected FORGERY CAUGHT!"
        await check_geometry(page_qa, "desktop-tab3", geom_desktop)
        if not QA_ONLY:
            await page_qa.evaluate("window.scrollTo(0, 420)")
            await page_qa.wait_for_timeout(300)
            await page_qa.screenshot(path=str(SHOT_DIR / "03-selective-disclosure-auditor.png"))

        await page_qa.get_by_role("button", name="Issue Authentic ARM-Signed Receipt").click()
        await page_qa.wait_for_timeout(350)
        assert "VERIFIED (7/7)" in await page_qa.inner_text("body"), "Receipt restore failed!"
        await page_qa.get_by_role("button", name="Scope: Aggregate Batch Total Only").click()
        await page_qa.wait_for_timeout(350)
        body_t3_batch = await page_qa.inner_text("body")
        assert "VERIFIED (7/7)" in body_t3_batch and "ALL INDIVIDUALS REDACTED" in body_t3_batch, "Batch scope failed!"

        # Tab 4: Z3, Oracle & Foundry EVM
        await page_qa.get_by_role("button", name="4. Z3, Oracle & Foundry EVM").click()
        await page_qa.wait_for_timeout(350)
        body_t4 = await page_qa.inner_text("body")
        body_t4_up = body_t4.upper()
        assert "4 UNSAT SAFETY PROOFS + 2 SAT CONCRETE WITNESSES" in body_t4_up, "Expected honest Z3 status!"
        assert "CROSS_LANGUAGE_MATCH (TS === PYTHON SECP256K1 V4.3)" in body_t4_up, "Expected v4.3 oracle match!"
        assert "320 SIGMA OR BITS" in body_t4_up, "Expected 320 Sigma OR bits!"
        assert "ANVIL E2E: PASS" in body_t4_up, "Expected ANVIL E2E: PASS!"
        assert "INTEGRATED E2E: PASS" in body_t4_up, "Expected INTEGRATED E2E: PASS!"
        assert "ESTIMATE-FEE HTTP 200" in body_t4_up, "Expected estimate-fee HTTP 200!"
        assert "ESTIMATE-DURATION HTTP 200" in body_t4_up, "Expected estimate-duration HTTP 200!"
        assert "NO GROTH16/RISC0 VERIFIER ON-CHAIN YET" in body_t4_up, "Expected explicit off-chain ZK disclosure!"
        assert "NOT AN UNLINKABLE MIXER" in body_t4_up, "Expected explicit leafIndex linkability disclosure!"
        assert "REVEAL LEAFINDEX, RECIPIENT & AMOUNT PUBLICLY" in body_t4_up, "Expected explicit on-chain privacy scope disclosure!"
        await check_geometry(page_qa, "desktop-tab4", geom_desktop)
        if not QA_ONLY:
            await page_qa.evaluate("window.scrollTo(0, 400)")
            await page_qa.wait_for_timeout(300)
            await page_qa.screenshot(path=str(SHOT_DIR / "04-z3-proofs-and-solidity.png"))

        await ctx_qa.close()

        # Pass 2: Mobile 390x844 geometry & overlap check across all 4 tabs
        ctx_mob = await browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=1)
        page_mob = await ctx_mob.new_page()
        page_mob.on("console", lambda msg: console_errors.append(f"[mobile] {msg.text}") if msg.type == "error" else None)
        page_mob.on("pageerror", lambda err: page_errors.append(f"[mobile] {err}"))
        await page_mob.goto(LIVE_URL, wait_until="load", timeout=60000)
        await page_mob.get_by_text("ARM ACTION AUTH VERIFIED (TokenTransferAuthorization):").wait_for(timeout=30000)
        await page_mob.wait_for_timeout(350)
        await check_geometry(page_mob, "mobile-tab1", geom_mobile)
        for tab_name, lbl in [
            ("2. Nullifier & Red-Team Lab", "mobile-tab2"),
            ("3. 7-Check Signed Auditor", "mobile-tab3"),
            ("4. Z3, Oracle & Foundry EVM", "mobile-tab4"),
        ]:
            await page_mob.get_by_role("button", name=tab_name).click()
            await page_mob.wait_for_timeout(300)
            await check_geometry(page_mob, lbl, geom_mobile)
        await ctx_mob.close()

        # Pass 3: Smooth 1920x1080 live browser video timed to narration
        if not QA_ONLY:
            rec_dir = WORK_DIR / "raw_video"
            rec_dir.mkdir(parents=True, exist_ok=True)
            ctx_vid = await browser.new_context(
                viewport={"width": 1920, "height": 1080},
                record_video_dir=str(rec_dir),
                record_video_size={"width": 1920, "height": 1080},
            )
            pv = await ctx_vid.new_page()
            await pv.goto(LIVE_URL, wait_until="load", timeout=60000)
            await pv.get_by_text("ARM ACTION AUTH VERIFIED (TokenTransferAuthorization):").wait_for(timeout=30000)
            await pv.wait_for_timeout(450)

            # Chapter 1: Hero & Metrics
            await pv.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
            await pv.wait_for_timeout(int(audio_info[0]["duration"] * 1000))

            # Chapter 2: Tab 1 ARM Ciphertext decrypt + Pay Address CRC32 tamper/restore
            await pv.evaluate("window.scrollTo({top: 1020, behavior: 'smooth'})")
            await pv.wait_for_timeout(1800)
            await pv.get_by_role("button", name="Decrypt Note #1 (Valid Key)").click()
            await pv.wait_for_timeout(3000)
            await pv.get_by_role("button", name="Decrypt Note #1 (Wrong Key)").click()
            await pv.wait_for_timeout(3000)
            await pv.evaluate("window.scrollTo({top: 1850, behavior: 'smooth'})")
            await pv.get_by_role("button", name="Tamper 1 Char").click()
            await pv.wait_for_timeout(2400)
            await pv.get_by_role("button", name="Restore").click()
            rem2 = max(1000, int(audio_info[1]["duration"] * 1000) - 10200)
            await pv.wait_for_timeout(rem2)

            # Chapter 3: Tab 2 Red-Team Lab
            await pv.evaluate("window.scrollTo({top: 260, behavior: 'smooth'})")
            await pv.get_by_role("button", name="2. Nullifier & Red-Team Lab").click()
            await pv.wait_for_timeout(1200)
            await pv.get_by_role("button", name="Claim Note (Local)").click()
            await pv.wait_for_timeout(1800)
            await pv.get_by_role("button", name="Double-Spend Attack").click()
            await pv.wait_for_timeout(2000)
            await pv.get_by_role("button", name="Mod-N Inflation Attack").click()
            await pv.wait_for_timeout(2800)
            await pv.locator('input[type="checkbox"]').first.check()
            rem3 = max(1000, int(audio_info[2]["duration"] * 1000) - 7800)
            await pv.wait_for_timeout(rem3)

            # Chapter 4: Tab 3 7-Check Auditor
            await pv.get_by_role("button", name="3. 7-Check Signed Auditor").click()
            await pv.wait_for_timeout(1400)
            await pv.evaluate("window.scrollTo({top: 380, behavior: 'smooth'})")
            await pv.wait_for_timeout(2800)
            await pv.get_by_role("button", name="Forge Salary (+1 USDT Tamper)").click()
            await pv.wait_for_timeout(2800)
            rem4 = max(1000, int(audio_info[3]["duration"] * 1000) - 7000)
            await pv.wait_for_timeout(rem4)

            # Chapter 5: Tab 4 Z3, Oracle & Foundry/Anvil
            await pv.get_by_role("button", name="4. Z3, Oracle & Foundry EVM").click()
            await pv.wait_for_timeout(1000)
            await pv.evaluate("window.scrollTo({top: 360, behavior: 'smooth'})")
            half5 = max(1500, int(audio_info[4]["duration"] * 500))
            await pv.wait_for_timeout(half5)
            await pv.evaluate("window.scrollTo({top: 1080, behavior: 'smooth'})")
            await pv.wait_for_timeout(max(2000, int(audio_info[4]["duration"] * 1000) - half5 + 1500))

            video_obj = pv.video
            await ctx_vid.close()
            raw_webm = Path(await video_obj.path())

        await browser.close()

    desktop_overflow = any(r["overflow"] for _, r in geom_desktop)
    mobile_overflow = any(r["overflow"] for _, r in geom_mobile)
    overlap_total = sum(len(r["overlaps"]) for _, r in geom_desktop + geom_mobile)

    print(f"QA_OVERFLOW_DESKTOP={desktop_overflow}")
    print(f"QA_OVERFLOW_MOBILE={mobile_overflow}")
    print(f"QA_OVERLAP_COUNT={overlap_total}")
    print(f"CONSOLE_ERRORS={len(console_errors)}")
    print(f"PAGE_ERRORS={len(page_errors)}")
    if console_errors:
        print("CONSOLE_ERROR_DETAILS:", console_errors)
    if page_errors:
        print("PAGE_ERROR_DETAILS:", page_errors)

    assert len(console_errors) == 0, f"Console errors detected: {console_errors}"
    assert len(page_errors) == 0, f"Page errors detected: {page_errors}"
    assert not desktop_overflow, "Desktop horizontal overflow detected!"
    assert not mobile_overflow, "Mobile horizontal overflow detected!"
    assert overlap_total == 0, f"Element overlap detected ({overlap_total})!"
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
    audio_info = [] if QA_ONLY else await synth_chapters()
    raw_webm = await capture_qa_and_video(audio_info)
    if not QA_ONLY and raw_webm is not None:
        build_final_mp4(raw_webm, audio_info)


if __name__ == "__main__":
    asyncio.run(main())
