"""Film from casts, on a machine with ffmpeg, pyte and pillow: render.py OUT.mp4 TAKE_DIR SHOT...
Every cast plays at its own speed and whole, from the camera's start to its end. Below it a band with the captions of captions.toml.
Prints the length and, for every caption, its words and seconds; writes one still per caption beside the film, and
OUT.sha256 with the checksums of the film and of everything it was made from."""
import hashlib, json, pathlib, re, subprocess, sys, tomllib
import pyte
from PIL import Image, ImageDraw, ImageFont

W, H, FPS, CW, CH, X0 = 1920, 1080, 30, 19, 35, 10
FONTS = "/usr/share/fonts/truetype/dejavu/DejaVuSans"
MONO, BOLD, TEXT = (ImageFont.truetype(FONTS + f, s) for f, s in (("Mono.ttf", 31), ("Mono-Bold.ttf", 31), (".ttf", 40)))
BACK, FORE = (16, 20, 26), (228, 233, 238)
NAMED = dict(default=FORE, black=(60, 66, 74), red=(255, 110, 100), green=(110, 215, 130), brown=(240, 200, 90), blue=(110, 165, 250), magenta=(200, 140, 250), cyan=(70, 190, 235), white=FORE)


class Screen(pyte.Screen):
    def select_graphic_rendition(self, *attrs, **kw):     # pyte does not know faint
        super().select_graphic_rendition(*attrs, **kw)
        if 2 in attrs: self.cursor.attrs = self.cursor.attrs._replace(fg="8a939e")

    def scroll_up(self, n=1, **_):     # CSI S, which tmux uses and pyte lacks
        top, bottom = self.margins or (0, self.lines - 1); y, x = self.cursor.y, self.cursor.x; self.cursor.y = top
        for _ in range(n or 1): self.delete_lines(1)
        self.cursor.y, self.cursor.x = y, x

    def report_device_status(self, *_, **__): pass     # nor these questions of tmux, which nobody answers here
    def report_device_attributes(self, *_, **__): pass


class Stream(pyte.Stream):
    csi = {**pyte.Stream.csi, "S": "scroll_up"}; events = pyte.Stream.events | {"scroll_up"}


def colour(c, default):
    if c == "default": return default
    return NAMED.get(c) or tuple(int(c[i:i + 2], 16) for i in (0, 2, 4)) if c in NAMED or re.fullmatch("[0-9a-f]{6}", c) else NAMED["white"]


def picture(screen, caption):
    img = Image.new("RGB", (W, H), BACK); d = ImageDraw.Draw(img)
    for y in range(screen.lines):
        line = screen.buffer[y]
        for x in range(screen.columns):
            c = line[x]; fg, bg = colour(c.fg, FORE), colour(c.bg, BACK)
            if c.reverse: fg, bg = bg, fg
            at = (X0 + x * CW, y * CH)
            if bg != BACK: d.rectangle((*at, at[0] + CW - 1, at[1] + CH - 1), fill=bg)
            if c.data == "█": d.rectangle((at[0], at[1] + 5, at[0] + CW - 1, at[1] + CH - 6), fill=fg)
            elif c.data.strip(): d.text(at, c.data, font=BOLD if c.bold else MONO, fill=fg)
    d.rectangle((0, screen.lines * CH, W, H), fill=(245, 245, 242))
    if caption:
        lines, line = [], ""
        for w in caption.split():
            if d.textlength(f"{line} {w}", font=TEXT) > W - 120: lines.append(line); line = w
            else: line = f"{line} {w}".strip()
        lines.append(line)
        if len(lines) > 3: raise SystemExit(f"caption of {len(lines)} lines: {caption}")
        top = screen.lines * CH + (H - screen.lines * CH - 52 * len(lines)) // 2
        for i, l in enumerate(lines): d.text((60, top + 52 * i), l, font=TEXT, fill=(20, 24, 30))
    return img


def drawn_at(events, head, words):
    """Seconds into the shot at which this expression first matched the screen."""
    screen = Screen(head["width"], head["height"]); stream = Stream(screen)
    for t, _, s in events:
        stream.feed(s)
        if re.search(words, "\n".join(screen.display), re.M): return t
    raise SystemExit(f"never on the screen: {words}")


def main():
    out, take, shots = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3:]
    captions = tomllib.loads(pathlib.Path(__file__).with_name("captions.toml").read_text()); facts = {k: int(v) if v.isdigit() else v for k, v in json.loads((take / "film.json").read_text()).items()}
    if (take / "void").exists() or re.search("^FAIL", (take / "checks.txt").read_text(), re.M): print("NOT A TAKE THAT COUNTS: a check failed")
    typed = [json.loads(l) for l in (take / "typed.jsonl").read_text().splitlines()]
    ff = subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-", "-c:v", "libx264", "-preset", "veryfast", "-crf", "18", "-threads", "2", "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(out)], stdin=subprocess.PIPE)
    frames = 0; used = [take / "film.json", take / "typed.jsonl", pathlib.Path(__file__), pathlib.Path(__file__).with_name("captions.toml")]
    for shot in shots:
        rows = (take / f"{shot}.cast").read_text().splitlines(); head = json.loads(rows[0]); events = [json.loads(r) for r in rows[1:]]
        # the last frames are tmux saying goodbye
        end = next((t for t, _, s in events if "[detached" in s or "\x1b[?1049l" in s), events[-1][0]); events = [e for e in events if e[0] < end]
        when = lambda w: w if not isinstance(w, str) else next(e["at"] for e in typed if e["shot"] == shot and e["what"].startswith(w))
        used += [take / f"{shot}.cast", take / f"{shot}-shell.txt"]
        caps = [(when(c["from"]) if "from" in c else drawn_at(events, head, c["drawn"]), c["text"].format_map(facts)) for c in captions.get(shot, [])]; caps = [(a, b, t) for (a, t), b in zip(caps, [c[0] for c in caps[1:]] + [end])]
        for i, (a, b, t) in enumerate(caps):
            need = len(t.split()) / 2.5; print(f"{shot} caption {i + 1}: {len(t.split())} words, needs {need:.1f} s, has {b - a:.1f} s")
            if b - a < need: raise SystemExit(f"{shot}: too short to read: {t}")
        screen = Screen(head["width"], head["height"]); stream = Stream(screen); i, last, raw = 0, None, b""
        for n in range(int(end * FPS)):
            t = n / FPS; fresh = False
            while i < len(events) and events[i][0] <= t: stream.feed(events[i][2]); i += 1; fresh = True
            cap = next((x for a, b, x in caps if a <= t < b), None)
            if fresh or cap != last or not raw: img = picture(screen, cap); raw = img.tobytes()
            if cap != last and last is not None or n == int(end * FPS) - 1: img.save(out.with_name(f"{out.stem}-{shot}-{t:05.1f}.png"))
            last = cap; ff.stdin.write(raw); frames += 1
        # what was drawn last must be what tmux itself said stood in the shell
        drawn = [l.rstrip() for l in screen.display[17:25]]; stood = [l.rstrip() for l in (take / f"{shot}-shell.txt").read_text().split("\n")[:8]]
        if drawn != stood: raise SystemExit(f"{shot}: drawn wrongly:\n" + "\n".join(drawn) + "\n-- stood there:\n" + "\n".join(stood))
        print(f"{shot}: {end:.1f} s")
    ff.stdin.close(); ff.wait(); print(f"{out}: {frames / FPS:.1f} s, exit of ffmpeg {ff.returncode}")
    out.with_suffix(".sha256").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p}\n" for p in [out, *used]))


if __name__ == "__main__": main()
