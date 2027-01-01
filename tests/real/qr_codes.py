"""The QR reader against three independent makers of codes and one other reader.

qrencode (C), segno (Python) and ZXing (Java) make the codes, zbarimg reads the
same pictures. What the guide promises must be read without a miss: every
version and level, PNG, JPEG and GIF, every size, colours, turned and mirrored
codes, and a code in a screenshot. Stretched, blurred and noisy codes are
counted beside zbarimg. A wrong text is a failure everywhere.

Needs: go, qrencode, zbar-tools, imagemagick, python3-pil, java, SEGNO (the
wheel), ZXING (the class path), ONESEC_BIN.
"""
import email.message
import json
import os
import random
import subprocess
import sys
import tempfile

from lib import BIN, check, run_row, sh

sys.path.insert(0, os.environ["SEGNO"])
import segno  # noqa: E402
from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageOps  # noqa: E402

ROW = "QR"
WORK = tempfile.mkdtemp(prefix="qr-")
PICTURES = os.path.join(WORK, "pictures")
LINK = "https://harborline.test/a?ticket="
dice = random.Random(7)
cases = {}  # file: (group, text or None)


def path(group, name, text, kind="png"):
    file = f"{group}-{name}.{kind}".replace(" ", "_")
    if file in cases:
        raise RuntimeError("two pictures with the name " + file)
    cases[file] = (group, text)
    return os.path.join(PICTURES, file)


def words(size):
    return (LINK + "".join(dice.choice("abcdefghijkmnpqrstuvwxyzABCDEFGH23456789-_") for _ in range(size)))[:size]


def code(version=4, level="M", scale=6, border=4, text=None, dark="black", light="white"):
    """A code of segno as a picture, and its text."""
    size = 2900
    while True:
        content = text or words(size)
        try:
            made = segno.make(content, version=version, error=level, micro=False, boost_error=False, mode=None)
            break
        except segno.DataOverflowError:
            if text:
                raise
            size = int(size * 0.9)
    file = os.path.join(WORK, "one.png")
    made.save(file, scale=scale, border=border, dark=dark, light=light)
    with Image.open(file) as picture:
        return picture.convert("RGBA" if light is None else "RGB"), content


def makers():
    for version in range(1, 41):
        for level in "LMQH":
            picture, text = code(version, level, scale=3)
            picture.save(path("segno", f"v{version}{level}", text))
    for version in (1, 2, 5, 7, 10, 14, 21, 27, 32, 36, 40):
        for level in "LMQH":
            text = words(7 + 12 * (version - 1))
            sh("qrencode", "-l", level, "-v", str(version), "-s", "3", "-o", path("qrencode", f"v{version}{level}", text), text)
    for name, text in (("digits", "31415926535897932384626433832795"), ("capitals", "HTTPS://HARBORLINE.TEST/PAY"), ("umlauts", "https://harborline.test/straße-größe"),
                       ("thai", "https://harborline.test/สวัสดี"), ("japanese", "https://harborline.test/日本語"), ("wifi", "WIFI:T:WPA;S:office;P:not-a-real-one;;")):
        sh("qrencode", "-s", "4", "-o", path("qrencode", name, text), text)
        made = segno.make(text, micro=False, encoding="utf-8" if name in ("thai", "japanese") else None)  # the umlauts in Latin-1
        made.save(path("segno", name, text), scale=4)
    sh("qrencode", "-8", "-s", "4", "-o", path("qrencode", "bytes", LINK + "1"), LINK + "1")
    for i, size in enumerate((10, 40, 90, 200, 400, 800, 1500)):
        text = words(size)
        for level in "LH" if size < 1000 else "L":
            file = path("zxing", f"{i}{level}", text)
            sh("java", "-cp", os.environ["ZXING"], "com.google.zxing.client.j2se.CommandLineEncoder", "--barcode_format", "QR_CODE", "--error_correction_level", level,
               "--width", "700", "--height", "700", "--output", file, text)


def forms():
    """Pictures that the guide promises to read."""
    for scale in (1, 2, 3, 5, 8, 13, 21):
        for version in (2, 7, 12):
            picture, text = code(version, scale=scale)
            picture.save(path("size", f"{version}x{scale}", text))
    base, text = code(5)
    for angle, turn in ((90, Image.Transpose.ROTATE_90), (180, Image.Transpose.ROTATE_180), (270, Image.Transpose.ROTATE_270)):
        base.transpose(turn).save(path("turn", str(angle), text))
    ImageOps.mirror(base).save(path("turn", "mirrored", text))
    ImageOps.flip(base).save(path("turn", "upside down", text))
    for name, dark, light in (("blue", "#0a3d91", "#ffffff"), ("red on yellow", "#a00000", "#ffe680"), ("gray", "#606060", "#c8c8c8"), ("light on dark", "#ffffff", "#101030"), ("no ground", "#000000", None)):
        picture, text = code(5, dark=dark, light=light)
        picture.save(path("colour", name, text))
    for quality in (30, 50, 75, 95):
        for scale in (3, 8):
            picture, text = code(6, scale=scale)
            picture.save(path("jpeg", f"q{quality}x{scale}", text, "jpg"), quality=quality)
    picture.save(path("jpeg", "progressive", text, "jpg"), quality=80, progressive=True)
    picture.convert("L").save(path("jpeg", "gray", text, "jpg"), quality=80)
    picture.convert("CMYK").save(path("jpeg", "cmyk", text, "jpg"), quality=90)
    picture.convert("P").save(path("gif", "one", text, "gif"))
    empty = Image.new("RGB", picture.size, "white")
    frames = [empty, ImageChops.offset(empty, 3), picture, empty]
    ImageDraw.Draw(frames[1]).rectangle((20, 20, 60, 60), fill="green")
    frames[0].save(path("gif", "third picture", text, "gif"), save_all=True, append_images=frames[1:], duration=300)
    for mode in ("1", "L", "P", "LA"):
        picture, text = code(6)
        picture.convert(mode).save(path("png", "mode " + mode, text))
    for width, height, name in ((1920, 1080, "full"), (2560, 1440, "large")):
        for scale in (2, 3, 6):
            picture, text = code(4, scale=scale)
            screen = desk(width, height)
            at = (dice.randrange(100, width - 500), dice.randrange(100, height - 500))
            screen.paste(picture, at)
            screen.save(path("screenshot", f"{name} x{scale}", text))
            screen.save(path("screenshot", f"{name} x{scale}", text, "jpg"), quality=85)


def desk(width, height):
    """A screen with windows and a lot of text, drawn by ImageMagick."""
    file = os.path.join(WORK, f"desk{width}.png")
    if not os.path.exists(file):
        lines = "\n".join(" ".join(dice.choice(("invoice", "Meeting", "total", "4711", "12.50", "[x]", "###", "OK", "=", "window")) for _ in range(40)) for _ in range(70))
        sh("convert", "-size", f"{width}x{height}", "gradient:#dfe8f4-#8fa3bd", "-fill", "white", "-stroke", "#444444", "-draw", f"rectangle 60,40 {width - 80},{height - 70}",
           "-stroke", "none", "-fill", "#222222", "-font", "DejaVu-Sans", "-pointsize", "13", "-annotate", "+80+70", lines, file)
    with Image.open(file) as picture:
        return picture.convert("RGB")


def harder():
    """Turned codes, and pictures that the guide does not promise. Those are counted."""
    for i in range(6):
        picture, text = code((2, 3, 5, 7, 10, 14)[i], level="MQ"[i % 2], scale=6)
        for angle in (3, 7, 15, 22, 30, 37, 42, 45, 48, 60, 100, 200, 310):
            picture.rotate(angle, Image.Resampling.BICUBIC, expand=True, fillcolor="white").save(path("rotated", f"{i} {angle}", text))
        for factor in (0.55, 0.7, 0.9, 1.15, 1.37):
            side = int(picture.width * factor)
            picture.resize((side, side), Image.Resampling.BILINEAR).save(path("scaled", f"{i} {factor}", text))
        for stretch in (1.05, 1.2):
            picture.resize((int(picture.width * stretch), picture.height), Image.Resampling.BILINEAR).save(path("stretched", f"{i} {stretch}", text))
        for radius in (0.6, 1, 1.6, 2.4):
            picture.filter(ImageFilter.GaussianBlur(radius)).save(path("blurred", f"{i} {radius}", text, "jpg"), quality=85)
        noise = Image.effect_noise(picture.size, 60).convert("RGB")
        Image.blend(picture, noise, 0.25).save(path("noisy", str(i), text))


def without_a_code():
    for name, what in (("gradient", "gradient:#103050-#f0e0c0"), ("plasma", "plasma:fractal"), ("rose", "rose:"), ("wizard", "wizard:"), ("logo", "logo:"), ("squares", "pattern:checkerboard"), ("bricks", "pattern:bricks")):
        sh("convert", *(["-size", "640x480"] if name not in ("rose", "wizard", "logo") else []), what, "-resize", "640x480", path("none", name, None))
    desk(1920, 1080).save(path("none", "screen", None))
    Image.effect_noise((600, 600), 90).save(path("none", "noise", None))
    sheet = Image.new("RGB", (500, 500), "white")
    pen = ImageDraw.Draw(sheet)
    for x in range(0, 500, 20):
        for y in range(0, 500, 20):
            if dice.random() < 0.5:
                pen.rectangle((x, y, x + 19, y + 19), fill="black")
    sheet.save(path("none", "random squares", None))
    for kind in ("AZTEC", "DATA_MATRIX", "PDF_417", "CODE_128"):
        sh("java", "-cp", os.environ["ZXING"], "com.google.zxing.client.j2se.CommandLineEncoder", "--barcode_format", kind, "--width", "500", "--height", "300", "--output", path("none", kind, None), "TICKET-4711")
    segno.make_micro("4711").save(path("none", "micro", None), scale=6)


def other_reader(file):
    done = subprocess.run(["zbarimg", "-q", "--raw", "-Sdisable", "-Sqrcode.enable", os.path.join(PICTURES, file)], capture_output=True)
    return done.stdout.decode(errors="replace").rstrip("\n")


def mail_command():
    """`1sec check mail` with the pictures in a message."""
    look_alike, _ = code(5, text="https://harborl1ne.test/sign-in")
    own, _ = code(5, text="https://www.harborline.test/news")
    huge = desk(2560, 1440).resize((3200, 1800))
    settings = os.path.join(WORK, "mail.json")
    with open(settings, "w") as f:
        json.dump({"modules": {"deepfake_shield": {"enabled": True, "settings": {"mail": {"own_domains": ["harborline.test"]}}}}}, f)
    for name, picture, kinds, gap in (("look-alike", look_alike, {"look_alike_link"}, False), ("own page", own, set(), False), ("too large", huge, set(), True)):
        message = email.message.EmailMessage()
        message["From"], message["To"], message["Subject"] = "Li Wei <li@stranger.test>", "anna@harborline.test", "Card"
        message["Date"], message["Message-ID"] = "Fri, 01 Jan 2027 10:00:00 +0000", f"<{name.replace(' ', '')}@stranger.test>"
        message.set_content("Please scan the code and enter your password today." if kinds else "Have a look at the picture.")
        picture.save(os.path.join(WORK, "card.png"))
        with open(os.path.join(WORK, "card.png"), "rb") as f:
            message.add_attachment(f.read(), maintype="image", subtype="png", filename="card.png")
        file = os.path.join(WORK, "card.eml")
        with open(file, "wb") as f:
            f.write(message.as_bytes())
        done = sh(BIN, "check", "mail", file, "--config", settings, "--json", check_exit=False, env=dict(os.environ, HOME=WORK, NO_COLOR="1"), cwd=WORK)
        result = json.loads(done.stdout)["results"][0]
        found = {f["type"] for f in result["findings"] if f["severity"] != "INFO"}
        told = "QR code" in json.dumps(result)
        good = kinds <= found and ("look_alike_link" in found) == bool(kinds) and (not gap or told)
        check(f"{ROW} check mail: {name}", good, json.dumps(result)[:600])


def main():
    os.mkdir(PICTURES)
    for step in (makers, forms, harder, without_a_code):
        step()
    dump = json.loads(sh("go", "run", os.path.join(os.path.dirname(os.path.abspath(__file__)), "qr_dump.go"), PICTURES).stdout)
    check(f"{ROW} pictures", dump.keys() == cases.keys(), f"{len(dump)} pictures were looked at")
    groups, wrong, silent = {}, [], []
    for file, (group, text) in cases.items():
        got, theirs = dump[file], other_reader(file)
        texts = got["texts"] or []
        counts = groups.setdefault(group, {"all": 0, "ours": 0, "zbarimg": 0, "missed": []})
        counts["all"] += 1
        counts["zbarimg"] += theirs == (text or "")
        if texts == ([text] if text else []):
            counts["ours"] += 1
        else:
            counts["missed"].append(file)
        if any(t != text for t in texts):
            wrong.append((file, texts, text))
        if text and not texts and got["complete"]:
            silent.append(file)
    for group, c in groups.items():
        line = f"{c['ours']} of {c['all']} right, zbarimg {c['zbarimg']}, missed {c['missed'][:30]}"
        if group in ("scaled", "stretched", "blurred", "noisy"):
            print(f"NUMBER {ROW} {group}: {line}", flush=True)
        else:
            check(f"{ROW} {group}", c["ours"] == c["all"], line)
    check(f"{ROW} no wrong text", not wrong, f"{[(f, str(t)[:80], str(w)[:80]) for f, t, w in wrong][:5]}")
    print(f"NUMBER {ROW} codes that were missed without a word: {len(silent)} {silent[:40]}", flush=True)
    unsure = [f for f, (_, text) in cases.items() if text is None and not dump[f]["complete"]]
    check(f"{ROW} pictures without a code are complete", not unsure, f"said to have an unread code: {unsure}")
    slow = max(dump, key=lambda f: dump[f]["ms"])
    check(f"{ROW} time", dump[slow]["ms"] < 3000, f"the slowest picture is {slow} with {dump[slow]['ms']} ms")
    mail_command()


run_row(ROW, main)
