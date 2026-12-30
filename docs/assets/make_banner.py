"""Draws the README banner: a small 3D scene saved as an animated SVG.

Every shape is a real 3D model. We work out where its corners land on the
screen at each moment, and the SVG animates between those positions. It needs
no library and no JavaScript. Run: python docs/assets/make_banner.py
"""
import math
from pathlib import Path

WIDTH, HEIGHT, SECONDS, KEYS = 1200, 600, 12, 72
TIMES = [SECONDS * k / KEYS for k in range(KEYS + 1)]
EMBER, GREEN, RED, CREAM = (255, 157, 31), (47, 224, 141), (255, 36, 54), (255, 240, 207)
STEEL = (141, 112, 84)
LIGHT = (-0.45, 0.8, 0.4)
USER, GUARD, SERVER, FORGER = (-5.8, 0, 0.3), (0, 0, 0), (5.9, 0, -0.9), (3.5, 0, 2.9)
CORE = (0, 1.25, 0)


# ---------- 3D maths ----------

def camera(point, t):
    """Turn the world a little, tilt it, then apply perspective."""
    turn, tilt = 0.17 * math.sin(2 * math.pi * t / SECONDS), 0.47
    x, y, z = point[0], point[1] - 0.7, point[2] - 0.9
    x, z = x * math.cos(turn) + z * math.sin(turn), z * math.cos(turn) - x * math.sin(turn)
    y, z = y * math.cos(tilt) - z * math.sin(tilt), y * math.sin(tilt) + z * math.cos(tilt)
    scale = 1330 / (17 - z)
    return WIDTH / 2 + x * scale, HEIGHT / 2 - 12 - y * scale, scale


def add(a, b):
    return tuple(p + q for p, q in zip(a, b))


def spin(point, angle, tilt=0.0):
    x, y, z = point
    x, z = x * math.cos(angle) + z * math.sin(angle), z * math.cos(angle) - x * math.sin(angle)
    return x, y * math.cos(tilt) - z * math.sin(tilt), y * math.sin(tilt) + z * math.cos(tilt)


def normal(face):
    a, b, c = face[:3]
    u, v = [q - p for p, q in zip(a, b)], [q - p for p, q in zip(a, c)]
    n = (u[1] * v[2] - u[2] * v[1], u[2] * v[0] - u[0] * v[2], u[0] * v[1] - u[1] * v[0])
    size = math.sqrt(sum(p * p for p in n)) or 1
    return tuple(p / size for p in n)


def mix(a, b, share):
    share = min(1, max(0, share))
    return tuple(p + (q - p) * share for p, q in zip(a, b))


def colour(rgb):
    return "#" + "".join(f"{min(255, max(0, round(c))):02x}" for c in rgb)


# ---------- shapes: corners, and faces listed anticlockwise from outside ----------

def box(w, h, d):
    corners = [(x * w / 2, y * h, z * d / 2) for y in (0, 1) for x, z in
               ((-1, 1), (1, 1), (1, -1), (-1, -1))]
    return corners, [(4, 5, 6, 7), (0, 1, 5, 4), (1, 2, 6, 5), (2, 3, 7, 6), (3, 0, 4, 7)]


def cube(size):
    corners, faces = box(size, size, size)
    return [(x, y - size / 2, z) for x, y, z in corners], faces + [(3, 2, 1, 0)]


def prism(sides, radius, height):
    ring = [(radius * math.sin(2 * math.pi * i / sides), radius * math.cos(2 * math.pi * i / sides))
            for i in range(sides)]
    corners = [(x, 0, z) for x, z in ring] + [(x, height, z) for x, z in ring]
    walls = [(i, (i + 1) % sides, sides + (i + 1) % sides, sides + i) for i in range(sides)]
    return corners, [tuple(range(sides, 2 * sides))] + walls


def octahedron(r):
    corners = [(0, r * 1.35, 0), (r, 0, 0), (0, 0, -r), (-r, 0, 0), (0, 0, r), (0, -r * 1.35, 0)]
    top = [(0, 4, 1), (0, 1, 2), (0, 2, 3), (0, 3, 4)]
    return corners, top + [(5, 1, 4), (5, 2, 1), (5, 3, 2), (5, 4, 3)]


def icosahedron(r):
    up, side = r / math.sqrt(5), 2 * r / math.sqrt(5)
    ring = [(side * math.sin(i * math.pi / 5), up if i % 2 == 0 else -up,
             side * math.cos(i * math.pi / 5)) for i in range(10)]
    corners = [(0, r, 0)] + ring + [(0, -r, 0)]
    faces = []
    for i in range(0, 10, 2):
        a, b, c, d = i + 1, (i + 1) % 10 + 1, (i + 2) % 10 + 1, (i + 3) % 10 + 1
        faces += [(0, a, c), (a, b, c), (b, d, c), (11, d, b)]
    return corners, faces


# ---------- SVG writing ----------

def animate(name, values):
    """One animation, or just the fixed value if nothing changes."""
    if len(set(values)) == 1:
        return f' {name}="{values[0]}"', ""
    text = ";".join(values)
    return (f' {name}="{values[0]}"',
            f'<animate attributeName="{name}" dur="{SECONDS}s" repeatCount="indefinite" '
            f'values="{text}"/>')


def element(tag, fixed="", content="", **changing):
    parts = [animate(name.replace("_", "-"), values) for name, values in changing.items()]
    inside = "".join(p[1] for p in parts) + content
    return f"<{tag}{''.join(p[0] for p in parts)} {fixed}>{inside}</{tag}>"


def screen(points, t):
    return " ".join("{:.1f},{:.1f}".format(*camera(p, t)[:2]) for p in points)


def solid(shape, place, tint, turn=lambda t: (0, 0), alpha=None):
    """A lit, solid, convex shape. Faces turned away from us are hidden."""
    corners, faces = shape
    out = []
    for face in faces:
        points, fills, seen = [], [], []
        for t in TIMES:
            world = [add(spin(corners[i], *turn(t)), place(t)) for i in face]
            flat = [camera(p, t) for p in world]
            area = sum(a[0] * b[1] - b[0] * a[1] for a, b in zip(flat, flat[1:] + flat[:1]))
            lit = max(0, sum(p * q for p, q in zip(normal(world), LIGHT)))
            points.append(screen(world, t))
            fills.append(colour(mix((21, 13, 9), tint(t), 0.34 + 0.75 * lit)))
            seen.append("1" if area < 0 else "0")
        out.append(element("polygon", 'stroke="#150d09" stroke-width=".6"', points=points,
                           fill=fills, opacity=seen))
    if alpha:
        return element("g", "", "".join(out), opacity=[f"{alpha(t):.2f}" for t in TIMES])
    return "".join(out)


def still(value):
    return lambda t: value


def window(t, start, end, fade=0.25):
    """1 between start and end, fading at both sides, otherwise 0."""
    return max(0, min(1, (t - start) / fade + 1, (end - t) / fade + 1))


def line(points, stroke, width, alpha, extra=""):
    paths = ["M" + " L".join("{:.1f} {:.1f}".format(*camera(p, t)[:2]) for p in points)
             for t in TIMES]
    return element("path", f'fill="none" stroke="{stroke}" stroke-width="{width}" {extra}', d=paths,
                   opacity=[f"{alpha(t):.2f}" for t in TIMES])


def floor():
    paths = []
    for t in TIMES:
        parts = []
        for i in range(-10, 11):
            for a, b in (((i, 0, -6), (i, 0, 7)), ((-10, 0, i * 0.65 + 0.5), (10, 0, i * 0.65 + 0.5))):
                (x1, y1, _), (x2, y2, _) = camera(a, t), camera(b, t)
                parts.append(f"M{x1:.0f} {y1:.0f}L{x2:.0f} {y2:.0f}")
        paths.append("".join(parts))
    return element("path", 'stroke="#ff9d1f" stroke-opacity=".13" fill="none"', d=paths)


def glow(place, rgb, radius, alpha):
    spots = [camera(place(t), t) for t in TIMES]
    return element("circle", f'fill="url(#g{colour(rgb)[1:]})"',
                   cx=[f"{x:.1f}" for x, _, _ in spots], cy=[f"{y:.1f}" for _, y, _ in spots],
                   r=[f"{radius * s:.1f}" for _, _, s in spots],
                   opacity=[f"{alpha(t):.2f}" for t in TIMES])


def words(text, place, size, fill, alpha=still(1), weight=600, extra=""):
    spots = [camera(place(t), t) for t in TIMES]
    return element("text", f'text-anchor="middle" font-size="{size}" font-weight="{weight}" '
                   f'fill="{fill}" {extra}', text, x=[f"{x:.1f}" for x, _, _ in spots],
                   y=[f"{y:.1f}" for _, y, _ in spots], opacity=[f"{alpha(t):.2f}" for t in TIMES])


# ---------- the story ----------

def packet(start, end, begin, finish, rgb, tag="", height=0.4):
    """A small spinning cube that flies along an arc."""
    def place(t):
        share = min(1, max(0, (t - begin) / (finish - begin)))
        share = share * share * (3 - 2 * share)
        x, y, z = mix(start, end, share)
        return x, y + height * 4 * share * (1 - share), z

    def alpha(t):
        return window(t, begin + 0.1, finish - 0.05, 0.17)
    art = glow(place, rgb, 0.85, alpha)
    art += solid(cube(0.42), place, still(rgb), lambda t: (t * 2.6, 0.5), alpha)
    if tag:
        art += words(tag, lambda t: add(place(t), (0, 0.55, 0)), 15, colour(rgb), alpha, 700)
    return art


def burst(place, when, rgb):
    x_y = [camera(place, t) for t in TIMES]
    age = [min(1, max(0, (t - when) / 0.7)) for t in TIMES]
    return element("circle", f'fill="none" stroke="{colour(rgb)}" stroke-width="3"',
                   cx=[f"{p[0]:.1f}" for p in x_y], cy=[f"{p[1]:.1f}" for p in x_y],
                   r=[f"{6 + 44 * a:.1f}" for a in age],
                   opacity=[f"{(1 - a) if 0 < a < 1 else 0:.2f}" for a in age])


HITS = (3.4, 3.8, 4.2)


def shield_colour(t):
    tint = mix(EMBER, CREAM, window(t, 5.5, 8.3, 0.4))
    tint = mix(tint, GREEN, window(t, 8.8, 10.9, 0.5))
    return mix(tint, RED, max(window(t, hit, hit + 0.1, 0.2) for hit in HITS))


def shield():
    corners, faces = icosahedron(2.05)
    out = []
    for face in faces:
        points, fills, strengths = [], [], []
        for t in TIMES:
            # Two fifths of a turn looks the same as the start, so the loop is smooth.
            turn = 2 * (2 * math.pi / 5) * t / SECONDS
            world = [add(spin(corners[i], turn), CORE) for i in face]
            lit = max(0, sum(p * q for p, q in zip(normal(world), LIGHT)))
            points.append(screen(world, t))
            fills.append(colour(shield_colour(t)))
            strengths.append(f"{0.05 + 0.24 * lit:.2f}")
        out.append(element("polygon", 'stroke-width="1.3" stroke-opacity=".6" stroke-linejoin="round"',
                           points=points, fill=fills, stroke=fills, fill_opacity=strengths))
    return "".join(out)


def scene():
    glowing = lambda place, rgb, r, a: glow(still(place), rgb, r, still(a))
    towards = add(CORE, (1.35, 0.1, 1.45))  # where forged packets meet the shield
    hand = add(FORGER, (0, 1.5, 0))
    left, right = (-5.8, 1.3, 0.3), (5.9, 1.3, -0.9)
    tcp = lambda t: 0.9 * window(t, 6.1, 8.7, 0.3)
    art = [floor(), glowing(GUARD, EMBER, 4.2, 0.5), glowing(FORGER, RED, 2.0, 0.55),
           glowing(SERVER, GREEN, 2.4, 0.4), glowing(USER, EMBER, 2.2, 0.35)]
    # Everyday UDP path, and the TCP connection that opens only when needed.
    art.append(line([add(USER, (0, 0.03, 0)), add(GUARD, (0, 0.03, 0)), add(SERVER, (0, 0.03, 0))],
                    "#ff9d1f", 2, still(0.45), 'stroke-dasharray="4 7"'))
    art.append(line([CORE, right], "#2fe08d", 13, lambda t: 0.3 * tcp(t), 'stroke-linecap="round"'))
    art.append(line([CORE, right], "#c9ffe4", 3, tcp, 'stroke-linecap="round"'))
    # The user's screen.
    art.append(solid(box(2.0, 0.14, 1.3), still(USER), still(STEEL)))
    art.append(solid(box(1.9, 1.25, 0.12), still(add(USER, (0, 0.14, -0.55))), still(EMBER)))
    # The real server: three stacked units.
    for level in range(3):
        art.append(solid(box(1.7, 0.5, 1.3), still(add(SERVER, (0, 0.6 * level, 0))),
                         still(mix(STEEL, GREEN, 0.45))))
    # DNSGuard inside its shield.
    art.append(solid(prism(6, 1.15, 0.3), still(GUARD), still(STEEL)))
    art.append(solid(prism(6, 0.72, 1.35), still((0, 0.3, 0)),
                     lambda t: mix(EMBER, shield_colour(t), 0.6)))
    art.append(shield())
    # The forger.
    art.append(solid(prism(5, 0.8, 0.18), still(FORGER), still(mix(STEEL, RED, 0.4))))
    art.append(solid(octahedron(0.55), lambda t: add(FORGER, (0, 1.15, 0)), still(RED),
                     lambda t: (2 * math.pi * t / SECONDS, 0)))
    art += [packet(left, CORE, 0.3, 1.5, EMBER, "shop.test?"),
            packet(CORE, right, 1.7, 3.0, EMBER)]
    art += [packet(hand, towards, hit - 1.0, hit, RED) for hit in HITS]
    art += [burst(towards, hit, RED) for hit in HITS]
    art += [packet(hand, towards, 4.7, 5.6, RED, "FORGED"), burst(towards, 5.6, CREAM),
            packet(CORE, right, 6.3, 7.2, CREAM, height=0),
            packet(right, CORE, 7.5, 8.6, GREEN, "REAL", height=0),
            packet(CORE, left, 9.1, 10.4, GREEN, "REAL")]
    for name, place, drop in (("User", USER, 1.15), ("DNSGuard", GUARD, 1.75),
                              ("Real server", SERVER, 1.2), ("Forger", FORGER, 1.2)):
        art.append(words(name, still(add(place, (0, 0, drop))), 19, "#fff6e6"))
    return "".join(art)


STEPS = (("The user asks for shop.test", 0.2, 2.2),
         ("Wrong guesses fail the basic checks and are thrown away", 2.6, 4.4),
         ("A perfect forgery passes them, but its score is too high", 4.8, 6.0),
         ("So DNSGuard asks the real server again, this time over TCP", 6.4, 8.6),
         ("The TCP answer goes to the cache and the user", 9.0, 11.6))


def captions():
    out = []
    for number, (text, start, end) in enumerate(STEPS, 1):
        alpha = [f"{window(t, start, end, 0.2):.2f}" for t in TIMES]
        out.append(element("text", f'x="{WIDTH // 2}" y="{HEIGHT - 28}" text-anchor="middle" '
                           'font-size="22" font-weight="500" fill="#fff0d8"', text, opacity=alpha))
        lamp = [f"{0.25 + 0.75 * window(t, start, end, 0.2):.2f}" for t in TIMES]
        out.append(element("rect", f'x="{WIDTH // 2 - 122 + (number - 1) * 50}" y="{HEIGHT - 74}" '
                           'width="44" height="4" rx="2" fill="#ff9d1f"', opacity=lamp))
    return "".join(out)


def banner():
    shades = "".join(
        f'<radialGradient id="g{colour(c)[1:]}"><stop stop-color="{colour(c)}" stop-opacity=".55"/>'
        f'<stop offset="1" stop-color="{colour(c)}" stop-opacity="0"/></radialGradient>'
        for c in (EMBER, GREEN, RED, CREAM))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {HEIGHT}" role="img" '
            'font-family="Segoe UI, Inter, Helvetica, Arial, sans-serif">'
            '<title>DNSGuard catching a forged DNS reply</title>'
            f'<defs>{shades}<radialGradient id="sky" cx=".5" cy=".42" r=".75">'
            '<stop stop-color="#3d2412"/><stop offset="1" stop-color="#150d09"/></radialGradient>'
            f'<clipPath id="card"><rect width="{WIDTH}" height="{HEIGHT}" rx="18"/></clipPath></defs>'
            f'<g clip-path="url(#card)"><rect width="{WIDTH}" height="{HEIGHT}" fill="url(#sky)"/>'
            f'{scene()}{captions()}'
            '<text x="40" y="62" font-size="38" font-weight="700" fill="#fff">DNSGuard</text>'
            '<text x="41" y="92" font-size="17" fill="#d9c4a8">DNS cache poisoning detection '
            'for local resolvers</text></g></svg>')


def save(name):
    target = Path(__file__).with_name(name)
    target.write_text(banner(), encoding="utf-8", newline="\n")
    print(target.name, round(target.stat().st_size / 1024), "KB")


if __name__ == "__main__":
    save("banner.svg")
    TIMES[:] = [5.2]  # one moment only: a still picture for people who turn motion off
    save("banner-still.svg")
