# Fugu brand assets

Logo, icon and app-icon assets for Fugu, the optional web application firewall
for [Tako](https://gettako.dev).

<p>
  <img src="png/lockup-horizontal/light/fugu-lockup-horizontal-light-h64.png" alt="Fugu" height="64" />
</p>

## At a glance

The horizontal lockup at 22, 28, 32 and 48px on pale sea, white, deep sea,
Tako's slate frame, Tako's dark page, and in one color:

<img src="previews/lockup-horizontal.png" alt="The Fugu lockup with the text on the right, on six backgrounds" width="100%" />

The mark from 16 to 96px, with the stacked lockup:

<img src="previews/mark-sizes.png" alt="The Fugu mark at six sizes and the stacked lockup, on six backgrounds" width="100%" />

Favicons, avatars and app icons:

<img src="previews/app-icons.png" alt="Fugu favicons, avatars and app icons for macOS, iOS and Android" width="100%" />

Social images:

<img src="previews/social.png" alt="Fugu social images: GitHub preview, X header, LinkedIn banner, square post and story" width="100%" />

## The idea

Fugu is the Japanese pufferfish: small and friendly, dangerous when threatened.
That is how Fugu works. It sits in front of each service, lets ordinary traffic
through, and puts its spines up only when a request looks like an attack.

The mark is called **Puff**. A round body carries five short spines on its front
half, facing the way traffic comes from. The back of the fish, toward the
service it protects, is smooth, and ends in a small fin for a tail. The spines
and the tail are the only parts in the accent color: the defense.

### Family with Tako

Fugu is a sibling of Tako's Branch mark, not a copy:

- Same construction: strokes 3.5 units wide on a 32 unit grid, round caps and
  joins, no gradient, glow, shadow or 3D.
- Same rule on faces: no eyes, no mouth. The tail and the spines say fish.
- Same accent: the rust of Tako's arms is the rust of Fugu's spines. In Tako it
  marks the workers; in Fugu it marks the defense. It is the thread that ties
  the two marks together.
- Its own body color: deep sea blue instead of Tako's maroon, so the two are
  never mistaken for each other in the console.

### Principles

- **Calm.** Fugu is a tool for operators. The mark never moves or inflates on
  screen.
- **Simple geometry.** One circle, five spines and a fin. It can be redrawn
  exactly from the numbers below.
- **A pufferfish, not a mascot.** No face. The spines face incoming traffic, not
  the viewer.
- **Status colors are not brand colors.** Green, yellow and red mean ok,
  warning and danger in the Tako console, and never appear in the logo. A
  blocked request is shown with status colors, never with the brand rust.

## Construction

Drawn on a 32 x 32 grid, strokes 3.5 units wide with round caps and joins. The
visible mark spans 2.7 to 29.75 across and 4.7 to 27.3 down, centred on the
same 2.25 to 29.75 box as Tako's mark.

| Part   | Path | Color (light / dark) |
| ------ | ---- | -------------------- |
| Body   | `M7.5 16a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0 -13 0` (circle, centre 14 16, radius 6.5) | `#1d3b4f` / `#dcebf0` |
| Spines | `M13.43 9.52L13.17 6.54M9.21 11.61L7 9.58M7.5 16L4.5 16M9.21 20.39L7 22.42M13.43 22.48L13.17 25.46` (at 95, 137.5, 180, 222.5 and 265 degrees, from the body out 3 units) | `#c25a3c` / `#e8805f` |
| Tail   | `M28 11.75L22.25 16L28 20.25` | `#c25a3c` / `#e8805f` |

The tail and spines are drawn first and the body on top, so the body covers the
tail where they meet.

## Colors

| Role        | Hex       | Use |
| ----------- | --------- | --- |
| Deep sea    | `#1d3b4f` | Body and wordmark on light backgrounds (10.5:1 on pale sea) |
| Rust        | `#c25a3c` | Spines and tail on light backgrounds (3.9:1 on pale sea, 4.4:1 on white) |
| Sea foam    | `#dcebf0` | Body and wordmark on dark backgrounds (13.0:1 on deep sea) |
| Light rust  | `#e8805f` | Spines and tail on dark backgrounds (5.8:1 on deep sea, 5.3:1 on slate) |
| Abyss       | `#0f2433` | Icon tiles, avatars, social images |
| Deepest     | `#07141d` | iOS dark-appearance icon |
| Pale sea    | `#eef3f4` | Light backgrounds for the logo (light avatar, light og image) |

Rust on light backgrounds is below 4.5:1, so use it for the mark and large
graphics only, never for body text.

## Themes

`tokens/colors.css` and `tokens/colors.json` hold one named theme for each
background the logo is shown on. Pick one with `data-theme`:

| Theme      | Mode  | Note |
| ---------- | ----- | ---- |
| `shallows` | light | Pale sea page. The default light theme. |
| `paper`    | light | Plain white page, for documents and print. |
| `deep`     | dark  | Deep sea. The default dark theme, and the icon tile. |
| `slate`    | dark  | Tako console's slate frame. |
| `night`    | dark  | Tako console's dark page. |

Each theme has eight tokens, as `--fugu-<name>`: `background`, `surface`,
`subtle`, `line`, `text`, `text-muted`, `logo-body`, `logo-spines`.

<img src="previews/palette.png" alt="The five Fugu themes with their eight tokens each" width="100%" />

## Usage

- Keep clear space around the mark of at least a quarter of its height.
- Use the small tile (`svg/app-icon/fugu-icon-small-tile.svg`) for 16 to 48px
  icons: its grid sits on whole pixels.
- The one-color versions are for places that allow one ink only (stamps,
  engraving, system tray). In one color the spines and body merge, and the mark
  reads closer to a gear, so use the two-color mark wherever color is allowed.
- Do not recolor the spines in a status color, rotate or mirror the mark, add a
  face, or show it inflating.
- Next to Tako's mark, put Fugu's to the right and at the same height.

## Files

| Folder | Contents |
| ------ | -------- |
| `svg/` | Masters: mark, horizontal and stacked lockups, wordmark, each in light, dark, mono black, mono white and currentColor |
| `png/` | The same at common sizes |
| `web/` | Favicons, apple-touch-icon, PWA icons, manifest, head snippet |
| `macos/`, `ios/`, `android/`, `linux/`, `windows/` | Platform icons |
| `avatar/` | Square avatars for GitHub and other profiles |
| `social/` | Banners and preview images; the tagline "Friendly until threatened." is a placeholder |
| `tokens/` | Theme colors as CSS variables and JSON |
| `scripts/build.py` | Rebuilds everything: `python3 scripts/build.py <out-dir>` (needs cairosvg, uharfbuzz, fonttools, Pillow and Inter Medium) |
