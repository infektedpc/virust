# Virust icon

Joel-picked rendition 1, 2026-12-30: cyan crystal padlock, red heart,
dark winged shield. Erin/Angel sign-off pending.

- `virust-source.webp` — picked source, 1600×1600.
- `virust.png` — 512×512.
- `hicolor/<size>x<size>/apps/virust.png` — 16, 24, 32, 48, 64, 128,
  256, 512.
- `hicolor/scalable/apps/virust.svg` — scalable entry (512 raster
  embedded; this is the copy that travels in the repo snapshot push,
  which is UTF-8 only — regenerate PNG sizes from the source or SVG).

Install (per-user, no root):

    cp -r assets/icon/hicolor ~/.local/share/icons/
    cp packaging/virust.desktop ~/.local/share/applications/
    gtk-update-icon-cache ~/.local/share/icons/hicolor 2>/dev/null || true

System install: same tree under `/usr/share/icons/hicolor/` and
`/usr/share/applications/`. The desktop entry runs the CLI backend
(`virust scan %F`, terminal) — Virust has no GUI; the icon is for the
dock/launcher/file-manager association.
