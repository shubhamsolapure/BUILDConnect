from pathlib import Path

import cairosvg

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "buildconnect-icon.svg"

if not SOURCE.is_file():
    raise SystemExit(f"Missing source icon: {SOURCE}")

for size in (192, 512):
    output = ROOT / f"buildconnect-icon-{size}.png"
    cairosvg.svg2png(
        url=str(SOURCE),
        write_to=str(output),
        output_width=size,
        output_height=size,
    )
    print(f"Created {output}")
