"""Package the Streamlit app in "cyber assist/" as a static site.

The generated page uses stlite (Streamlit on WebAssembly) to run app.py in the
visitor's browser. Uses only the Python standard library.

Usage: python3 build_site.py [output directory, default "dist"]
"""

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
APP_DIR = ROOT / "cyber assist"
ENTRYPOINT = "app.py"
STLITE_VERSION = "1.16.0"

# Third-party packages the app imports, installed in the browser by stlite.
# Streamlit itself is bundled with stlite.
REQUIREMENTS = ["requests"]

# Everything copied here is publicly downloadable, so only list what the app
# needs. The local SQLite database is left out; the app creates its own.
APP_FILES = [ENTRYPOINT, "backend/**/*.py", "database/**/*.py", "pages/**/*.py", "assets/**/*"]

PAGE = """<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Cyber Assist | Threat Intelligence</title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@stlite/browser@__VERSION__/build/stlite.css" />
  </head>
  <body>
    <noscript>Cyber Assist needs JavaScript to run.</noscript>
    <div id="root"></div>
    <script type="module">
      import { mount } from "https://cdn.jsdelivr.net/npm/@stlite/browser@__VERSION__/build/stlite.js";
      mount(__OPTIONS__, document.getElementById("root"));
    </script>
  </body>
</html>
"""


def main():
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "dist").resolve()
    if not (APP_DIR / ENTRYPOINT).is_file():
        sys.exit(f"Entrypoint not found: {APP_DIR / ENTRYPOINT}")

    shutil.rmtree(out / "app", ignore_errors=True)
    files = {}
    for pattern in APP_FILES:
        for source in sorted(APP_DIR.glob(pattern)):
            if not source.is_file():
                continue
            name = source.relative_to(APP_DIR).as_posix()
            target = out / "app" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            files[name] = {"url": f"/app/{name}"}

    options = {"entrypoint": ENTRYPOINT, "requirements": REQUIREMENTS, "files": files}
    page = PAGE.replace("__VERSION__", STLITE_VERSION)
    page = page.replace("__OPTIONS__", json.dumps(options, indent=2))
    (out / "index.html").write_text(page, encoding="utf-8")
    print(f"Wrote index.html and {len(files)} app files to {out}")


if __name__ == "__main__":
    main()
