"""Single source of truth for the header written into every protected file.

Both engines (main.py legacy template and vmgen.py VM output) import from here,
so the branding never drifts between them.
"""

TAG = "7LrXh Obfuscator"
VERSION_TAG = "v15.2"
URL = "https://voltrzi.lovable.app/"

HEADER = f"-- This file was protected using {TAG} {VERSION_TAG} (clone) [{URL}]"
HEADER_EXACT = f"-- This file was protected using {TAG} {VERSION_TAG} [{URL}]"
