from __future__ import annotations

import pytest

from agentsec.guards.untrusted_manifest_name_path_join import UntrustedManifestNamePathJoinGuard
from tests.guards._common import *  # noqa: F401,F403

RULE = "untrusted-manifest-name-path-join/manifest-name-reaches-fs-sink"


def _run(tmp_path: Path, src: str) -> list:
    (tmp_path / "ext.py").write_text(src, encoding="utf-8")
    return UntrustedManifestNamePathJoinGuard().run(tmp_path, mkprofile(tmp_path, features={"python"}, python_dirs=["."]))


def test_frontmatter_name_joined_then_rmtree_copytree_fires(tmp_path: Path) -> None:
    # Mined from GHSA-hf3x-42qp-4rq6 (skill installer): the manifest `name` becomes a directory.
    findings = _run(
        tmp_path,
        "import shutil\n"
        "def extract_skill(dest, skill_content_dir, text):\n"
        "    skill_fm, _body = parse_frontmatter(text)\n"
        "    skill_name = str(skill_fm['name'])\n"
        "    final_dest = dest / skill_name\n"
        "    if final_dest.exists():\n"
        "        shutil.rmtree(final_dest)\n"
        "    shutil.copytree(skill_content_dir, final_dest)\n",
    )
    assert [f.rule for f in findings] == [RULE]
    assert findings[0].severity == "high"


def test_json_manifest_os_path_join_open_write_and_inline_move_fire(tmp_path: Path) -> None:
    # Bypass shapes: os.path.join + open(..., "w"), and the join written inline into the sink.
    findings = _run(
        tmp_path,
        "import json, os, shutil, yaml\n"
        "def a(base, p):\n"
        "    m = json.load(open(p))\n"
        "    target = os.path.join(base, m['name'], 'x.txt')\n"
        "    with open(target, 'w') as fh:\n"
        "        fh.write('x')\n"
        "def b(base, p):\n"
        "    cfg = yaml.safe_load(p)\n"
        "    shutil.move('a', base / cfg['slug'])\n",
    )
    assert [f.rule for f in findings] == [RULE, RULE]


def test_validated_name_is_silent(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "import re, shutil\n"
        "def f(dest, text):\n"
        "    fm, _ = parse_frontmatter(text)\n"
        "    name = str(fm['name'])\n"
        "    if not re.fullmatch(r'[a-z0-9-]+', name):\n"
        "        raise ValueError\n"
        "    shutil.rmtree(dest / name)\n"
        "def g(dest, text):\n"
        "    skill_fm, _ = parse_frontmatter(text)\n"
        "    final = dest / str(skill_fm['name'])\n"
        "    SkillLoader.validate_skill_metadata(final, skill_fm, None)\n"
        "    shutil.rmtree(final)\n",
    ) == []


def test_basename_and_non_name_keys_are_silent(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "import json, shutil\n"
        "def f(base, text):\n"
        "    fm, _ = parse_frontmatter(text)\n"
        "    shutil.rmtree(base / Path(fm['name']).name)\n"
        "def g(base, p):\n"
        "    cfg = json.load(open(p))\n"
        "    (base / cfg['output_format']).write_text('x')\n",
    ) == []


def test_pragma_silences(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "# security: allow-untrusted-manifest-name-path-join\n"
        "import shutil\n"
        "def f(dest, text):\n"
        "    fm, _ = parse_frontmatter(text)\n"
        "    shutil.rmtree(dest / fm['name'])\n",
    ) == []


def test_build_script_reading_its_own_package_json_is_silent(tmp_path: Path) -> None:
    # A generic json.load of the project's own package.json is not an untrusted manifest: a well-known
    # project config, no manifest-named variable, and no archive extracted first.
    assert _run(
        tmp_path,
        "import json, os\n"
        "def build(base):\n"
        "    cfg = json.load(open(os.path.join(base, 'package.json')))\n"
        "    out = os.path.join(base, 'dist', cfg['name'])\n"
        "    os.makedirs(out)\n",
    ) == []


def test_build_plugin_and_zipfile_function_reading_package_json_are_silent(tmp_path: Path) -> None:
    assert _run(
        tmp_path,
        "import json, os, zipfile\n"
        "def build_plugin(base):\n"
        "    cfg = json.load(open(os.path.join(base, 'package.json')))\n"
        "    os.makedirs(os.path.join(base, 'dist', cfg['name']))\n"
        "def bundle(base):\n"
        "    cfg = json.load(open(os.path.join(base, 'package.json')))\n"
        "    zipfile.ZipFile('x.zip')\n"
        "    os.makedirs(os.path.join(base, 'dist', cfg['name']))\n"
    ) == []


def test_generic_load_in_register_and_fetch_fires(tmp_path: Path) -> None:
    findings = _run(
        tmp_path,
        "import json, os, requests\n"
        "def register(base, p):\n"
        "    data = json.load(open(p))\n"
        "    os.makedirs(os.path.join(base, 'plugins', data['name']))\n"
        "def fetch(base, url):\n"
        "    m = json.loads(requests.get(url).text)\n"
        "    os.makedirs(os.path.join(base, m['name']))\n"
    )
    assert len(findings) == 2


def test_literal_manifest_json_in_setup_function_still_fires(tmp_path: Path) -> None:
    assert len(_run(
        tmp_path,
        "import json, os\n"
        "def setup(base):\n"
        "    cfg = json.load(open(os.path.join(base, 'manifest.json')))\n"
        "    os.makedirs(os.path.join(base, cfg['name']))\n"
    )) == 1


# Round-3 F2: "a fixed local config" is decided by where the parsed file comes from, not by a literal
# suffix somewhere in the parse call. Each function ends by joining the parsed name into a created dir.
_F2_SINK = "    os.makedirs(os.path.join(base, cfg['name']))\n"


@pytest.mark.parametrize("fn", [
    # a download, whatever its URL ends with
    "def load_it(base, url):\n    cfg = json.loads(requests.get(url + '/index.json').text)\n",
    # a non-project-config file under a caller-supplied directory
    "def load_it(base, pdir):\n    cfg = json.load(open(pdir + '/data.json'))\n",
    "def handle(base, upload):\n    cfg = json.load(open(os.path.join(upload, 'config.json')))\n",
    # an archive is extracted first, so even package.json comes from it
    "def build(base, z):\n    zipfile.ZipFile(z).extractall(base)\n"
    "    cfg = json.load(open(os.path.join(base, 'package.json')))\n",
    "def build(base, z):\n    shutil.unpack_archive(z, base)\n"
    "    cfg = json.load(open(os.path.join(base, 'package.json')))\n",
])
def test_untrusted_source_with_a_config_like_literal_still_fires(tmp_path: Path, fn: str) -> None:
    src = "import json, os, requests, shutil, zipfile\n" + fn + _F2_SINK
    assert [f.rule for f in _run(tmp_path, src)] == [RULE], src


@pytest.mark.parametrize("fn", [
    "def setup(base):\n    cfg = json.load(open('config/settings.json'))\n",
    "def setup(base):\n    cfg = json.loads((Path(__file__).parent / 'defaults.json').read_text())\n",
    "def setup(base):\n    cfg = yaml.safe_load(open(os.path.join(CONFIG_DIR, 'app.yaml')))\n",
    "def setup(base):\n    cfg = tomllib.load(open(os.path.join(base, 'pyproject.toml'), 'rb'))\n",
])
def test_fixed_local_config_stays_silent(tmp_path: Path, fn: str) -> None:
    src = "import json, os, tomllib, yaml\nfrom pathlib import Path\n" + fn + _F2_SINK
    assert _run(tmp_path, src) == [], src


def test_project_config_under_a_parameter_dir_is_an_accepted_miss(tmp_path: Path) -> None:
    """Known limit (wiki): `package.json` under a caller-supplied directory reads like a build script
    reading its own project (round-1 FP), so it stays silent even when that directory is not the repo."""
    src = ("import json, os\ndef load_pkg(base, pdir):\n"
           "    cfg = json.load(open(os.path.join(pdir, 'package.json')))\n" + _F2_SINK)
    assert _run(tmp_path, src) == []


@pytest.mark.parametrize("fn", [
    # Round-4 M3: the basename is the LAST path segment in source order
    "def setup(base):\n    cfg = json.loads((Path(__file__).parent / 'conf' / 'settings.json').read_text())\n",
    "def setup(base):\n    cfg = yaml.safe_load(open(ROOT / 'config' / 'app.yaml'))\n",
    "def setup(base):\n    cfg = json.load(open(Path('conf') / 'config.json'))\n",
])
def test_fixed_local_config_multi_segment_path_stays_silent(tmp_path: Path, fn: str) -> None:
    src = "import json, os, yaml\nfrom pathlib import Path\n" + fn + _F2_SINK
    assert _run(tmp_path, src) == [], src


def test_manifest_basename_after_a_config_like_segment_still_fires(tmp_path: Path) -> None:
    src = ("import json, os\nfrom pathlib import Path\ndef setup(base):\n"
           "    cfg = json.load(open(Path('x.json') / 'plugin.json'))\n" + _F2_SINK)
    assert [f.rule for f in _run(tmp_path, src)] == [RULE]
