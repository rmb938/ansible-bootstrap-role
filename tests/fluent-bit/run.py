#!/usr/bin/env python3
"""Tests for the fluent-bit filters and redact.lua, run through a real fluent-bit.

Each suite (a JSON file next to this script) names a tag and a filter file from
templates/etc/fluent-bit/filters/. Its cases go in on stdin as records with that tag,
through the real filter file and redact.lua, and come out on stdout as JSON lines. Every
case's output must equal its `expect` record (or be gone, for `"expect": "dropped"`), and
no output may contain FAKESECRET.

A case:
  name              unique; travels through the pipeline as the `test_case` field
  input             the record as the input plugin would give it
  expect            the whole record after the filters, or "dropped"
  expect_timestamp  optional: the record's new time (ISO 8601); default = unchanged. Times
                    pass through a double, so use fractions it holds exactly (.25, .5)
  expect_tag        optional: the record's tag at the end (rewrite_tag); default = the suite's

A suite can also list `files`: paths (relative to /) that exist for its run, such as unit
files. redact.lua looks for unit files under /etc/systemd/ and /usr/lib/systemd/; the runner
points those at a fake root in its temp dir and creates the listed files there (empty).

redact.lua's kernel boot_id file is a file in the temp dir too, holding the suite's `boot_id`
(default BOOT_ID below); `"boot_id": null` = no such file.

Run with fluent-bit on the host (CI installs it from packages.fluentbit.io):
  tests/fluent-bit/run.py --fluent-bit /opt/fluent-bit/bin/fluent-bit
or in the upstream container:
  tests/fluent-bit/run.py --podman cr.fluentbit.io/fluent/fluent-bit:5.2.2
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
TEMPLATES = HERE.parent.parent / "templates" / "etc"
SCRIPT_PATH = "/etc/fluent-bit/scripts/redact.lua"
# Unit file dirs in redact.lua, as quoted string prefixes; each goes under the fake root.
UNIT_DIRS = ('"/etc/systemd/', '"/usr/lib/systemd/')
BOOT_ID_PATH = '"/proc/sys/kernel/random/boot_id"'
# A suite's default kernel boot_id (the file's form: a dashed UUID and a newline).
BOOT_ID = "0b5e1d2c-3f4a-4b6c-8d7e-9f0a1b2c3d4e\n"
# Input time of every case: 2026-12-30T00:00:00Z.
INPUT_TIME = 1798588800
INPUT_TIME_ISO = "2026-12-30T00:00:00.000000Z"
SECRET = "FAKESECRET"
SHUTDOWN = r"end of file \(stdin closed by remote end\)|service will shutdown in max"


def render(path, tmp):
    """Copies a template, pointing it at the copy of redact.lua in `tmp`.

    The files under test may hold Jinja only in comments (`{{ ansible_managed }}`), so they
    run as they are; anything else needs rendering first, which this runner doesn't do.
    """
    text = path.read_text()
    for number, line in enumerate(text.splitlines(), 1):
        code = line.split("--", 1)[0] if path.suffix == ".lua" else line.split("#", 1)[0]
        if "{{" in code or "{%" in code:
            sys.exit(f"{path}:{number}: Jinja outside a comment; the runner can't render it")
    return text.replace(SCRIPT_PATH, str(tmp / "redact.lua"))


def render_lua(path, tmp):
    """Like render, and points redact.lua's unit file dirs at the fake root `tmp/root`."""
    text = render(path, tmp)
    for prefix in UNIT_DIRS:
        if prefix not in text:
            sys.exit(f"{path}: no {prefix} in it; update UNIT_DIRS in the runner")
        text = text.replace(prefix, f'"{tmp}/root{prefix[1:]}')
    if BOOT_ID_PATH not in text:
        sys.exit(f"{path}: no {BOOT_ID_PATH} in it; update BOOT_ID_PATH in the runner")
    return text.replace(BOOT_ID_PATH, f'"{tmp}/boot_id"')


def config(suite, tmp):
    for name in suite.get("files", []):
        path = tmp / "root" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    boot_id = suite.get("boot_id", BOOT_ID)
    if boot_id is not None:
        (tmp / "boot_id").write_text(boot_id)
    filters = tmp / "filters.conf"
    filters.write_text(render(TEMPLATES / "fluent-bit" / "filters" / suite["filters"], tmp))
    (tmp / "redact.lua").write_text(
        render_lua(TEMPLATES / "fluent-bit" / "scripts" / "redact.lua", tmp))
    conf = tmp / "fluent-bit.conf"
    conf.write_text(f"""\
[SERVICE]
    flush     0.2
    grace     1
    log_level warn

[INPUT]
    Name stdin
    Tag  {suite["tag"]}

@INCLUDE {filters}

# Last, so it sees each record's final tag.
[FILTER]
    Name  lua
    Match *
    call  test_tag
    code  function test_tag(tag, timestamp, record) record.test_tag = tag return 2, timestamp, record end

[OUTPUT]
    Name             stdout
    Match            *
    Format           json_lines
    json_date_key    @timestamp
    json_date_format iso8601
""")
    return conf


def run_fluent_bit(args, suite, tmp):
    conf = config(suite, tmp)
    if args.podman:
        command = ["podman", "run", "--rm", "-i", "--network", "none",
                   "-v", f"{tmp}:{tmp}:Z",
                   args.podman, "/fluent-bit/bin/fluent-bit", "-c", str(conf)]
    else:
        command = [args.fluent_bit, "-c", str(conf)]
    stdin = "".join(
        json.dumps([INPUT_TIME, dict(case["input"], test_case=case["name"])]) + "\n"
        for case in suite["cases"])
    result = subprocess.run(command, input=stdin, capture_output=True, text=True, timeout=120)
    return result


def check_suite(args, path):
    suite = json.loads(path.read_text())
    names = [case["name"] for case in suite["cases"]]
    duplicates = {n for n in names if names.count(n) > 1}
    if duplicates:
        sys.exit(f"{path.name}: duplicate case names {sorted(duplicates)}")

    with tempfile.TemporaryDirectory(prefix="fluent-bit-test-") as tmp:
        result = run_fluent_bit(args, suite, pathlib.Path(tmp))

    failures = []
    # Lua errors are only logged; the record then goes on unfiltered. The warnings at the end
    # of stdin are the normal shutdown.
    for line in (result.stdout + result.stderr).splitlines():
        if re.search(r"\[\s*(error|warn)\]", line) and not re.search(SHUTDOWN, line):
            failures.append(f"fluent-bit logged: {line}")
    if result.returncode != 0:
        failures.append(f"fluent-bit exited {result.returncode}:\n{result.stderr}")
    if SECRET in result.stdout:
        for line in result.stdout.splitlines():
            if SECRET in line:
                failures.append(f"{SECRET} in the output: {line}")

    actual = {}
    for line in result.stdout.splitlines():
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        name = record.pop("test_case", None)
        if name in actual:
            failures.append(f"{name}: more than one output record")
        actual[name] = record

    for case in suite["cases"]:
        name = case["name"]
        got = actual.pop(name, None)
        if case["expect"] == "dropped":
            if got is not None:
                failures.append(f"{name}: expected dropped, got\n  {json.dumps(got, sort_keys=True)}")
            continue
        if got is None:
            failures.append(f"{name}: dropped, expected\n  {json.dumps(case['expect'], sort_keys=True)}")
            continue
        tag = got.pop("test_tag", None)
        want_tag = case.get("expect_tag", suite["tag"])
        if tag != want_tag:
            failures.append(f"{name}: tag {tag}, expected {want_tag}")
        timestamp = got.pop("@timestamp", None)
        want_timestamp = case.get("expect_timestamp", INPUT_TIME_ISO)
        if timestamp != want_timestamp:
            failures.append(f"{name}: @timestamp {timestamp}, expected {want_timestamp}")
        if got != case["expect"]:
            failures.append(f"{name}:\n  got      {json.dumps(got, sort_keys=True)}\n"
                            f"  expected {json.dumps(case['expect'], sort_keys=True)}")
    for name, record in actual.items():
        failures.append(f"output with no case ({name}): {json.dumps(record, sort_keys=True)}")

    print(f"{path.name}: {len(suite['cases'])} cases, {len(failures)} failures")
    for failure in failures:
        print(f"  FAIL {failure}")
    return not failures


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    where = parser.add_mutually_exclusive_group()
    where.add_argument("--fluent-bit", default="fluent-bit", help="fluent-bit binary on the host")
    where.add_argument("--podman", metavar="IMAGE", help="run fluent-bit in this container image")
    parser.add_argument("suites", nargs="*", type=pathlib.Path,
                        help="suite files (default: every *.json next to this script)")
    args = parser.parse_args()
    suites = args.suites or sorted(HERE.glob("*.json"))
    ok = all([check_suite(args, path) for path in suites])
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
